use super::fixed::{FIXED_BITFIELD_BITS_LENGTH, FixedBitfield};

const DYNAMIC_BITFIELD_PAGE_SIZE: usize = FIXED_BITFIELD_BITS_LENGTH;

/// Dynamic sized bitfield, uses a map of `FixedBitfield` elements.
/// See:
/// https://github.com/hypercore-protocol/hypercore/blob/master/lib/bitfield.js
/// for reference.
#[derive(Debug)]
pub(crate) struct DynamicBitfield {
    pages: intmap::IntMap<u64, FixedBitfield>,
    biggest_page_index: u64,
}

impl DynamicBitfield {
    pub(crate) fn new(pages: impl IntoIterator<Item = (u64, FixedBitfield)>) -> Self {
        let mut bitfield = Self {
            pages: intmap::IntMap::new(),
            biggest_page_index: 0,
        };
        bitfield.replace_pages(pages);
        bitfield
    }

    pub(crate) fn get(&self, index: u64) -> bool {
        let j = index & (DYNAMIC_BITFIELD_PAGE_SIZE as u64 - 1);
        let i = (index - j) / DYNAMIC_BITFIELD_PAGE_SIZE as u64;
        self.pages.get(i).is_some_and(|page| page.get(j as u32))
    }

    /// The pages that setting `length` bits from `start` to `value` would change, as they would
    /// be after it. Changes nothing itself, so that they can be stored before they are applied
    /// with [`Self::replace_pages`].
    pub(crate) fn pages_changed_by_setting_range(
        &self,
        start: u64,
        length: u64,
        value: bool,
    ) -> Vec<(u64, FixedBitfield)> {
        let page_size = DYNAMIC_BITFIELD_PAGE_SIZE as u64;
        let end = start + length;
        let mut changed_pages = Vec::new();
        let mut position = start;
        while position < end {
            let page_index = position / page_size;
            let page_start = page_index * page_size;
            let range_end = end.min(page_start + page_size);
            let mut page = (self.pages.get(page_index).cloned()).unwrap_or_else(FixedBitfield::new);
            let range_length = (range_end - position) as u32;
            if page.set_range((position - page_start) as u32, range_length, value) {
                changed_pages.push((page_index, page));
            }
            position = range_end;
        }
        changed_pages
    }

    pub(crate) fn replace_pages(&mut self, pages: impl IntoIterator<Item = (u64, FixedBitfield)>) {
        for (page_index, page) in pages {
            self.biggest_page_index = self.biggest_page_index.max(page_index);
            self.pages.insert(page_index, page);
        }
    }

    /// Finds the first index of the value after given position. Returns None if not found.
    pub(crate) fn index_of(&self, value: bool, position: u64) -> Option<u64> {
        let first_index = position & (DYNAMIC_BITFIELD_PAGE_SIZE as u64 - 1);
        let first_page = (position - first_index) / (DYNAMIC_BITFIELD_PAGE_SIZE as u64);

        if value {
            // For finding the first positive value, we only care about pages that are set,
            // not pages that don't exist, as they can't possibly contain the value.

            // To keep the common case fast, first try the same page as the position
            if let Some(p) = self.pages.get(first_page)
                && let Some(index) = p.index_of(value, first_index as u32)
            {
                return Some(first_page * DYNAMIC_BITFIELD_PAGE_SIZE as u64 + index as u64);
            };

            // It wasn't found on the first page, now get the keys that are bigger
            // than the given index and sort them.
            let mut keys: Vec<u64> = self.pages.keys().filter(|key| *key > first_page).collect();
            keys.sort();
            for key in keys {
                if let Some(p) = self.pages.get(key)
                    && let Some(index) = p.index_of(value, 0)
                {
                    return Some(key * DYNAMIC_BITFIELD_PAGE_SIZE as u64 + index as u64);
                };
            }
        } else {
            // Searching for the false value is easier as it is automatically hit on
            // a missing page.
            let mut i = first_page;
            let mut j = first_index as u32;
            while i == first_page || i <= self.biggest_page_index {
                if let Some(p) = self.pages.get(i) {
                    if let Some(index) = p.index_of(value, j) {
                        return Some(i * DYNAMIC_BITFIELD_PAGE_SIZE as u64 + index as u64);
                    };
                } else {
                    return Some(i * DYNAMIC_BITFIELD_PAGE_SIZE as u64 + j as u64);
                }
                i += 1;
                j = 0; // We start at the beginning of each page
            }
            // Every page up to the biggest one is full, and page `i` is past it, so it is
            // missing and its first bit is unset.
            return Some(i * DYNAMIC_BITFIELD_PAGE_SIZE as u64);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_value_range(bitfield: &DynamicBitfield, start: u64, length: u64, value: bool) {
        for i in start..start + length {
            assert_eq!(bitfield.get(i), value);
        }
    }

    impl DynamicBitfield {
        fn set_range(&mut self, start: u64, length: u64, value: bool) {
            let changed_pages = self.pages_changed_by_setting_range(start, length, value);
            self.replace_pages(changed_pages);
        }
    }

    #[test]
    fn bitfield_dynamic_get_and_set() {
        let mut bitfield = DynamicBitfield::new([]);
        assert_value_range(&bitfield, 0, 9, false);
        assert_eq!(bitfield.index_of(true, 0), None);
        assert_eq!(bitfield.index_of(false, 0), Some(0));
        assert_eq!(bitfield.index_of(true, 10000000), None);
        assert_eq!(bitfield.index_of(false, 10000000), Some(10000000));

        bitfield.set_range(0, 1, true);
        assert!(bitfield.get(0));
        assert_eq!(bitfield.index_of(true, 0), Some(0));
        assert_eq!(bitfield.index_of(false, 0), Some(1));

        assert_value_range(&bitfield, 1, 63, false);
        bitfield.set_range(31, 1, true);
        assert!(bitfield.get(31));

        assert_value_range(&bitfield, 32, 32, false);
        assert!(!bitfield.get(32));
        bitfield.set_range(32, 1, true);
        assert!(bitfield.get(32));
        assert_value_range(&bitfield, 33, 31, false);

        assert_value_range(&bitfield, 32760, 8, false);
        assert!(!bitfield.get(32767));
        bitfield.set_range(32767, 1, true);
        assert!(bitfield.get(32767));
        assert_value_range(&bitfield, 32760, 7, false);

        // Now for over one fixed bitfield values
        bitfield.set_range(32768, 1, true);
        assert_value_range(&bitfield, 32767, 2, true);
        assert_value_range(&bitfield, 32769, 9, false);

        bitfield.set_range(10000000, 1, true);
        assert!(bitfield.get(10000000));
        assert_value_range(&bitfield, 9999990, 10, false);
        assert_value_range(&bitfield, 10000001, 9, false);
        assert_eq!(bitfield.index_of(false, 32767), Some(32769));
        assert_eq!(bitfield.index_of(true, 32769), Some(10000000));
    }

    #[test]
    fn bitfield_dynamic_index_of_false_past_full_last_page() {
        let mut bitfield = DynamicBitfield::new([]);
        let page_size = DYNAMIC_BITFIELD_PAGE_SIZE as u64;
        bitfield.set_range(0, page_size, true);
        assert_eq!(bitfield.index_of(false, 0), Some(page_size));
        assert_eq!(bitfield.index_of(false, page_size - 1), Some(page_size));

        bitfield.set_range(page_size, page_size, true);
        assert_eq!(bitfield.index_of(false, 0), Some(2 * page_size));
    }

    #[test]
    fn bitfield_dynamic_set_range() {
        let mut bitfield = DynamicBitfield::new([]);
        bitfield.set_range(0, 2, true);
        assert_value_range(&bitfield, 0, 2, true);
        assert_value_range(&bitfield, 3, 61, false);

        bitfield.set_range(2, 3, true);
        assert_value_range(&bitfield, 0, 5, true);
        assert_value_range(&bitfield, 5, 59, false);

        bitfield.set_range(1, 3, false);
        assert!(bitfield.get(0));
        assert_value_range(&bitfield, 1, 3, false);
        assert_value_range(&bitfield, 4, 1, true);
        assert_value_range(&bitfield, 5, 59, false);

        bitfield.set_range(30, 30070, true);
        assert_value_range(&bitfield, 5, 25, false);
        assert_value_range(&bitfield, 30, 100, true);
        assert_value_range(&bitfield, 30050, 50, true);
        assert_value_range(&bitfield, 31000, 50, false);

        bitfield.set_range(32750, 18, true);
        assert_value_range(&bitfield, 32750, 18, true);

        bitfield.set_range(32765, 3, false);
        assert_value_range(&bitfield, 32750, 15, true);
        assert_value_range(&bitfield, 32765, 3, false);

        // Now for over one fixed bitfield values
        bitfield.set_range(32765, 15, true);
        assert_value_range(&bitfield, 32765, 15, true);
        assert_value_range(&bitfield, 32780, 9, false);
        bitfield.set_range(32766, 3, false);
        assert_value_range(&bitfield, 32766, 3, false);

        bitfield.set_range(10000000, 50, true);
        assert_value_range(&bitfield, 9999990, 9, false);
        assert_value_range(&bitfield, 10000050, 9, false);
        assert_eq!(bitfield.index_of(true, 32780), Some(10000000));
        bitfield.set_range(0, 32780, false);
        // Manufacture empty pages to test sorting
        bitfield.set_range(900000, 1, true);
        bitfield.set_range(900000, 1, false);
        bitfield.set_range(300000, 1, true);
        bitfield.set_range(300000, 1, false);
        bitfield.set_range(200000, 1, true);
        bitfield.set_range(200000, 1, false);
        bitfield.set_range(500000, 1, true);
        bitfield.set_range(500000, 1, false);
        bitfield.set_range(100000, 1, true);
        bitfield.set_range(100000, 1, false);
        bitfield.set_range(700000, 1, true);
        bitfield.set_range(700000, 1, false);
        assert_eq!(bitfield.index_of(true, 0), Some(10000000));

        bitfield.set_range(10000010, 10, false);
        assert_value_range(&bitfield, 10000000, 10, true);
        assert_value_range(&bitfield, 10000010, 10, false);
        assert_value_range(&bitfield, 10000020, 30, true);
        assert_value_range(&bitfield, 10000050, 9, false);
    }
}
