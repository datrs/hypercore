const FIXED_BITFIELD_LENGTH: usize = 1024;
const FIXED_BITFIELD_BYTES_LENGTH: usize = FIXED_BITFIELD_LENGTH * 4;
pub(crate) const FIXED_BITFIELD_BITS_LENGTH: usize = FIXED_BITFIELD_BYTES_LENGTH * 8;
// u32 has 4 bytes and a byte has 8 bits
const FIXED_BITFIELD_BITS_PER_ELEM: u32 = 4 * 8;

use std::convert::TryInto;

/// Fixed size bitfield
/// see:
/// https://github.com/holepunchto/bits-to-bytes/blob/main/index.js
/// for implementations.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FixedBitfield {
    bitfield: [u32; FIXED_BITFIELD_LENGTH],
}

impl FixedBitfield {
    pub(crate) fn new() -> Self {
        Self {
            bitfield: [0; FIXED_BITFIELD_LENGTH],
        }
    }

    /// `None` if `bytes` is not a whole page.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FIXED_BITFIELD_BYTES_LENGTH {
            return None;
        }
        let mut bitfield = [0; FIXED_BITFIELD_LENGTH];
        for (element, element_bytes) in bitfield.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *element = u32::from_le_bytes(*element_bytes);
        }
        Some(Self { bitfield })
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        (self.bitfield.iter())
            .flat_map(|element| element.to_le_bytes())
            .collect()
    }

    pub(crate) fn get(&self, index: u32) -> bool {
        let n = FIXED_BITFIELD_BITS_PER_ELEM;
        let offset = index & (n - 1);
        let i: usize = ((index - offset) / n)
            .try_into()
            .expect("Could not fit 64 bit integer to usize on this architecture");
        self.bitfield[i] & (1 << offset) != 0
    }

    pub(crate) fn set_range(&mut self, start: u32, length: u32, value: bool) -> bool {
        let end: u32 = start + length;
        let n = FIXED_BITFIELD_BITS_PER_ELEM;

        let mut remaining: i64 = end as i64 - start as i64;
        let mut offset = start & (n - 1);
        let mut i: usize = ((start - offset) / n).try_into().unwrap();

        let mut changed = false;

        while remaining > 0 {
            let base: u32 = 2;
            let power: u32 = std::cmp::min(remaining, (n - offset).into())
                .try_into()
                .unwrap();
            let mask_seed = if power == 32 {
                // Go directly to this maximum value as the below
                // calculation overflows as 1 is subtracted after
                // the power.
                u32::MAX
            } else {
                base.pow(power) - 1
            };
            let mask: u32 = mask_seed << offset;

            if value {
                if (self.bitfield[i] & mask) != mask {
                    self.bitfield[i] |= mask;
                    changed = true;
                }
            } else if (self.bitfield[i] & mask) != 0 {
                self.bitfield[i] &= !mask;
                changed = true;
            }

            remaining -= (n - offset) as i64;
            offset = 0;
            i += 1;
        }

        changed
    }

    /// Finds the first index of the value after given position. Returns None if not found.
    pub(crate) fn index_of(&self, value: bool, position: u32) -> Option<u32> {
        (position..FIXED_BITFIELD_BITS_LENGTH as u32).find(|&i| self.get(i) == value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_value_range(bitfield: &FixedBitfield, start: u32, length: u32, value: bool) {
        for i in start..start + length {
            assert_eq!(bitfield.get(i), value);
        }
    }

    #[test]
    fn bitfield_fixed_get_and_set() {
        let mut bitfield = FixedBitfield::new();
        assert_value_range(&bitfield, 0, 9, false);
        assert_eq!(bitfield.index_of(true, 0), None);
        assert_eq!(bitfield.index_of(false, 0), Some(0));

        bitfield.set_range(0, 1, true);
        assert!(bitfield.get(0));
        assert_eq!(bitfield.index_of(true, 0), Some(0));
        assert_eq!(bitfield.index_of(false, 0), Some(1));

        assert_value_range(&bitfield, 1, 63, false);
        bitfield.set_range(31, 1, true);
        assert!(bitfield.get(31));
        assert_eq!(bitfield.index_of(true, 1), Some(31));
        assert_eq!(bitfield.index_of(false, 31), Some(32));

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
        assert_eq!(bitfield.index_of(true, 33), Some(32767));
    }

    #[test]
    fn bitfield_fixed_set_range() {
        let mut bitfield = FixedBitfield::new();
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
        assert_eq!(bitfield.index_of(true, 20), Some(30));
        assert_eq!(bitfield.index_of(false, 30), Some(30100));

        bitfield.set_range(32750, 18, true);
        assert_value_range(&bitfield, 32750, 18, true);

        bitfield.set_range(32765, 3, false);
        assert_value_range(&bitfield, 32750, 15, true);
        assert_value_range(&bitfield, 32765, 3, false);
    }

    #[test]
    fn bitfield_fixed_bytes_round_trip() {
        let mut bitfield = FixedBitfield::new();
        bitfield.set_range(3, 70, true);
        bitfield.set_range(32767, 1, true);
        let bytes = bitfield.to_bytes();
        assert_eq!(FixedBitfield::from_bytes(&bytes), Some(bitfield));
        assert_eq!(FixedBitfield::from_bytes(&bytes[1..]), None);
    }
}
