use compact_encoding::{EncodingError, FixedWidthEncoding, as_array, to_encoded_bytes};

// `crypto.namespace('hypercore', 6)[0]` in JS (`TREE` in `lib/caps.js`).
// https://github.com/holepunchto/hypercore/blob/cf08b72f14ed7d9ef6d497ebb3071ee0ae20967e/lib/caps.js#L16
const TREE: [u8; 32] = [
    0x9F, 0xAC, 0x70, 0xB5, 0xC, 0xA1, 0x4E, 0xFC, 0x4E, 0x91, 0xC8, 0x33, 0xB2, 0x4, 0xE7, 0x5B,
    0x8B, 0x5A, 0xAD, 0x8B, 0x58, 0x81, 0xBF, 0xC0, 0xAD, 0xB5, 0xEF, 0x38, 0xA3, 0x27, 0x5B, 0x9C,
];

/// What a non-compat core's signer signs. JS `caps.treeSignable`.
pub(crate) fn tree_signable(
    manifest_hash: &[u8; 32],
    tree_hash: &[u8],
    length: u64,
    fork: u64,
) -> Result<Box<[u8]>, EncodingError> {
    Ok(to_encoded_bytes!(
        &TREE,
        manifest_hash,
        as_array::<32>(tree_hash)?,
        length.as_fixed_width(),
        fork.as_fixed_width()
    ))
}

/// What a compat core's signer signs. JS `caps.treeSignableCompat`.
pub(crate) fn compat_tree_signable(
    tree_hash: &[u8],
    length: u64,
    fork: u64,
) -> Result<Box<[u8]>, EncodingError> {
    Ok(to_encoded_bytes!(
        &TREE,
        as_array::<32>(tree_hash)?,
        length.as_fixed_width(),
        fork.as_fixed_width()
    ))
}
