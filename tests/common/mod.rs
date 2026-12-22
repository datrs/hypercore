use anyhow::Result;
use ed25519_dalek::{PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SigningKey, VerifyingKey};
use std::path::Path;

use hypercore::{Hypercore, HypercoreBuilder, PartialKeypair, Storage};

const TEST_PUBLIC_KEY_BYTES: [u8; PUBLIC_KEY_LENGTH] = [
    0x97, 0x60, 0x6c, 0xaa, 0xd2, 0xb0, 0x8c, 0x1d, 0x5f, 0xe1, 0x64, 0x2e, 0xee, 0xa5, 0x62, 0xcb,
    0x91, 0xd6, 0x55, 0xe2, 0x00, 0xc8, 0xd4, 0x3a, 0x32, 0x09, 0x1d, 0x06, 0x4a, 0x33, 0x1e, 0xe3,
];
// NB: In the javascript version this is 64 bytes, but that's because sodium appends the the public
// key after the secret key for some reason. Only the first 32 bytes are actually used in
// javascript side too for signing.
const TEST_SECRET_KEY_BYTES: [u8; SECRET_KEY_LENGTH] = [
    0x27, 0xe6, 0x74, 0x25, 0xc1, 0xff, 0xd1, 0xd9, 0xee, 0x62, 0x5c, 0x96, 0x2b, 0x57, 0x13, 0xc3,
    0x51, 0x0b, 0x71, 0x14, 0x15, 0xf3, 0x31, 0xf6, 0xfa, 0x9e, 0xf2, 0xbf, 0x23, 0x5f, 0x2f, 0xfe,
];

pub fn get_test_key_pair() -> PartialKeypair {
    let public = VerifyingKey::from_bytes(&TEST_PUBLIC_KEY_BYTES).unwrap();
    let signing_key = SigningKey::from_bytes(&TEST_SECRET_KEY_BYTES);
    assert_eq!(public.to_bytes(), signing_key.verifying_key().to_bytes());
    let secret = Some(signing_key);
    PartialKeypair { public, secret }
}

pub async fn create_hypercore(work_dir: &str) -> Result<Hypercore> {
    let key_pair = get_test_key_pair();
    let storage = Storage::new_disk(Path::new(work_dir), true).await?;
    Ok(HypercoreBuilder::new(storage)
        .key_pair(key_pair)
        .build()
        .await?)
}

pub async fn open_hypercore(work_dir: &str) -> Result<Hypercore> {
    let storage = Storage::new_disk(Path::new(work_dir), false).await?;
    Ok(HypercoreBuilder::new(storage).open(true).build().await?)
}

/// Whether any file of the database in `dir` contains `data`.
pub fn storage_contains_data(dir: &Path, data: &[u8]) -> bool {
    std::fs::read_dir(dir.join("db"))
        .unwrap()
        .any(|entry| is_sub(&std::fs::read(entry.unwrap().path()).unwrap(), data))
}

fn is_sub<T: PartialEq>(haystack: &[T], needle: &[T]) -> bool {
    haystack.windows(needle.len()).any(|c| c == needle)
}
