//! JS hypercore 11 and this crate take turns on one core on disk.
#![cfg(unix)]
pub mod common;
pub mod js;

use std::{path::Path, process::Command};

use anyhow::Result;
use common::{create_hypercore, get_test_key_pair, open_hypercore};
use hypercore::{GetOptions, HypercoreBuilder, Manifest, Storage};
use js::node_modules;

const LARGE_BLOCK: [u8; 4096 * 3] = [b'a'; 4096 * 3];

/// Runs a step of `tests/js/interop.js` on the core in `dir`.
fn js_step(step: &str, dir: &str) {
    let script = Path::new(&node_modules()).with_file_name("interop.js");
    let output = Command::new("node")
        .arg(script)
        .args([step, dir])
        .output()
        .expect("Unable to run node");
    assert!(
        output.status.success(),
        "JS step {step} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn js_creates_a_core_and_rust_takes_turns_with_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dir = dir.path().to_str().unwrap();
    js_step("create", dir);
    append_hello_world(dir).await?;
    js_step("readAndAppend", dir);
    append_five(dir).await?;
    js_step("clear", dir);
    check_cleared(dir).await
}

#[tokio::test]
async fn rust_creates_a_core_and_js_takes_turns_with_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dir = dir.path().to_str().unwrap();
    create_hypercore(dir).await?;
    js_step("appendHelloWorld", dir);
    read_and_append(dir).await?;
    js_step("appendFive", dir);
    clear(dir).await?;
    js_step("checkCleared", dir);
    Ok(())
}

/// Its key is its manifest's hash, so JS has to read the manifest to sign and verify.
#[tokio::test]
async fn js_appends_to_a_manifest_core_made_by_rust() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key_pair = get_test_key_pair();
    let manifest = Manifest::default_signer(key_pair.public.to_bytes());
    HypercoreBuilder::new(Storage::new_disk(dir.path(), false).await?)
        .manifest(manifest.clone())
        .key_pair(key_pair)
        .build()
        .await?;
    let dir = dir.path().to_str().unwrap();
    js_step("appendHelloWorldToStoredCore", dir);

    let core = open_hypercore(dir).await?;
    assert_eq!(core.manifest(), Some(manifest));
    assert_eq!(core.get(1).await?.unwrap(), b"World");
    assert_eq!(core.append(b"signed by Rust").await?.length, 3);
    Ok(())
}

async fn append_hello_world(dir: &str) -> Result<()> {
    let batch: &[&[u8]] = &[b"Hello", b"World"];
    let outcome = open_hypercore(dir).await?.append_batch(batch).await?;
    assert_eq!((outcome.length, outcome.byte_length), (2, 10));
    Ok(())
}

async fn read_and_append(dir: &str) -> Result<()> {
    let core = open_hypercore(dir).await?;
    assert_eq!(core.get(0).await?.unwrap(), b"Hello");
    assert_eq!(core.get(1).await?.unwrap(), b"World");
    core.append(b"first").await?;
    let batch: &[&[u8]] = &[b"second", b"third"];
    core.append_batch(batch).await?;
    let outcome = core.append(&LARGE_BLOCK).await?;
    assert_eq!((outcome.length, outcome.byte_length), (6, 12314));
    Ok(())
}

async fn append_five(dir: &str) -> Result<()> {
    let core = open_hypercore(dir).await?;
    assert_eq!(core.get(4).await?.unwrap(), b"third");
    assert_eq!(core.get(5).await?.unwrap(), LARGE_BLOCK);
    for i in 0..5 {
        core.append(&[i]).await?;
    }
    let info = core.info();
    assert_eq!((info.length, info.byte_length), (11, 12319));
    Ok(())
}

async fn clear(dir: &str) -> Result<()> {
    let mut core = open_hypercore(dir).await?;
    assert_eq!(core.info().contiguous_length, 11);
    core.clear(5, 6).await?;
    core.clear(7, 9).await?;
    drop(core);
    check_cleared(dir).await
}

async fn check_cleared(dir: &str) -> Result<()> {
    let core = open_hypercore(dir).await?;
    let info = core.info();
    assert_eq!((info.length, info.byte_length), (11, 12319));
    assert_eq!(info.contiguous_length, 5);
    for index in 0..11 {
        let block = core
            .get_with_options(index, GetOptions::without_waiting())
            .await?;
        assert_eq!(block.is_none(), [5, 7, 8].contains(&index), "block {index}");
    }
    Ok(())
}
