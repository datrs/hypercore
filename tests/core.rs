pub mod common;

use anyhow::Result;
use common::{create_hypercore, get_test_key_pair, open_hypercore};
use hypercore::{GetOptions, HypercoreBuilder, Storage};
use tempfile::Builder;

#[tokio::test]
async fn hypercore_new() -> Result<()> {
    let storage = Storage::new_memory().await?;
    let _hypercore = HypercoreBuilder::new(storage).build();
    Ok(())
}

#[tokio::test]
async fn hypercore_new_with_key_pair() -> Result<()> {
    let storage = Storage::new_memory().await?;
    let key_pair = get_test_key_pair();
    let _hypercore = HypercoreBuilder::new(storage)
        .key_pair(key_pair)
        .build()
        .await?;
    Ok(())
}

#[tokio::test]
async fn hypercore_open_with_key_pair_error() -> Result<()> {
    let storage = Storage::new_memory().await?;
    let key_pair = get_test_key_pair();
    assert!(
        HypercoreBuilder::new(storage)
            .key_pair(key_pair)
            .open(true)
            .build()
            .await
            .is_err()
    );
    Ok(())
}

/// `wait: false` reads only local data: a cleared block and one past the end are `None`
/// straight away, where a plain `get` would wait for a peer to supply them.
#[tokio::test]
async fn get_without_waiting_returns_none_for_missing_blocks() -> Result<()> {
    let mut hypercore = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    hypercore.append(b"a").await?;
    hypercore.append(b"b").await?;
    hypercore.clear(1, 2).await?;

    let local_only = GetOptions::without_waiting;
    assert_eq!(
        hypercore.get_with_options(0, local_only()).await?,
        Some(b"a".to_vec())
    );
    assert_eq!(hypercore.get_with_options(1, local_only()).await?, None);
    assert_eq!(hypercore.get_with_options(2, local_only()).await?, None);
    Ok(())
}

/// Like Javascript, a plain `get` of a missing block waits even with no peer at all, so
/// `GetOptions::timeout` is what bounds it.
#[tokio::test]
async fn get_of_missing_block_waits_until_timeout() -> Result<()> {
    use hypercore::HypercoreError;
    use std::time::Duration;

    let mut hypercore = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    hypercore.append(b"a").await?;
    hypercore.append(b"b").await?;
    hypercore.clear(1, 2).await?;

    for index in [1, 2] {
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            hypercore.get_with_options(index, GetOptions::with_timeout(Duration::from_millis(50))),
        )
        .await
        .expect("GetOptions::timeout did not fire");
        assert!(
            matches!(result, Err(HypercoreError::Timeout { .. })),
            "index {index}: {result:?}"
        );
    }
    Ok(())
}

/// A writer's `get` past its length resolves once the writer appends that block.
#[tokio::test]
async fn get_past_length_resolves_on_local_append() -> Result<()> {
    use std::time::Duration;

    let hypercore = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    let append_later = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        hypercore.append(b"a").await.unwrap();
        hypercore.append(b"b").await.unwrap();
    };
    let get_past_length = tokio::time::timeout(Duration::from_secs(5), hypercore.get(1));
    let (block, ()) = tokio::join!(get_past_length, append_later);
    assert_eq!(block.expect("timed out")?, Some(b"b".to_vec()));
    Ok(())
}

/// A read from disk that was polled once and then left alone, as a replicator paused partway
/// through serving a block is, does not block the core's other operations on that file.
#[tokio::test]
async fn an_append_is_not_blocked_by_a_disk_read_polled_once_and_abandoned() -> Result<()> {
    use std::{
        future::Future,
        task::{Context, Waker},
        time::Duration,
    };

    let dir = Builder::new().prefix("paused_read").tempdir()?;
    let core = HypercoreBuilder::new(Storage::new_disk(&dir.path().to_path_buf(), true).await?)
        .build()
        .await?;
    core.append(b"first").await?;

    let mut paused_get = std::pin::pin!(core.get(0));
    let polled = paused_get
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(
        polled.is_pending(),
        "precondition: the read is waiting on the disk"
    );

    tokio::time::timeout(Duration::from_secs(5), core.append(b"second"))
        .await
        .expect("the append waited forever behind the paused read")?;
    assert_eq!(paused_get.await?, Some(b"first".to_vec()));
    Ok(())
}

/// On disk, where an append pauses part way for the others to run. Each one's data used to be
/// written to the same place, leaving a block that does not match the tree.
#[tokio::test]
async fn appends_at_the_same_time_queue() -> Result<()> {
    let dir = Builder::new().prefix("appends_queue").tempdir()?;
    let path = dir.path().to_path_buf();
    let core = HypercoreBuilder::new(Storage::new_disk(&path, true).await?)
        .build()
        .await?;
    let blocks: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 10]).collect();
    let outcomes = futures::future::join_all(blocks.iter().map(|block| core.append(block))).await;
    for outcome in outcomes {
        outcome?;
    }
    drop(core);

    let core = HypercoreBuilder::new(Storage::new_disk(&path, false).await?)
        .open(true)
        .build()
        .await?;
    assert_eq!(core.info().length, 20);
    let mut stored = vec![];
    for index in 0..20 {
        stored.push(core.get(index).await?.expect("the block is stored"));
    }
    stored.sort();
    assert_eq!(stored, blocks);
    Ok(())
}

/// On disk, where each pauses part way for the other to run. Which step of one meets which step of
/// the other depends on timing and on how many changes came before, so this goes round many times.
#[tokio::test]
async fn a_clear_and_an_append_at_the_same_time_queue() -> Result<()> {
    for changes_before in 0..40u64 {
        let dir = Builder::new().prefix("clear_and_append").tempdir()?;
        let path = dir.path().to_string_lossy().to_string();
        let core = create_hypercore(&path).await?;
        let length_before = 3 + changes_before % 4;
        for index in 0..length_before {
            core.append(&[index as u8; 10]).await?;
        }

        let mut clearing_core = core.clone();
        let (cleared, appended) = tokio::join!(clearing_core.clear(1, 2), core.append(b"appended"));
        cleared?;
        appended?;
        let info = core.info();
        assert_eq!(info.contiguous_length, 1, "round {changes_before}");
        drop((core, clearing_core));

        let reopened = open_hypercore(&path).await?;
        assert_eq!(reopened.info(), info, "round {changes_before}");
        assert!(!reopened.has(1), "round {changes_before}");
        assert_eq!(
            reopened
                .get_with_options(length_before, GetOptions::without_waiting())
                .await?,
            Some(b"appended".to_vec()),
            "round {changes_before}"
        );
    }
    Ok(())
}

/// A `get` that has yet to read the block when it is cleared used to return the zeros left behind.
#[tokio::test]
async fn a_get_of_a_block_cleared_part_way_does_not_return_zeros() -> Result<()> {
    use std::{
        future::Future,
        task::{Context, Waker},
    };

    let dir = Builder::new().prefix("get_and_clear").tempdir()?;
    let path = dir.path().to_string_lossy().to_string();
    let core = create_hypercore(&path).await?;
    for index in 0..8u8 {
        core.append(&[index + 1; 10]).await?;
    }
    drop(core);

    // Opened again, so that the get starts by reading tree nodes from disk.
    let mut core = open_hypercore(&path).await?;
    let reader = core.clone();
    let mut get = std::pin::pin!(reader.get_with_options(2, GetOptions::without_waiting()));
    let polled = get.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(
        polled.is_pending(),
        "precondition: the get is waiting on the disk"
    );
    core.clear(2, 3).await?;
    assert_eq!(get.await?, None);
    Ok(())
}

#[tokio::test]
async fn contiguous_length_after_clearing_a_block_survives_reopening() -> Result<()> {
    for length in 2..8u64 {
        let dir = Builder::new().prefix("contiguous_length").tempdir()?;
        let path = dir.path().to_string_lossy().to_string();
        let mut core = create_hypercore(&path).await?;
        for _ in 0..length {
            core.append(b"block").await?;
        }
        core.clear(1, 2).await?;
        assert_eq!(core.info().contiguous_length, 1);
        drop(core);
        let reopened = open_hypercore(&path).await?;
        assert_eq!(reopened.info().contiguous_length, 1, "length {length}");
    }
    Ok(())
}
