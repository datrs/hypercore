pub mod common;

use anyhow::Result;
use common::{create_hypercore, get_test_key_pair, open_hypercore, storage_contains_data};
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

#[tokio::test]
async fn hypercore_make_read_only() -> Result<()> {
    let dir = Builder::new()
        .prefix("hypercore_make_read_only")
        .tempdir()
        .unwrap();
    let write_key_pair = {
        let hypercore = create_hypercore(&dir.path().to_string_lossy()).await?;
        hypercore.append(b"Hello").await?;
        hypercore.append(b"World!").await?;
        hypercore.key_pair().clone()
    };
    assert!(storage_contains_data(
        dir.path(),
        &write_key_pair.secret.as_ref().unwrap().to_bytes()
    ));
    assert!(write_key_pair.secret.is_some());
    let read_key_pair = {
        let mut hypercore = open_hypercore(&dir.path().to_string_lossy()).await?;
        assert_eq!(&hypercore.get(0).await?.unwrap(), b"Hello");
        assert_eq!(&hypercore.get(1).await?.unwrap(), b"World!");
        assert!(hypercore.make_read_only().await?);
        hypercore.key_pair().clone()
    };
    assert!(read_key_pair.secret.is_none());
    assert!(!storage_contains_data(
        dir.path(),
        &write_key_pair.secret.as_ref().unwrap().to_bytes()[16..],
    ));

    let hypercore = open_hypercore(&dir.path().to_string_lossy()).await?;
    assert_eq!(&hypercore.get(0).await?.unwrap(), b"Hello");
    assert_eq!(&hypercore.get(1).await?.unwrap(), b"World!");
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
