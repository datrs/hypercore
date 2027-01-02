pub mod common;

use anyhow::Result;
use common::{create_hypercore, get_test_key_pair, open_hypercore, storage_contains_data};
use compact_encoding::CompactEncoding;
use hypercore::{
    GetOptions, Hypercore, HypercoreBuilder, HypercoreError, Manifest, MultiSignature, SignerProof,
    SigningKey, Storage, generate_signing_key,
};
use hypercore_schema::{RequestBlock, RequestUpgrade};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use tempfile::Builder;

/// Runs a test on a runtime that does all its disk IO on one thread, as
/// [`poll_once_while_the_disk_is_busy`] needs.
fn block_on_with_one_disk_thread<Output>(test: impl Future<Output = Output>) -> Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("the runtime starts")
        .block_on(test)
}

/// Polls `future` once while the only disk thread is occupied, so that any disk IO it starts cannot
/// have finished by the time this returns. Otherwise the IO is sometimes done before the poll is.
fn poll_once_while_the_disk_is_busy<Polled: Future>(
    future: Pin<&mut Polled>,
) -> Poll<Polled::Output> {
    let (release_disk_thread, disk_thread_released) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || disk_thread_released.recv());
    let polled = future.poll(&mut Context::from_waker(Waker::noop()));
    drop(release_disk_thread);
    polled
}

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
        hypercore.key_pair().unwrap()
    };
    assert!(storage_contains_data(
        dir.path(),
        &write_key_pair.secret.as_ref().unwrap().to_bytes()
    ));
    assert!(write_key_pair.secret.is_some());
    let read_key_pair = {
        let hypercore = open_hypercore(&dir.path().to_string_lossy()).await?;
        assert_eq!(&hypercore.get(0).await?.unwrap(), b"Hello");
        assert_eq!(&hypercore.get(1).await?.unwrap(), b"World!");
        assert!(hypercore.make_read_only().await?);
        hypercore.key_pair().unwrap()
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

/// `GetOptions::offline` reads only local data: a cleared block and one past the end are `None`
/// straight away, where a plain `get` would wait for a peer to supply them.
#[tokio::test]
async fn get_offline_returns_none_for_missing_blocks() -> Result<()> {
    let hypercore = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    hypercore.append(b"a").await?;
    hypercore.append(b"b").await?;
    hypercore.clear(1, 2).await?;

    let local_only = GetOptions::offline;
    assert_eq!(
        hypercore.get_with_options(0, local_only()).await?,
        Some(b"a".to_vec())
    );
    assert_eq!(hypercore.get_with_options(1, local_only()).await?, None);
    assert_eq!(hypercore.get_with_options(2, local_only()).await?, None);
    Ok(())
}

/// Gets on such a handle, and on its clone, read only local data unless told to wait. The handle it
/// came from still waits, and each sees what is appended through the other.
#[tokio::test]
async fn the_default_of_a_handle_is_for_gets_that_do_not_say_whether_to_wait() -> Result<()> {
    use hypercore::{HypercoreError, WhenMissing};
    use std::time::Duration;

    let hypercore = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    let get_offline = hypercore.with_get_offline();
    hypercore.append(b"a").await?;
    get_offline.append(b"b").await?;
    hypercore.clear(1, 2).await?;

    let reading = async {
        for handle in [get_offline.clone(), get_offline.clone()] {
            assert_eq!(handle.get(0).await?, Some(b"a".to_vec()));
            assert_eq!(handle.get(1).await?, None);
            assert_eq!(handle.get(2).await?, None);
            let options = GetOptions::with_timeout(Duration::from_secs(60));
            assert_eq!(handle.get_with_options(1, options).await?, None);
        }
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(5), reading).await??;

    let timeout = Some(Duration::from_millis(50));
    for (handle, when_missing) in [(&hypercore, None), (&get_offline, Some(WhenMissing::Wait))] {
        let options = GetOptions {
            when_missing,
            timeout,
        };
        let result = handle.get_with_options(1, options).await;
        assert!(matches!(result, Err(HypercoreError::Timeout { .. })));
    }
    Ok(())
}

/// Like Javascript, a plain `get` of a missing block waits even with no peer at all, so
/// `GetOptions::timeout` is what bounds it.
#[tokio::test]
async fn get_of_missing_block_waits_until_timeout() -> Result<()> {
    use hypercore::HypercoreError;
    use std::time::Duration;

    let hypercore = HypercoreBuilder::new(Storage::new_memory().await?)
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
#[test]
fn an_append_is_not_blocked_by_a_disk_read_polled_once_and_abandoned() -> Result<()> {
    block_on_with_one_disk_thread(async {
        use std::time::Duration;

        let dir = Builder::new().prefix("paused_read").tempdir()?;
        let core = HypercoreBuilder::new(Storage::new_disk(&dir.path().to_path_buf(), true).await?)
            .build()
            .await?;
        core.append(b"first").await?;

        let mut paused_get = std::pin::pin!(core.get(0));
        let polled = poll_once_while_the_disk_is_busy(paused_get.as_mut());
        assert!(
            polled.is_pending(),
            "precondition: the read is waiting on the disk"
        );

        tokio::time::timeout(Duration::from_secs(5), core.append(b"second"))
            .await
            .expect("the append waited forever behind the paused read")?;
        assert_eq!(paused_get.await?, Some(b"first".to_vec()));
        Ok(())
    })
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

        let clearing_core = core.clone();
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
                .get_with_options(length_before, GetOptions::offline())
                .await?,
            Some(b"appended".to_vec()),
            "round {changes_before}"
        );
    }
    Ok(())
}

/// Clearing deletes everything between the stored blocks around the range, so it must know of a
/// block that is being stored there.
#[tokio::test]
async fn a_clear_keeps_a_neighbouring_block_arriving_at_the_same_time() -> Result<()> {
    const LENGTH: u64 = 4;
    let writer = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    for index in 0..LENGTH {
        writer.append(&[index as u8 + 1; 10]).await?;
    }
    for round in 0..40 {
        let dir = Builder::new().prefix("clear_and_receive").tempdir()?;
        let reader =
            HypercoreBuilder::new(Storage::new_disk(&dir.path().to_path_buf(), true).await?)
                .key(writer.key())
                .build()
                .await?;
        let block_proof = async |index: u64, upgrade: Option<RequestUpgrade>| -> Result<_> {
            let nodes = reader.missing_nodes(index).await?;
            let block = Some(RequestBlock { index, nodes });
            Ok(writer
                .create_proof(block, None, None, upgrade)
                .await?
                .expect("the writer has the block"))
        };
        let upgrade = RequestUpgrade {
            start: 0,
            length: LENGTH,
        };
        reader
            .verify_and_apply_proof(block_proof(1, Some(upgrade)).await?)
            .await?;
        reader
            .verify_and_apply_proof(block_proof(3, None).await?)
            .await?;
        let arriving = block_proof(2, None).await?;

        let clearing_reader = reader.clone();
        let (cleared, applied) = tokio::join!(
            clearing_reader.clear(1, 2),
            reader.verify_and_apply_proof(arriving)
        );
        cleared?;
        assert!(applied?);
        assert_eq!(reader.get(2).await?, Some(vec![3; 10]), "round {round}");
        assert!(!reader.has(1));
    }
    Ok(())
}

#[tokio::test]
async fn making_a_core_read_only_during_an_append_removes_the_secret_key() -> Result<()> {
    for round in 0..20 {
        let dir = Builder::new().prefix("read_only_and_append").tempdir()?;
        let path = dir.path().to_string_lossy().to_string();
        let core = create_hypercore(&path).await?;
        core.append(b"first").await?;

        let core_made_read_only = core.clone();
        let (appended, made_read_only) =
            tokio::join!(core.append(b"second"), core_made_read_only.make_read_only());
        appended?;
        assert!(made_read_only?);
        assert!(!core.info().writeable, "round {round}");
        drop((core, core_made_read_only));

        let reopened = open_hypercore(&path).await?;
        assert!(!reopened.info().writeable, "round {round}");
        assert_eq!(reopened.info().length, 2, "round {round}");
    }
    Ok(())
}

/// A reader that holds only some blocks does not have the tree nodes of the rest.
#[tokio::test]
async fn clear_the_only_block_a_reader_holds() -> Result<()> {
    const LENGTH: u64 = 8;
    let writer = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    for index in 0..LENGTH {
        writer.append(&[index as u8; 10]).await?;
    }
    for held in 0..LENGTH {
        let reader = HypercoreBuilder::new(Storage::new_memory().await?)
            .key(writer.key())
            .build()
            .await?;
        let block = RequestBlock {
            index: held,
            nodes: reader.missing_nodes(held).await?,
        };
        let upgrade = RequestUpgrade {
            start: 0,
            length: LENGTH,
        };
        let proof = writer
            .create_proof(Some(block), None, None, Some(upgrade))
            .await?
            .expect("the writer has the block");
        assert!(reader.verify_and_apply_proof(proof).await?);
        assert!(reader.has(held));

        reader.clear(held, held + 1).await?;
        assert!(!reader.has(held));
    }
    Ok(())
}

/// A `get` that has yet to read the block when it is cleared used to return the zeros left behind.
#[test]
fn a_get_of_a_block_cleared_part_way_does_not_return_zeros() -> Result<()> {
    block_on_with_one_disk_thread(async {
        let dir = Builder::new().prefix("get_and_clear").tempdir()?;
        let path = dir.path().to_string_lossy().to_string();
        let core = create_hypercore(&path).await?;
        for index in 0..8u8 {
            core.append(&[index + 1; 10]).await?;
        }
        drop(core);

        // Opened again, so that the get starts by reading tree nodes from disk.
        let core = open_hypercore(&path).await?;
        let reader = core.clone();
        let mut get = std::pin::pin!(reader.get_with_options(2, GetOptions::offline()));
        let polled = poll_once_while_the_disk_is_busy(get.as_mut());
        assert!(
            polled.is_pending(),
            "precondition: the get is waiting on the disk"
        );
        core.clear(2, 3).await?;
        assert_eq!(get.await?, None);
        Ok(())
    })
}

#[tokio::test]
async fn contiguous_length_after_clearing_a_block_survives_reopening() -> Result<()> {
    for length in 2..8u64 {
        let dir = Builder::new().prefix("contiguous_length").tempdir()?;
        let path = dir.path().to_string_lossy().to_string();
        let core = create_hypercore(&path).await?;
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

/// A page of the bitfield covers 32,768 blocks. Opening more than one used to panic, and opening
/// one also set bits in the pages after it.
#[tokio::test]
async fn which_blocks_are_stored_survives_reopening_a_core_of_many_blocks() -> Result<()> {
    const PAGE: u64 = 32768;
    for length in [10_000, PAGE, 2 * PAGE + 100] {
        let dir = Builder::new().prefix("many_blocks").tempdir()?;
        let path = dir.path().to_string_lossy().to_string();
        let core = create_hypercore(&path).await?;
        core.append_batch(vec![b"x"; length as usize]).await?;
        core.clear(length - 10, length - 9).await?;
        // Only every fourth change writes the bitfield to its own file.
        for _ in 0..4 {
            core.append(b"y").await?;
        }
        let info = core.info();
        drop(core);

        let reopened = open_hypercore(&path).await?;
        assert_eq!(reopened.info(), info, "length {length}");
        for index in 0..length + 4 * PAGE {
            let is_stored = index < length + 4 && index != length - 10;
            assert_eq!(
                reopened.has(index),
                is_stored,
                "length {length}, block {index}"
            );
        }
    }
    Ok(())
}

/// Three signing keys, and the manifest of a core that two of them must sign.
fn two_of_three_signers() -> ([SigningKey; 3], Manifest) {
    let signing_keys = [(); 3].map(|()| generate_signing_key());
    let manifest = Manifest {
        quorum: 2,
        signers: signing_keys
            .iter()
            .flat_map(|key| Manifest::default_signer(key.verifying_key().to_bytes()).signers)
            .collect(),
        ..Manifest::default_signer([0; 32])
    };
    (signing_keys, manifest)
}

async fn memory_core() -> Result<Hypercore> {
    Ok(HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?)
}

#[tokio::test]
async fn a_quorum_appends_to_a_shared_core_again_after_reopening() -> Result<()> {
    let ([a, b, c], manifest) = two_of_three_signers();
    let (a_core, b_core) = (memory_core().await?, memory_core().await?);
    let dir = Builder::new().prefix("quorum").tempdir()?;
    let path = dir.path().to_string_lossy().to_string();
    let shared = HypercoreBuilder::new(Storage::new_disk(&dir.path().to_path_buf(), true).await?)
        .manifest(manifest.clone())
        .build()
        .await?;
    assert!(!shared.info().writeable);

    for own_core in [&a_core, &b_core] {
        own_core.append_batch([b"0", b"1"]).await?;
    }
    let signature = MultiSignature::assemble(vec![
        b_core.sign_for(&manifest, &b, 2).await?,
        a_core.sign_for(&manifest, &a, 2).await?,
    ]);
    let appended = shared
        .append_batch_with_signature([b"0", b"1"], &signature)
        .await?;
    assert_eq!(appended.length, 2);
    drop(shared);

    let shared = open_hypercore(&path).await?;
    a_core.append(b"2").await?;
    let signature = MultiSignature::assemble(vec![
        a_core.sign_for(&manifest, &a, 3).await?,
        a_core.sign_for(&manifest, &c, 3).await?,
    ]);
    shared
        .append_batch_with_signature([b"2"], &signature)
        .await?;
    for (index, block) in [b"0", b"1", b"2"].into_iter().enumerate() {
        assert_eq!(shared.get(index as u64).await?, Some(block.to_vec()));
    }
    Ok(())
}

#[tokio::test]
async fn an_append_without_the_signature_of_a_quorum_changes_nothing() -> Result<()> {
    let ([a, b, _], manifest) = two_of_three_signers();
    let shared = HypercoreBuilder::new(Storage::new_memory().await?)
        .manifest(manifest.clone())
        .build()
        .await?;
    let own_core = memory_core().await?;
    own_core.append(b"block").await?;
    let proof_a = own_core.sign_for(&manifest, &a, 1).await?;
    let proof_b = own_core.sign_for(&manifest, &b, 1).await?;
    let quorum = MultiSignature::assemble(vec![proof_a.clone(), proof_b.clone()]);

    own_core.append(b"more").await?;
    let proof_b_of_more = own_core.sign_for(&manifest, &b, 2).await?;
    for (blocks, signature) in [
        (&[&b"other"[..]][..], &quorum),
        (&[b"block", b"more"], &quorum),
        (
            &[b"block"],
            &MultiSignature::assemble(vec![proof_a.clone()]),
        ),
        (
            &[b"block"],
            &MultiSignature::assemble(vec![proof_a.clone(), proof_a.clone()]),
        ),
        (
            &[b"block"],
            &MultiSignature::assemble(vec![proof_a, proof_b_of_more]),
        ),
    ] {
        let error = shared
            .append_batch_with_signature(blocks, signature)
            .await
            .unwrap_err();
        assert!(
            matches!(error, HypercoreError::InvalidSignature { .. }),
            "{error}"
        );
        assert_eq!(shared.info().length, 0);
    }
    assert!(matches!(
        shared.append(b"block").await,
        Err(HypercoreError::NotWritable)
    ));

    // What was refused is not in the way of what is signed.
    shared
        .append_batch_with_signature([b"block"], &quorum)
        .await?;
    assert_eq!(shared.get(0).await?, Some(b"block".to_vec()));
    Ok(())
}

/// Every pair of lengths up to 17 blocks, so that the shared core's tree has to grow in every way a
/// small tree can. One signer has signed more than the shared core gets and the other just that.
#[tokio::test]
async fn signers_that_signed_different_lengths_append_what_both_signed() -> Result<()> {
    const MOST_BLOCKS: u8 = 17;
    let ([a, b, _], manifest) = two_of_three_signers();
    let manifest = Manifest {
        allow_patch: true,
        ..manifest
    };
    let blocks: Vec<[u8; 1]> = (0..MOST_BLOCKS).map(|block| [block]).collect();
    let own_core = memory_core().await?;
    own_core.append_batch(&blocks).await?;

    for shared_length in 1..=u64::from(MOST_BLOCKS) {
        let shared_blocks = &blocks[..shared_length as usize];
        let proof_b = own_core.sign_for(&manifest, &b, shared_length).await?;
        for signed_length in shared_length..=u64::from(MOST_BLOCKS) {
            let lengths = format!("{signed_length} signed, {shared_length} shared");
            let proof_a = own_core.sign_for(&manifest, &a, signed_length).await?;
            let patched = own_core
                .patch_proof(proof_a.clone(), shared_length..signed_length)
                .await?;
            // As if it was sent to whoever assembles the signature.
            let encoded = patched.to_encoded_bytes()?;
            let (received, rest) = SignerProof::decode(&encoded)?;
            assert_eq!((&received, rest), (&patched, &[][..]), "{lengths}");

            let shared = HypercoreBuilder::new(Storage::new_memory().await?)
                .manifest(manifest.clone())
                .build()
                .await?;
            if signed_length > shared_length {
                let unpatched = MultiSignature::assemble(vec![proof_a, proof_b.clone()]);
                shared
                    .append_batch_with_signature(shared_blocks, &unpatched)
                    .await
                    .expect_err(&lengths);
            }
            let signature = MultiSignature::assemble(vec![received, proof_b.clone()]);
            shared
                .append_batch_with_signature(shared_blocks, &signature)
                .await?;
            assert_eq!(shared.info().length, shared_length, "{lengths}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_proof_is_patched_only_with_blocks_the_core_has() -> Result<()> {
    let ([a, _, _], manifest) = two_of_three_signers();
    let own_core = memory_core().await?;
    own_core.append_batch([b"0", b"1"]).await?;
    let proof = own_core.sign_for(&manifest, &a, 2).await?;
    #[allow(clippy::reversed_empty_ranges)]
    for blocks in [1..3, 2..1, 0..u64::MAX] {
        assert!(matches!(
            own_core.patch_proof(proof.clone(), blocks).await,
            Err(HypercoreError::BadArgument { .. })
        ));
    }
    Ok(())
}

#[tokio::test]
async fn only_a_signer_can_sign_for_a_shared_core() -> Result<()> {
    let (_, manifest) = two_of_three_signers();
    let own_core = memory_core().await?;
    own_core.append(b"block").await?;
    own_core
        .sign_for(&manifest, &generate_signing_key(), 1)
        .await
        .unwrap_err();
    Ok(())
}

#[tokio::test]
async fn a_signer_can_sign_for_an_earlier_length() -> Result<()> {
    let ([a, _, _], manifest) = two_of_three_signers();
    let dir = Builder::new().prefix("earlier-length").tempdir()?;
    let path = dir.path().to_string_lossy().to_string();
    let own_core = create_hypercore(&path).await?;
    let mut proofs = vec![own_core.sign_for(&manifest, &a, 0).await?];
    for length in 1..=9 {
        own_core.append(&[length]).await?;
        proofs.push(own_core.sign_for(&manifest, &a, length.into()).await?);
    }
    drop(own_core);

    // Reopened, so that the tree's nodes are read from storage.
    let own_core = open_hypercore(&path).await?;
    for (length, proof) in (0..).zip(&proofs) {
        assert_eq!(own_core.sign_for(&manifest, &a, length).await?, *proof);
    }
    assert_eq!(own_core.info().length, 9);
    assert!(matches!(
        own_core.sign_for(&manifest, &a, 10).await,
        Err(HypercoreError::BadArgument { .. })
    ));
    Ok(())
}
