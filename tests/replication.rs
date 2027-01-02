use futures::StreamExt;
use hypercore::{
    GetOptions, Hypercore, HypercoreBuilder, HypercoreError, Manifest, PartialKeypair, Prologue,
    Storage, generate_signing_key,
    replication::{Replicator, UpdateOptions},
};
use hypercore_handshake::{
    Cipher, CipherTrait,
    state_machine::{SecStream, hc_specific::generate_keypair},
};
use hypercore_protocol::{Event, Protocol, discovery_key};
use std::time::Duration;
use tokio_util::compat::TokioAsyncReadCompatExt;
use uint24le_framing::Uint24LELengthPrefixedFraming;

/// Create a pair of connected in-memory encrypted streams.
fn connected_pair() -> (impl CipherTrait + 'static, impl CipherTrait + 'static) {
    let (a_b, b_a) = tokio::io::duplex(64 * 1024);
    encrypted_pair(a_b, b_a)
}

/// Encrypted streams over the two ends of a connection.
fn encrypted_pair(
    a_b: tokio::io::DuplexStream,
    b_a: tokio::io::DuplexStream,
) -> (impl CipherTrait + 'static, impl CipherTrait + 'static) {
    let a_b = Uint24LELengthPrefixedFraming::new(a_b.compat());
    let b_a = Uint24LELengthPrefixedFraming::new(b_a.compat());
    let keypair = generate_keypair().unwrap();
    let initiator = Cipher::new(
        Some(Box::new(a_b)),
        SecStream::new_initiator_xx(&[]).unwrap().into(),
    );
    let responder = Cipher::new(
        Some(Box::new(b_a)),
        SecStream::new_responder_xx(&keypair, &[]).unwrap().into(),
    );
    (initiator, responder)
}

/// Create a writer (with data) and a blank reader sharing the same public key.
async fn make_writer_reader(data: &[&[u8]]) -> (Hypercore, Hypercore) {
    let writer = HypercoreBuilder::new(Storage::new_memory().await.unwrap())
        .build()
        .await
        .unwrap();
    for chunk in data {
        writer.append(chunk).await.unwrap();
    }
    let public_key = writer.key_pair().unwrap().public;
    let reader = HypercoreBuilder::new(Storage::new_memory().await.unwrap())
        .key_pair(PartialKeypair {
            public: public_key,
            secret: None,
        })
        .build()
        .await
        .unwrap();
    (writer, reader)
}

/// Another read-only replica of `core`'s core, for building multi-peer setups.
async fn make_replica(core: &Hypercore) -> Hypercore {
    HypercoreBuilder::new(Storage::new_memory().await.unwrap())
        .key_pair(PartialKeypair {
            public: core.key_pair().unwrap().public,
            secret: None,
        })
        .build()
        .await
        .unwrap()
}

/// Get block 0 from `reader`, with `writer`'s replicator spawned to drive the other end.
/// Uses `attach_replicator` so that `reader.get()` itself drives replication (structured
/// concurrency path).
async fn get_via_attached_replicator(writer: &Hypercore, reader: &Hypercore) -> Option<Vec<u8>> {
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));
    let block = tokio::time::timeout(Duration::from_secs(5), reader.get(0))
        .await
        .expect("timed out waiting for attach_replicator get")
        .unwrap();
    writer_rep.abort();
    block
}

/// Poll until `core.info().contiguous_length >= expected`, with a 5-second timeout.
///
/// Note this cannot be replaced by `Hypercore::update`: `update` resolves once the *verified
/// length* has caught up, which says nothing about whether the blocks themselves have been
/// downloaded yet. These tests read blocks back, so they need `contiguous_length`.
async fn wait_for_length(core: &Hypercore, expected: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut last_reported = u64::MAX;
    loop {
        let current = core.info().contiguous_length;
        if current >= expected {
            return;
        }
        if current != last_reported {
            eprintln!("contiguous_length = {current} (waiting for {expected})");
            last_reported = current;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out: contiguous_length stuck at {current}, never reached {expected}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `UpdateOptions` with a deadline, so a broken `update` fails the test instead of hanging it.
fn update_opts(timeout_ms: u64) -> UpdateOptions {
    UpdateOptions {
        timeout: Some(Duration::from_millis(timeout_ms)),
        ..Default::default()
    }
}

/// `update` drives an attached replicator in-band, exactly as `get` does: nothing else is
/// polling the reader's side of the connection here.
#[tokio::test]
async fn update_drives_attached_replicator() {
    let (writer, reader) = make_writer_reader(&[b"hello", b"world"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    assert!(reader.update(update_opts(5000)).await.unwrap());
    assert_eq!(reader.info().length, 2);

    writer_rep.abort();
}

/// The reader is at length 0 and stays there until `update` is polled, so the append is
/// guaranteed to be news by the time `update` takes its snapshot.
#[tokio::test]
async fn update_reports_growth_for_late_append() {
    let (writer, reader) = make_writer_reader(&[]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    writer.append(b"late").await.unwrap();

    assert!(reader.update(update_opts(5000)).await.unwrap());
    assert_eq!(reader.info().length, 1);

    writer_rep.abort();
}

/// Once caught up, a second `update` reports that the peer has nothing newer.
#[tokio::test]
async fn update_returns_false_when_in_sync() {
    let (writer, reader) = make_writer_reader(&[b"hello", b"world"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    assert!(reader.update(update_opts(5000)).await.unwrap());
    assert!(!reader.update(update_opts(5000)).await.unwrap());
    assert_eq!(reader.info().length, 2);

    writer_rep.abort();
}

/// `wait: false` answers from what is already known rather than waiting for a peer.
#[tokio::test]
async fn update_no_wait_returns_false_without_peers() {
    let (_, reader) = make_writer_reader(&[b"hello"]).await;
    assert_eq!(reader.peer_count(), 0);

    let updated = reader
        .update(UpdateOptions {
            wait: false,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!updated);
}

/// `wait: true` with no peers blocks, and the timeout is what ends it.
#[tokio::test]
async fn update_times_out_without_peers() {
    let (_, reader) = make_writer_reader(&[b"hello"]).await;

    let err = reader.update(update_opts(100)).await.unwrap_err();
    assert!(
        matches!(err, HypercoreError::Timeout { .. }),
        "expected Timeout, got {err:?}"
    );
}

/// A writable core has nothing to fetch, so `update` short-circuits unless forced.
#[tokio::test]
async fn update_on_writable_core_returns_false() {
    let (writer, _) = make_writer_reader(&[b"hello"]).await;
    assert!(writer.info().writeable);

    // Not forced: returns immediately without waiting for the (nonexistent) peers.
    assert!(!writer.update(update_opts(5000)).await.unwrap());

    // Forced: actually runs, and so hits the timeout waiting for a peer.
    let err = writer
        .update(UpdateOptions {
            force: true,
            timeout: Some(Duration::from_millis(100)),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, HypercoreError::Timeout { .. }),
        "expected Timeout, got {err:?}"
    );
}

/// Two peers where only one has anything, so the per-peer loop has to cope with a mix.
///
/// This deliberately does *not* assert the returned bool. `update` answers from the peers
/// connected at the moment it decides — matching Javascript's `_checkUpgradeIfAvailable`,
/// which likewise iterates only `this.peers` — so if the empty peer happens to register and
/// sync before the writer's channel opens, `Ok(false)` is the correct answer. What is
/// guaranteed either way is the postcondition: `update` does not return while a peer it can
/// see is known to have more.
#[tokio::test]
async fn update_with_two_peers_only_one_useful() {
    let (writer, reader) = make_writer_reader(&[b"hello", b"world"]).await;
    let empty_peer = make_replica(&writer).await;

    let (writer_stream, reader_stream_a) = connected_pair();
    let (empty_stream, reader_stream_b) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let empty_rep = tokio::spawn(empty_peer.replicate(empty_stream));

    reader.attach_replicator(
        reader
            .replicator()
            .with_connection(reader_stream_a)
            .with_connection(reader_stream_b),
    );

    // Retry to absorb the registration race described above: whichever peer wins, the reader
    // must end up at the writer's length rather than stalling on the empty peer.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while reader.info().length < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "reader stuck at length {} with 2 peers attached",
            reader.info().length
        );
        reader.update(update_opts(1000)).await.unwrap();
    }
    assert_eq!(reader.info().length, 2);
    assert_eq!(reader.peer_count(), 2, "both peers should be registered");

    writer_rep.abort();
    empty_rep.abort();
}

/// With two peers and nothing newer anywhere, `update` reports false — but only after both
/// have been heard from.
#[tokio::test]
async fn update_with_two_peers_all_in_sync() {
    let (writer, reader) = make_writer_reader(&[b"hello", b"world"]).await;
    let other = make_replica(&writer).await;

    let (writer_stream, reader_stream_a) = connected_pair();
    let (other_stream, reader_stream_b) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let other_rep = tokio::spawn(other.replicate(other_stream));

    reader.attach_replicator(
        reader
            .replicator()
            .with_connection(reader_stream_a)
            .with_connection(reader_stream_b),
    );

    assert!(reader.update(update_opts(5000)).await.unwrap());
    assert!(!reader.update(update_opts(5000)).await.unwrap());
    assert_eq!(reader.info().length, 2);
    assert_eq!(reader.peer_count(), 2);

    writer_rep.abort();
    other_rep.abort();
}

/// `update` also works when replication is driven by someone else entirely (a spawned
/// replicator, as corestore does). Whether it reports growth is a race against the
/// background task, but it must not return before the reader has caught up.
#[tokio::test]
async fn update_with_externally_driven_replication() {
    let (writer, reader) = make_writer_reader(&[b"a", b"b", b"c"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let reader_rep = tokio::spawn(reader.replicate(reader_stream));

    reader.update(update_opts(5000)).await.unwrap();
    assert_eq!(reader.info().length, 3);
    assert_eq!(reader.peer_count(), 1);

    writer_rep.abort();
    reader_rep.abort();
}

#[tokio::test]
async fn replicate_data_before_connect() {
    let (writer, reader) = make_writer_reader(&[b"hello", b"world"]).await;
    let (writer_stream, reader_stream) = connected_pair();

    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let reader_rep = tokio::spawn(reader.replicate(reader_stream));
    let _download_everything = reader.download(0..);

    wait_for_length(&reader, 2).await;

    assert_eq!(reader.get(0).await.unwrap(), Some(b"hello".to_vec()));
    assert_eq!(reader.get(1).await.unwrap(), Some(b"world".to_vec()));

    writer_rep.abort();
    reader_rep.abort();
}

#[tokio::test]
async fn replicate_data_after_connect() {
    let (writer, reader) = make_writer_reader(&[]).await;
    let (writer_stream, reader_stream) = connected_pair();

    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let reader_rep = tokio::spawn(reader.replicate(reader_stream));
    let _download_everything = reader.download(0..);

    writer.append(b"late data").await.unwrap();

    wait_for_length(&reader, 1).await;

    assert_eq!(reader.get(0).await.unwrap(), Some(b"late data".to_vec()));

    writer_rep.abort();
    reader_rep.abort();
}

/// Without replication, `wait: false` returns `None` immediately for a missing block.
#[tokio::test]
async fn get_offline_returns_none_without_replicator() {
    let (_, reader) = make_writer_reader(&[b"hello"]).await;
    let block = reader
        .get_with_options(0, GetOptions::offline())
        .await
        .unwrap();
    assert_eq!(block, None);
}

/// A `get` started before any replication exists waits for it, like Javascript, instead of
/// answering `None`. This is the race a reader hits between spawning `replicate` and its
/// first `get`. Here the replicator is attached after the `get` is already waiting.
#[tokio::test]
async fn get_waits_for_a_replicator_attached_later() {
    let (writer, reader) = make_writer_reader(&[b"hello"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));

    // The get runs on its own task so only its own waker can wake it: polled alongside the
    // attach (e.g. in `tokio::join!`), the attach's wake-up would re-poll it and hide a
    // missing wake-up.
    let reader_for_get = reader.clone();
    let waiting_get = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), reader_for_get.get(0)).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    reader.attach_replicator(reader.replicate(reader_stream));
    let block = waiting_get.await.unwrap().expect("timed out").unwrap();
    assert_eq!(block, Some(b"hello".to_vec()));
    writer_rep.abort();
}

/// Same race, with the reader's replication spawned (driven elsewhere) after the `get`
/// started: the new peer registering (`PeerSync`) is what has to wake the `get` so it
/// re-emits `Get` to that peer. The reader is upgraded to the writer's length beforehand, so
/// no `DataUpgrade` can wake it instead.
#[tokio::test]
async fn get_waits_for_replication_spawned_later() {
    let (writer, reader) = make_writer_reader(&[b"hello"]).await;
    let upgrade_only = writer
        .create_proof(
            None,
            None,
            None,
            Some(hypercore_schema::RequestUpgrade {
                start: 0,
                length: 1,
            }),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(reader.verify_and_apply_proof(upgrade_only).await.unwrap());
    assert_eq!(reader.info().length, 1);
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));

    let reader_for_spawn = reader.clone();
    let reader_rep = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        reader_for_spawn.replicate(reader_stream).await
    });
    let block = tokio::time::timeout(Duration::from_secs(5), reader.get(0))
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(block, Some(b"hello".to_vec()));
    writer_rep.abort();
    reader_rep.abort();
}

/// `attach_replicator` makes `reader.get()` drive replication itself — no spawn needed for
/// the reader side.
#[tokio::test]
async fn attach_replicator_drives_get() {
    let (writer, reader) = make_writer_reader(&[b"hello", b"world"]).await;
    assert_eq!(
        get_via_attached_replicator(&writer, &reader).await,
        Some(b"hello".to_vec())
    );
}

/// `attach_replicator` still works when the writer appends the block *after* the connection
/// is established.
#[tokio::test]
async fn attach_replicator_drives_get_late_data() {
    let (writer, reader) = make_writer_reader(&[]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    writer.append(b"late").await.unwrap();

    let block = tokio::time::timeout(Duration::from_secs(5), reader.get(0))
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(block, Some(b"late".to_vec()));
    writer_rep.abort();
}

/// Sequential gets — after `get(0)` resolves, `get(1)` and `get(2)` must also work.
#[tokio::test]
async fn attach_replicator_gets_sequential_blocks() {
    let (writer, reader) = make_writer_reader(&[b"a", b"b", b"c"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    for (i, expected) in [b"a".as_slice(), b"b", b"c"].iter().enumerate() {
        let block = tokio::time::timeout(Duration::from_secs(5), reader.get(i as u64))
            .await
            .unwrap_or_else(|_| panic!("timed out on block {i}"))
            .unwrap();
        assert_eq!(block.as_deref(), Some(*expected), "block {i}");
    }
    writer_rep.abort();
}

/// Get a non-zero block directly without fetching earlier indices first.
/// Verifies that `Event::Get` fires with the requested index, not always 0.
#[tokio::test]
async fn attach_replicator_get_by_index() {
    let data: Vec<Vec<u8>> = (0u8..5).map(|i| vec![i]).collect();
    let slices: Vec<&[u8]> = data.iter().map(|v| v.as_slice()).collect();
    let (writer, reader) = make_writer_reader(&slices).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    let block = tokio::time::timeout(Duration::from_secs(5), reader.get(4))
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(block, Some(vec![4u8]));
    writer_rep.abort();
}

/// Like Javascript, a `get` past the verified length waits for a peer to upgrade us and
/// then downloads the block, rather than answering `BeyondLength` straight away.
#[tokio::test]
async fn get_with_options_past_length_waits_for_upgrade() {
    let (writer, reader) = make_writer_reader(&[b"a"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    let append_later = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        writer.append(b"b").await.unwrap();
        writer.append(b"c").await.unwrap();
    };
    let get_past_length = tokio::time::timeout(
        Duration::from_secs(5),
        reader.get_with_options(2, GetOptions::default()),
    );
    let (outcome, ()) = tokio::join!(get_past_length, append_later);
    assert_eq!(outcome.expect("timed out").unwrap(), Some(b"c".to_vec()));
    writer_rep.abort();
}

/// `GetOptions::timeout` turns an endless wait for a block nobody has into an error.
#[tokio::test]
async fn get_with_options_times_out() {
    let (writer, reader) = make_writer_reader(&[b"a"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    let options = GetOptions::with_timeout(Duration::from_millis(200));
    let result = tokio::time::timeout(Duration::from_secs(5), reader.get_with_options(5, options))
        .await
        .expect("GetOptions::timeout did not fire");
    assert!(
        matches!(result, Err(HypercoreError::Timeout { .. })),
        "{result:?}"
    );
    writer_rep.abort();
}

#[tokio::test]
async fn replicate_many_blocks() {
    let data: Vec<Vec<u8>> = (0u8..10).map(|i| vec![i]).collect();
    let slices: Vec<&[u8]> = data.iter().map(|d| d.as_slice()).collect();

    let (writer, reader) = make_writer_reader(&slices).await;
    let (writer_stream, reader_stream) = connected_pair();

    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let reader_rep = tokio::spawn(reader.replicate(reader_stream));
    let _download_everything = reader.download(0..);

    wait_for_length(&reader, 10).await;

    for (i, expected) in data.iter().enumerate() {
        assert_eq!(
            reader.get(i as u64).await.unwrap().as_ref(),
            Some(expected),
            "block {i} mismatch"
        );
    }

    writer_rep.abort();
    reader_rep.abort();
}

/// Downloading a long run of blocks one `get` at a time, the way a reader streams a podcast
/// episode from `hyperblobs`. A waiting `get` used to re-send its request on every `Have`, and
/// every reply is a `Have`, so each block was requested about twice as often as the one before;
/// the duplicate replies queued ahead of the ones that mattered, and around block 34 a `get` timed
/// out. Seen streaming a real 485-block episode through the hrss aggregator.
#[tokio::test(flavor = "multi_thread")]
async fn sequential_gets_of_many_blocks_do_not_stall() {
    const BLOCKS: usize = 100;
    let data: Vec<Vec<u8>> = (0..BLOCKS).map(|i| vec![(i % 251) as u8; 1024]).collect();
    let slices: Vec<&[u8]> = data.iter().map(|d| d.as_slice()).collect();
    let (writer, reader) = make_writer_reader(&slices).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let reader_rep = tokio::spawn(reader.replicate(reader_stream));

    // Learn the length first, as the aggregator does before serving a feed.
    reader.update(update_opts(5_000)).await.unwrap();
    assert_eq!(reader.info().length, BLOCKS as u64);
    eprintln!(
        "blocks already local before the gets: {}",
        (0..BLOCKS as u64).filter(|&i| reader.has(i)).count()
    );

    let started = std::time::Instant::now();
    for (index, expected) in data.iter().enumerate() {
        let block = reader
            .get_with_options(
                index as u64,
                GetOptions::with_timeout(Duration::from_secs(5)),
            )
            .await
            .unwrap_or_else(|e| panic!("block {index} after {:?}: {e}", started.elapsed()));
        assert_eq!(block.as_ref(), Some(expected), "block {index}");
    }
    eprintln!("{BLOCKS} sequential gets took {:?}", started.elapsed());

    writer_rep.abort();
    reader_rep.abort();
}

/// Polls both replicators, in one task, until `reader_has_caught_up` holds after a round, so
/// the test decides exactly when replication stops making progress.
async fn replicate_until(
    writer_replication: &mut Replicator,
    reader_replication: &mut Replicator,
    mut reader_has_caught_up: impl FnMut() -> bool,
) {
    let both_until_caught_up = std::future::poll_fn(|cx| {
        for (side, replication) in [
            ("writer", &mut *writer_replication),
            ("reader", &mut *reader_replication),
        ] {
            if let std::task::Poll::Ready(result) = std::pin::Pin::new(replication).poll(cx) {
                panic!("{side}'s replication ended early: {result:?}");
            }
        }
        if reader_has_caught_up() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    });
    tokio::time::timeout(Duration::from_secs(5), both_until_caught_up)
        .await
        .expect("timed out waiting for the reader to catch up");
}

/// Runs `operation` to completion while polling both replicators, for an operation that
/// needs replication to make progress.
async fn while_replicating<T>(
    writer_replication: &mut Replicator,
    reader_replication: &mut Replicator,
    operation: impl std::future::Future<Output = T>,
) -> T {
    tokio::select! {
        output = operation => output,
        _ = replicate_until(writer_replication, reader_replication, || false) => {
            unreachable!("replicate_until(.., || false) only returns by panicking")
        }
    }
}

/// The writer appends after the reader has verified the writer's first block but before the
/// reader's next Synchronize ("I'm at 1") reaches the writer, so the Synchronizes the writer
/// sends for those appends still say the reader is at 0. The reader only requests an upgrade
/// once the writer has acked its length, so the writer has to answer the reader's
/// Synchronize with a fresh one, as JS `onsync` does. It used to answer only the first
/// Synchronize, and the reader stalled at length 1. (Stalled, it went on to request blocks
/// past its verified length and failed reading tree nodes it did not have, so a regression
/// shows up as that error rather than as the timeout.)
#[tokio::test]
async fn reader_catches_up_with_appends_made_before_the_writer_saw_its_new_length() {
    let (writer, reader) = make_writer_reader(&[b"first"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let mut writer_replication = writer.replicate(writer_stream);
    let mut reader_replication = reader.replicate(reader_stream);

    // Stop the moment the reader has verified block 0. Its Synchronize saying so is queued
    // in the poll that applied the proof, and goes out on its next poll.
    replicate_until(&mut writer_replication, &mut reader_replication, || {
        reader.info().length == 1
    })
    .await;

    writer.append(b"second").await.unwrap();
    writer.append(b"third").await.unwrap();

    replicate_until(&mut writer_replication, &mut reader_replication, || {
        reader.info().length == 3
    })
    .await;
}

/// A replicator that something else drives (corestore's connection task after
/// `attach_channel`, or the hand-polled ones here) still counts: `get` on a block that has not
/// been downloaded yet waits for it rather than reporting it missing. It used to wait only for
/// a replicator attached with `attach_replicator`, so a hyperbee read right after an upgrade
/// failed with `NoBlockAtSeqError` instead of fetching the block.
#[tokio::test]
async fn get_waits_for_a_block_while_an_externally_driven_replicator_is_running() {
    let (writer, reader) = make_writer_reader(&[b"hello"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let mut writer_replication = writer.replicate(writer_stream);
    let mut reader_replication = reader.replicate(reader_stream);

    // Stop once the upgrade is verified; the block itself is only requested after that.
    replicate_until(&mut writer_replication, &mut reader_replication, || {
        reader.info().length == 1
    })
    .await;
    assert!(
        !reader.has(0),
        "precondition: block 0 is not downloaded yet"
    );

    let block = while_replicating(
        &mut writer_replication,
        &mut reader_replication,
        reader.get(0),
    )
    .await
    .unwrap();
    assert_eq!(block, Some(b"hello".to_vec()));
}

/// Polls one replicator on its own for `duration`, while the other side is not polled, so
/// it handles everything already sent to it but gets no answers back.
async fn replicate_alone_for(replication: &mut Replicator, duration: Duration) {
    if let Ok(result) = tokio::time::timeout(duration, replication).await {
        panic!("replication ended early: {result:?}");
    }
}

/// A peer advertises blocks past the length we have verified, and we are still waiting on the
/// upgrade that would verify them. Requesting such a block means building a request from tree
/// nodes we do not have, so it must wait for the upgrade instead (JS bundles an upgrade into
/// the request). It used to be requested anyway, and replication failed with `Could not read
/// from store tree ... out of bounds`.
#[tokio::test]
async fn blocks_past_our_verified_length_wait_for_the_upgrade() {
    let (writer, reader) = make_writer_reader(&[b"first"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let mut writer_replication = writer.replicate(writer_stream);
    let mut reader_replication = reader.replicate(reader_stream);
    replicate_until(&mut writer_replication, &mut reader_replication, || {
        reader.info().length == 1
    })
    .await;

    writer.append(b"second").await.unwrap();
    writer.append(b"third").await.unwrap();
    // The writer tells the reader it is at 3 and has blocks 1 and 2, but has not yet heard
    // that the reader is at 1, so the reader cannot ask for the upgrade.
    replicate_alone_for(&mut writer_replication, Duration::from_millis(50)).await;
    replicate_alone_for(&mut reader_replication, Duration::from_millis(50)).await;
    // So a request for block 1 reaches the writer ahead of the reader's upgrade request, and
    // its answer arrives before the upgrade that would verify it.
    let mut wants_block_1 = Box::pin(reader.get(1));
    tokio::select! {
        block = &mut wants_block_1 => panic!("block 1 cannot arrive yet: {block:?}"),
        _ = replicate_alone_for(&mut reader_replication, Duration::from_millis(50)) => {}
    }
    assert_eq!(
        reader.info().length,
        1,
        "precondition: the upgrade has not landed"
    );

    let block = while_replicating(
        &mut writer_replication,
        &mut reader_replication,
        wants_block_1,
    )
    .await
    .unwrap();
    assert_eq!(block, Some(b"second".to_vec()));
}

/// A reader that is downloading blocks keeps the writer busy building proofs, and an append
/// then makes the reader ask for an upgrade while a block proof is being built. The writer
/// must still answer the upgrade request. It used to drop any Request that arrived while a
/// proof was being built, and a dropped upgrade request was never re-sent: the reader stayed
/// marked as waiting for an upgrade and stopped following the writer.
#[tokio::test]
async fn an_upgrade_request_that_arrives_while_a_block_proof_is_being_built_is_answered() {
    const INITIAL_BLOCK_COUNT: u64 = 20;
    const APPEND_COUNT: u64 = 20;
    let writer_storage_dir = tempfile::tempdir().unwrap();
    let writer = HypercoreBuilder::new(
        Storage::new_disk(&writer_storage_dir.path().to_path_buf(), false)
            .await
            .unwrap(),
    )
    .build()
    .await
    .unwrap();
    for index in 0..INITIAL_BLOCK_COUNT {
        writer.append(&[index as u8]).await.unwrap();
    }
    let reader = make_replica(&writer).await;
    let _download_everything = reader.download(0..);
    let (writer_stream, reader_stream) = connected_pair();
    let mut writer_replication = writer.replicate(writer_stream);
    let mut reader_replication = reader.replicate(reader_stream);

    for appended in 1..=APPEND_COUNT {
        replicate_until(&mut writer_replication, &mut reader_replication, || {
            reader.info().length == INITIAL_BLOCK_COUNT + appended - 1
        })
        .await;
        // Both replicators are idle here, and may be paused partway through reading a block
        // from the writer's disk. The append must not wait on them.
        tokio::time::timeout(Duration::from_secs(5), writer.append(b"appended"))
            .await
            .expect("the append waited on a paused replicator's disk read")
            .unwrap();
    }
    replicate_until(&mut writer_replication, &mut reader_replication, || {
        reader.info().length == INITIAL_BLOCK_COUNT + APPEND_COUNT
    })
    .await;
}

/// A writer with `count` one-byte blocks (`[0]`, `[1]`, ...) and a blank reader of it.
async fn make_writer_with_blocks_and_reader(count: u8) -> (Hypercore, Hypercore) {
    let data: Vec<Vec<u8>> = (0..count).map(|i| vec![i]).collect();
    let slices: Vec<&[u8]> = data.iter().map(|d| d.as_slice()).collect();
    make_writer_reader(&slices).await
}

/// Which of blocks `0..length` `core` stores locally.
fn local_blocks(core: &Hypercore, length: u64) -> Vec<u64> {
    (0..length).filter(|&index| core.has(index)).collect()
}

/// `Download::done` with a deadline, so a broken download fails the test instead of hanging it.
async fn download_done_within_5s(download: &hypercore::replication::Download) {
    tokio::time::timeout(Duration::from_secs(5), download.done())
        .await
        .unwrap_or_else(|_| panic!("timed out downloading {:?}", download.range()))
        .unwrap();
}

/// A bounded download fetches its blocks, and only those, with no `get` at all. `done` drives
/// the replicator attached to the reader while it waits, as `get` does.
#[tokio::test]
async fn download_fetches_a_bounded_range_without_gets() {
    let (writer, reader) = make_writer_with_blocks_and_reader(10).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    let download = reader.download(2..7);
    download_done_within_5s(&download).await;

    for index in 2..7 {
        assert!(reader.has(index), "block {index} was not downloaded");
        assert_eq!(
            reader
                .get_with_options(index, GetOptions::offline())
                .await
                .unwrap(),
            Some(vec![index as u8])
        );
    }
    assert_eq!(local_blocks(&reader, 10), (2..7).collect::<Vec<_>>());
    writer_rep.abort();
}

/// A reader that read from the middle of the core first still gets the blocks before it.
#[tokio::test]
async fn download_fills_the_blocks_before_the_first_one_read() {
    let (writer, reader) = make_writer_with_blocks_and_reader(10).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    reader.attach_replicator(reader.replicate(reader_stream));

    let block_5 = tokio::time::timeout(Duration::from_secs(5), reader.get(5))
        .await
        .expect("timed out getting block 5")
        .unwrap();
    assert_eq!(block_5, Some(vec![5]));

    let download = reader.download(0..10);
    download_done_within_5s(&download).await;
    assert_eq!(local_blocks(&reader, 10), (0..10).collect::<Vec<_>>());
    writer_rep.abort();
}

/// A download without an end keeps fetching blocks the writer appends later: what a seeder
/// holds to keep a full copy of a feed.
#[tokio::test]
async fn download_without_an_end_follows_appends() {
    let (writer, reader) = make_writer_with_blocks_and_reader(3).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let reader_rep = tokio::spawn(reader.replicate(reader_stream));

    let _download_everything = reader.download(0..);
    wait_for_length(&reader, 3).await;
    for appended in 3u8..8 {
        writer.append(&[appended]).await.unwrap();
    }
    wait_for_length(&reader, 8).await;

    writer_rep.abort();
    reader_rep.abort();
}

/// With two peers that both have every block, a download still completes. Each block is
/// claimed by one peer at a time (see the claim unit test in `src/replication/mod.rs`).
#[tokio::test(flavor = "multi_thread")]
async fn download_from_two_peers() {
    const BLOCKS: u8 = 100;
    let (writer, reader) = make_writer_with_blocks_and_reader(BLOCKS).await;
    let seeder = make_replica(&writer).await;

    let (writer_to_seeder, seeder_to_writer) = connected_pair();
    let writer_seeder_rep = tokio::spawn(writer.replicate(writer_to_seeder));
    let seeder_writer_rep = tokio::spawn(seeder.replicate(seeder_to_writer));
    let seeder_download = seeder.download(0..BLOCKS as u64);
    tokio::time::timeout(Duration::from_secs(5), seeder_download.done())
        .await
        .expect("timed out seeding")
        .unwrap();

    let (writer_to_reader, reader_to_writer) = connected_pair();
    let (seeder_to_reader, reader_to_seeder) = connected_pair();
    let writer_reader_rep = tokio::spawn(writer.replicate(writer_to_reader));
    let seeder_reader_rep = tokio::spawn(seeder.replicate(seeder_to_reader));
    let reader_rep = tokio::spawn(
        reader
            .replicator()
            .with_connection(reader_to_writer)
            .with_connection(reader_to_seeder),
    );

    let download = reader.download(0..BLOCKS as u64);
    download_done_within_5s(&download).await;
    for index in 0..BLOCKS as u64 {
        assert_eq!(
            reader
                .get_with_options(index, GetOptions::offline())
                .await
                .unwrap(),
            Some(vec![index as u8])
        );
    }

    for rep in [
        writer_seeder_rep,
        seeder_writer_rep,
        writer_reader_rep,
        seeder_reader_rep,
        reader_rep,
    ] {
        rep.abort();
    }
}

/// Dropping a `Download` stops new requests for its blocks. Only those already on the wire
/// (at most one window's worth) still arrive.
#[tokio::test]
async fn dropping_a_download_stops_it() {
    const BLOCKS: u8 = 200;
    let (writer, reader) = make_writer_with_blocks_and_reader(BLOCKS).await;
    let (writer_stream, reader_stream) = connected_pair();
    let mut writer_replication = writer.replicate(writer_stream);
    let mut reader_replication = reader.replicate(reader_stream);

    let download = reader.download(0..BLOCKS as u64);
    replicate_until(&mut writer_replication, &mut reader_replication, || {
        reader.has(0)
    })
    .await;
    drop(download);
    while_replicating(
        &mut writer_replication,
        &mut reader_replication,
        tokio::time::sleep(Duration::from_millis(200)),
    )
    .await;

    let downloaded = local_blocks(&reader, BLOCKS as u64).len();
    // Block 0, which was in when the download was dropped, plus at most
    // `MAX_BLOCK_REQUESTS_IN_FLIGHT_PER_PEER` (16) requests still outstanding.
    assert!(
        (1..=17).contains(&downloaded),
        "{downloaded} blocks arrived after the download was dropped"
    );
}

/// A seeder holding a full copy of `writer`'s core, copied over a connection that is then closed.
async fn make_full_seeder(writer: &Hypercore) -> Hypercore {
    let seeder = make_replica(writer).await;
    let (writer_side, seeder_side) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_side));
    let seeder_rep = tokio::spawn(seeder.replicate(seeder_side));
    download_done_within_5s(&seeder.download(0..writer.info().length)).await;
    writer_rep.abort();
    seeder_rep.abort();
    seeder
}

/// Poll until `core` stores exactly `expected` of blocks `0..length`, or fail after 5 seconds.
async fn wait_for_local_blocks(core: &Hypercore, length: u64, expected: &[u64]) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while local_blocks(core, length) != expected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "local blocks stuck at {:?}, expected {expected:?}",
            local_blocks(core, length)
        )
    });
}

/// A peer asked for a block it advertised but no longer has answers `NoData`, so the block is
/// asked of another peer at once instead of waiting on the first. The seeder advertises block 5
/// when the reader connects and clears it afterwards (`clear` doesn't tell peers). It used to
/// answer nothing, and the reader's claim on block 5 kept every other peer from being asked.
#[tokio::test]
async fn a_peer_that_cannot_serve_a_block_answers_no_data_and_another_peer_is_asked() {
    let (writer, reader) = make_writer_with_blocks_and_reader(10).await;
    let seeder = make_full_seeder(&writer).await;

    let (seeder_side, reader_side) = connected_pair();
    let seeder_rep = tokio::spawn(seeder.replicate(seeder_side));
    let reader_seeder_rep = tokio::spawn(reader.replicate(reader_side));
    // The seeder's Range (all 10 blocks) arrives with its first Synchronize, before the upgrade.
    tokio::time::timeout(Duration::from_secs(5), async {
        while reader.info().length < 10 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the reader never learned the seeder's length");
    seeder.clear(5, 6).await.unwrap();

    let download = reader.download(0..10);
    let all_but_block_5: Vec<u64> = (0..10).filter(|&index| index != 5).collect();
    wait_for_local_blocks(&reader, 10, &all_but_block_5).await;

    // Only the writer has block 5. Well inside the request timeout, so `NoData` is what frees it.
    let (writer_side, reader_side) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_side));
    let reader_writer_rep = tokio::spawn(reader.replicate(reader_side));
    download_done_within_5s(&download).await;

    for rep in [seeder_rep, reader_seeder_rep, writer_rep, reader_writer_rep] {
        rep.abort();
    }
}

/// A peer that stops answering without closing the connection: its requests time out and are
/// asked of another peer. Its side of the connection is simply never polled again. The clock is
/// paused, so the 20 s timeout passes as soon as everything else is idle.
#[tokio::test(start_paused = true)]
async fn block_requests_a_silent_peer_never_answers_time_out_and_go_to_another_peer() {
    let (writer, reader) = make_writer_with_blocks_and_reader(10).await;
    let seeder = make_full_seeder(&writer).await;

    let (seeder_side, reader_side) = connected_pair();
    let mut seeder_replication = seeder.replicate(seeder_side);
    let reader_seeder_rep = tokio::spawn(reader.replicate(reader_side));
    // Poll the seeder until the reader has heard what it has, then never again.
    tokio::select! {
        result = &mut seeder_replication => panic!("seeder replication ended: {result:?}"),
        _ = async {
            while reader.info().length < 10 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        } => {}
    }
    let started = tokio::time::Instant::now();
    let download = reader.download(0..10);
    // Let the reader send its requests to the silent seeder before the writer appears.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        local_blocks(&reader, 10).is_empty(),
        "precondition: the silent seeder served nothing"
    );

    let (writer_side, reader_side) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_side));
    let reader_writer_rep = tokio::spawn(reader.replicate(reader_side));
    tokio::time::timeout(Duration::from_secs(60), download.done())
        .await
        .expect("blocks requested from the silent seeder were never asked of the writer")
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_secs(20),
        "finished in {:?}, before any request could have timed out",
        started.elapsed()
    );

    drop(seeder_replication);
    for rep in [reader_seeder_rep, writer_rep, reader_writer_rep] {
        rep.abort();
    }
}

/// A peer missing a block in the middle still advertises, and serves, the blocks after it. It
/// used to advertise only its contiguous prefix, so a reader that had streamed part of a feed
/// could serve none of it to peers that connected later.
#[tokio::test]
async fn a_peer_with_a_gap_advertises_the_blocks_after_it() {
    let (writer, reader) = make_writer_with_blocks_and_reader(10).await;
    let seeder = make_full_seeder(&writer).await;
    seeder.clear(5, 6).await.unwrap();

    let (seeder_side, reader_side) = connected_pair();
    let seeder_rep = tokio::spawn(seeder.replicate(seeder_side));
    let reader_rep = tokio::spawn(reader.replicate(reader_side));
    download_done_within_5s(&reader.download(6..10)).await;
    assert_eq!(local_blocks(&reader, 10), vec![6, 7, 8, 9]);

    seeder_rep.abort();
    reader_rep.abort();
}

/// When the other side of a connection goes away, the replicator for it ends and the peer
/// leaves the count, rather than both waiting forever. Here the writer's end is dropped
/// outright, as when its task is aborted.
#[tokio::test]
async fn a_replicator_ends_when_its_peer_goes_away() {
    let (writer, reader) = make_writer_reader(&[b"hello"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let writer_rep = tokio::spawn(writer.replicate(writer_stream));
    let reader_rep = tokio::spawn(reader.replicate(reader_stream));
    // The two are talking once the reader has learned the writer's length, which replicators
    // exchange on their own; no block is fetched without being asked for.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while reader.info().length < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the reader never synced"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(reader.peer_count(), 1);

    writer_rep.abort();
    tokio::time::timeout(Duration::from_secs(3), reader_rep)
        .await
        .expect("the reader's replicator never ended after its peer went away")
        .expect("the replicator task should not panic")
        .expect("a peer going away is not an error");
    assert_eq!(reader.peer_count(), 0);
}

/// The event channel holds 32 events, so a replicator not polled during more appends than that
/// misses some. Its peer must still learn of every block, or it never asks for them.
#[tokio::test]
async fn blocks_appended_while_a_replicator_is_not_polled_are_all_announced() {
    const APPENDS: u64 = 100;
    let (writer, reader) = make_writer_reader(&[b"first"]).await;
    let (writer_stream, reader_stream) = connected_pair();
    let mut writer_replication = writer.replicate(writer_stream);
    let reader_replication = tokio::spawn(reader.replicate(reader_stream));
    let first_block = reader.download(0..1);
    tokio::select! {
        _ = download_done_within_5s(&first_block) => {}
        _ = &mut writer_replication => panic!("the writer's replication ended"),
    }

    for index in 0..APPENDS {
        writer.append(&index.to_le_bytes()).await.unwrap();
    }

    let everything = reader.download(0..APPENDS + 1);
    tokio::select! {
        _ = download_done_within_5s(&everything) => {}
        _ = &mut writer_replication => panic!("the writer's replication ended"),
    }
    reader_replication.abort();
}

/// A block that has arrived but is still being written to disk is not asked for again. Each used to
/// be sent twice.
#[tokio::test]
async fn blocks_being_stored_are_not_requested_again() {
    const BLOCK_COUNT: u64 = 40;
    const BLOCK_SIZE: u64 = 64 * 1024;
    let block = vec![7; BLOCK_SIZE as usize];
    let blocks = vec![block.as_slice(); BLOCK_COUNT as usize];
    let (writer, _) = make_writer_reader(&blocks).await;
    // On disk, so that storing a block takes a while.
    let reader_storage_dir = tempfile::tempdir().unwrap();
    let reader_storage = Storage::new_disk(&reader_storage_dir.path().to_path_buf(), false)
        .await
        .unwrap();
    let reader = HypercoreBuilder::new(reader_storage)
        .key_pair(PartialKeypair {
            public: writer.key_pair().unwrap().public,
            secret: None,
        })
        .build()
        .await
        .unwrap();

    // A connection through a relay, which counts the bytes.
    let (writer_end, mut relay_writer_end) = tokio::io::duplex(BLOCK_SIZE as usize);
    let (reader_end, mut relay_reader_end) = tokio::io::duplex(BLOCK_SIZE as usize);
    let relay = tokio::spawn(async move {
        tokio::io::copy_bidirectional(&mut relay_writer_end, &mut relay_reader_end).await
    });
    let (writer_stream, reader_stream) = encrypted_pair(writer_end, reader_end);
    let writer_replication = tokio::spawn(writer.replicate(writer_stream));
    let reader_replication = tokio::spawn(reader.replicate(reader_stream));
    download_done_within_5s(&reader.download(0..BLOCK_COUNT)).await;

    writer_replication.abort();
    reader_replication.abort();
    let (bytes_from_writer, _) = relay.await.unwrap().unwrap();
    let blocks_sent = bytes_from_writer / BLOCK_SIZE;
    assert_eq!(blocks_sent, BLOCK_COUNT, "{bytes_from_writer} bytes sent");
}

/// A writable core whose key is its manifest hash, and the manifest.
async fn make_manifest_writer(storage: Storage) -> (Hypercore, Manifest) {
    let signing_key = generate_signing_key();
    let manifest = Manifest::default_signer(signing_key.verifying_key().to_bytes());
    let writer = HypercoreBuilder::new(storage)
        .key_pair(PartialKeypair {
            public: signing_key.verifying_key(),
            secret: Some(signing_key),
        })
        .manifest(manifest.clone())
        .build()
        .await
        .unwrap();
    (writer, manifest)
}

async fn make_manifest_reader(manifest: &Manifest) -> Hypercore {
    HypercoreBuilder::new(Storage::new_memory().await.unwrap())
        .manifest(manifest.clone())
        .build()
        .await
        .unwrap()
}

/// A reader given the manifest replicates a core whose key is its manifest hash, from the writer
/// and then from another reader, which serves the writer's signature as it received it.
#[tokio::test]
async fn a_manifest_hash_core_replicates_to_readers_with_its_manifest() {
    let (writer, manifest) = make_manifest_writer(Storage::new_memory().await.unwrap()).await;
    writer.append(b"hello").await.unwrap();
    let reader = make_manifest_reader(&manifest).await;
    assert_eq!(writer.key(), manifest.hash().unwrap());
    assert_eq!(reader.key(), writer.key());
    assert!(!reader.info().writeable);
    assert_eq!(
        get_via_attached_replicator(&writer, &reader).await,
        Some(b"hello".to_vec())
    );

    let second_reader = make_manifest_reader(&manifest).await;
    assert_eq!(
        get_via_attached_replicator(&reader, &second_reader).await,
        Some(b"hello".to_vec())
    );
}

/// Reopening finds the key and manifest in storage: from unflushed oplog entries as well as from
/// a flushed header, and the core goes on signing as before.
#[tokio::test]
async fn a_manifest_hash_core_reopens_as_itself() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let storage = || async { Storage::new_disk(&path, false).await.unwrap() };
    let (writer, manifest) = make_manifest_writer(storage().await).await;
    writer.append(b"hello").await.unwrap();
    drop(writer);

    for length_before in 1..10 {
        let reopened = HypercoreBuilder::new(storage().await)
            .open(true)
            .build()
            .await
            .unwrap();
        assert_eq!(reopened.key(), manifest.hash().unwrap());
        assert_eq!(reopened.info().length, length_before);
        let reader = make_manifest_reader(&manifest).await;
        assert_eq!(
            get_via_attached_replicator(&reopened, &reader).await,
            Some(b"hello".to_vec())
        );
        reopened.append(b"more").await.unwrap();
    }
}

#[tokio::test]
async fn a_manifest_must_fit_its_key_pair_and_storage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let storage = || async { Storage::new_disk(&path, false).await.unwrap() };
    let (writer, manifest) = make_manifest_writer(storage().await).await;
    drop(writer);

    let other_signing_key = generate_signing_key();
    let other_manifest = Manifest::default_signer(other_signing_key.verifying_key().to_bytes());
    let other_key_pair = PartialKeypair {
        public: other_signing_key.verifying_key(),
        secret: Some(other_signing_key),
    };
    let rejected = [
        HypercoreBuilder::new(Storage::new_memory().await.unwrap())
            .key_pair(other_key_pair)
            .manifest(manifest.clone()),
        HypercoreBuilder::new(storage().await).manifest(other_manifest),
        HypercoreBuilder::new(storage().await)
            .manifest(manifest.clone())
            .open(true),
    ];
    for builder in rejected {
        let error = builder.build().await.unwrap_err();
        assert!(
            matches!(error, HypercoreError::BadArgument { .. }),
            "{error}"
        );
    }
    HypercoreBuilder::new(storage().await)
        .manifest(manifest)
        .build()
        .await
        .unwrap();
}

async fn make_key_only_reader(storage: Storage, key: [u8; 32]) -> Hypercore {
    HypercoreBuilder::new(storage)
        .key(key)
        .build()
        .await
        .unwrap()
}

/// The manifest travels with the core: to a reader with only the key, and from it to the next.
#[tokio::test]
async fn a_key_only_reader_learns_the_manifest_and_passes_it_on() {
    let (writer, manifest) = make_manifest_writer(Storage::new_memory().await.unwrap()).await;
    writer.append(b"hello").await.unwrap();

    let reader = make_key_only_reader(Storage::new_memory().await.unwrap(), writer.key()).await;
    assert_eq!(reader.manifest(), None);
    assert!(reader.key_pair().is_none());
    assert!(matches!(
        reader.append(b"not mine").await,
        Err(HypercoreError::NotWritable)
    ));
    let block = get_via_attached_replicator(&writer, &reader).await;
    assert_eq!(block.as_deref(), Some(&b"hello"[..]));
    assert_eq!(reader.manifest(), Some(manifest.clone()));

    let second_reader =
        make_key_only_reader(Storage::new_memory().await.unwrap(), writer.key()).await;
    let block = get_via_attached_replicator(&reader, &second_reader).await;
    assert_eq!(block.as_deref(), Some(&b"hello"[..]));
    assert_eq!(second_reader.manifest(), Some(manifest));
}

#[tokio::test]
async fn a_key_only_reader_replicates_a_compat_core() {
    let (writer, _) = make_writer_reader(&[b"hello"]).await;
    let reader = make_key_only_reader(Storage::new_memory().await.unwrap(), writer.key()).await;
    let block = get_via_attached_replicator(&writer, &reader).await;
    assert_eq!(block.as_deref(), Some(&b"hello"[..]));
    assert_eq!(reader.manifest(), writer.manifest());
}

/// Reopened before it has heard from a peer, a key-only core still has its key and can still
/// learn the manifest; reopened after, it has the manifest.
#[tokio::test]
async fn a_key_only_reader_reopens_as_itself() {
    let dir = tempfile::tempdir().unwrap();
    let storage = || async {
        Storage::new_disk(&dir.path().to_path_buf(), false)
            .await
            .unwrap()
    };
    let (writer, manifest) = make_manifest_writer(Storage::new_memory().await.unwrap()).await;
    writer.append(b"hello").await.unwrap();
    drop(make_key_only_reader(storage().await, writer.key()).await);

    let reader = HypercoreBuilder::new(storage().await)
        .open(true)
        .build()
        .await
        .unwrap();
    assert_eq!(reader.key(), writer.key());
    assert_eq!(reader.manifest(), None);
    get_via_attached_replicator(&writer, &reader).await.unwrap();
    drop(reader);

    let reader = make_key_only_reader(storage().await, writer.key()).await;
    assert_eq!(reader.manifest(), Some(manifest));
    assert_eq!(reader.get(0).await.unwrap().as_deref(), Some(&b"hello"[..]));
    drop(reader);

    let another_key = HypercoreBuilder::new(storage().await).key([1; 32]).build();
    assert!(another_key.await.is_err());
}

/// An upgrade of `writer`'s whole core, as a peer would send it, with `manifest`.
async fn proof_with_manifest(
    writer: &Hypercore,
    manifest: Option<Manifest>,
) -> hypercore_schema::Proof {
    let upgrade = hypercore_schema::RequestUpgrade {
        start: 0,
        length: writer.info().length,
    };
    let proof = writer.create_proof(None, None, None, Some(upgrade)).await;
    hypercore_schema::Proof {
        manifest,
        ..proof.unwrap().unwrap()
    }
}

/// Whoever we ask for the manifest, it has to be the one the key commits to, and it is kept only
/// if the upgrade it came with verifies.
#[tokio::test]
async fn a_key_only_reader_rejects_another_cores_manifest_and_signature() {
    let (writer, manifest) = make_manifest_writer(Storage::new_memory().await.unwrap()).await;
    writer.append(b"hello").await.unwrap();
    let (forger, forged_manifest) =
        make_manifest_writer(Storage::new_memory().await.unwrap()).await;
    forger.append(b"forged").await.unwrap();

    let reader = make_key_only_reader(Storage::new_memory().await.unwrap(), writer.key()).await;
    for proof in [
        proof_with_manifest(&forger, Some(forged_manifest)).await,
        proof_with_manifest(&forger, Some(manifest.clone())).await,
        proof_with_manifest(&forger, None).await,
        proof_with_manifest(&writer, None).await,
    ] {
        assert!(reader.verify_and_apply_proof(proof).await.is_err());
        assert_eq!(reader.manifest(), None);
        assert_eq!(reader.info().length, 0);
    }

    let proof = proof_with_manifest(&writer, Some(manifest.clone())).await;
    assert!(reader.verify_and_apply_proof(proof).await.unwrap());
    assert_eq!(reader.manifest(), Some(manifest));
    assert_eq!(reader.info().length, 1);
}

/// The header, manifest included, has a fixed size slot on disk. Too large a manifest must not
/// write over what follows it.
#[tokio::test]
async fn a_manifest_too_large_for_the_header_is_an_error() {
    let public = generate_signing_key().verifying_key().to_bytes();
    let mut manifest = Manifest::default_signer(public);
    manifest.version = 2;
    manifest.user_data = Some(vec![0; 5000]);
    let core = HypercoreBuilder::new(Storage::new_memory().await.unwrap())
        .manifest(manifest)
        .build();
    let error = core.await.unwrap_err().to_string();
    assert!(error.contains("too large"), "{error}");
}

/// Wherever applying the first upgrade is cut short, the core never reopens with a length it
/// verified but without the manifest it verified that with.
#[tokio::test]
async fn the_manifest_is_stored_before_what_it_verified() {
    let (writer, manifest) = make_manifest_writer(Storage::new_memory().await.unwrap()).await;
    writer.append(b"hello").await.unwrap();
    let proof = proof_with_manifest(&writer, Some(manifest)).await;

    let mut polls_before_interruption = 0;
    loop {
        let dir = tempfile::tempdir().unwrap();
        let storage = || async {
            Storage::new_disk(&dir.path().to_path_buf(), false)
                .await
                .unwrap()
        };
        let reader = make_key_only_reader(storage().await, writer.key()).await;
        let mut applying = Box::pin(reader.verify_and_apply_proof(proof.clone()));
        let mut finished = false;
        for _ in 0..polls_before_interruption {
            if futures::poll!(applying.as_mut()).is_ready() {
                finished = true;
                break;
            }
            // Let the storage operation it waits on complete.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(applying);
        drop(reader);

        let reopened = make_key_only_reader(storage().await, writer.key()).await;
        assert!(
            reopened.info().length == 0 || reopened.manifest().is_some(),
            "interrupted after {polls_before_interruption} polls"
        );
        if finished {
            break;
        }
        polls_before_interruption += 1;
    }
    assert!(polls_before_interruption > 1);
}

/// Poll `condition` every few milliseconds until it holds, for up to 5 seconds.
async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting until {what}"));
}

/// A writer follows how much of a range each reader has, by what the readers announce.
#[tokio::test]
async fn peer_block_counts_follow_a_download() {
    let (writer, reader) = make_writer_with_blocks_and_reader(10).await;
    assert!(writer.peer_block_counts(0..10).is_empty());

    let (writer_stream, reader_stream) = connected_pair();
    let writer_replication = tokio::spawn(writer.replicate(writer_stream));
    let reader_replication = tokio::spawn(reader.replicate(reader_stream));
    let counts = |range| -> Vec<u64> {
        let counts = writer.peer_block_counts(range);
        counts.iter().map(|peer| peer.block_count).collect()
    };
    wait_until("the reader is connected", || counts(0..10) == [0]).await;

    let first_blocks = reader.download(2..6);
    download_done_within_5s(&first_blocks).await;
    wait_until("the reader has 4 blocks", || counts(0..10) == [4]).await;
    assert_eq!(counts(0..4), [2]);
    assert_eq!(counts(5..5), [0]);

    let all_blocks = reader.download(0..10);
    download_done_within_5s(&all_blocks).await;
    wait_until("the reader has everything", || counts(0..10) == [10]).await;

    reader_replication.abort();
    wait_until("the reader is gone", || counts(0..10).is_empty()).await;
    writer_replication.abort();
}

/// The prologue that fixes `source`'s blocks as they are now.
fn prologue_of(source: &Hypercore) -> Prologue {
    Prologue {
        hash: source.tree_hash(),
        length: source.info().length,
    }
}

/// The manifest of a core that holds `prologue` and nothing else, as JS hypercore 11 makes from
/// `{ prologue }`.
fn manifest_without_a_signer(prologue: Prologue) -> Manifest {
    Manifest {
        quorum: 0,
        signers: vec![],
        prologue: Some(prologue),
        ..Manifest::default_signer([0; 32])
    }
}

async fn make_core_from_manifest(storage: Storage, manifest: &Manifest) -> Hypercore {
    HypercoreBuilder::new(storage)
        .manifest(manifest.clone())
        .build()
        .await
        .unwrap()
}

/// Every block of `server`'s core, read by `reader` while the two replicate.
async fn get_all_via_attached_replicator(server: &Hypercore, reader: &Hypercore) -> Vec<Vec<u8>> {
    let (server_stream, reader_stream) = connected_pair();
    let server_replication = tokio::spawn(server.replicate(server_stream));
    reader.attach_replicator(reader.replicate(reader_stream));
    let mut blocks = vec![];
    for index in 0..server.info().length {
        let block = tokio::time::timeout(Duration::from_secs(5), reader.get(index))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for block {index}"))
            .unwrap();
        blocks.push(block.unwrap_or_else(|| panic!("block {index} is missing")));
    }
    server_replication.abort();
    blocks
}

async fn blocks_of(core: &Hypercore) -> Vec<Vec<u8>> {
    let mut blocks = vec![];
    for index in 0..core.info().length {
        let options = GetOptions::offline();
        blocks.push(
            core.get_with_options(index, options)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    blocks
}

/// A core without a signer gets its blocks from another core that has them, and no one can add to
/// them.
#[tokio::test]
async fn a_core_without_a_signer_holds_the_prologue_it_copies() {
    let (source, _) = make_writer_reader(&[b"a", b"b", b"c"]).await;
    let manifest = manifest_without_a_signer(prologue_of(&source));
    let core = make_core_from_manifest(Storage::new_memory().await.unwrap(), &manifest).await;
    assert_eq!(core.key(), manifest.hash().unwrap());
    assert!(core.key_pair().is_none());
    assert_eq!(core.info().length, 0);

    core.copy_prologue(&source).await.unwrap();
    assert_eq!(blocks_of(&core).await, [b"a", b"b", b"c"]);
    assert_eq!(core.info().contiguous_length, 3);
    assert!(!core.info().writeable);
    assert!(matches!(
        core.append(b"d").await,
        Err(HypercoreError::NotWritable)
    ));

    // The copy is its own, and copying again changes nothing.
    source.append(b"d").await.unwrap();
    core.copy_prologue(&source).await.unwrap();
    assert_eq!(core.info().length, 3);
}

/// The source may go on after the prologue, as when it has grown since. The copy stops where the
/// prologue does.
#[tokio::test]
async fn a_prologue_is_copied_from_a_longer_source() {
    let blocks: [&[u8]; 6] = [b"a", b"b", b"c", b"d", b"e", b"f"];
    for prologue_length in 1..blocks.len() {
        let prologue_blocks = &blocks[..prologue_length];
        let (prologue_source, _) = make_writer_reader(prologue_blocks).await;
        let manifest = manifest_without_a_signer(prologue_of(&prologue_source));
        let core = make_core_from_manifest(Storage::new_memory().await.unwrap(), &manifest).await;

        let (longer_source, _) = make_writer_reader(&blocks).await;
        core.copy_prologue(&longer_source)
            .await
            .unwrap_or_else(|error| panic!("a prologue of {prologue_length} blocks: {error}"));
        assert_eq!(blocks_of(&core).await, prologue_blocks);
        assert_eq!(core.tree_hash(), prologue_source.tree_hash());
    }
}

#[tokio::test]
async fn a_prologue_is_copied_only_from_the_blocks_it_names() {
    let (source, _) = make_writer_reader(&[b"a", b"b", b"c"]).await;
    let manifest = manifest_without_a_signer(prologue_of(&source));
    let core = make_core_from_manifest(Storage::new_memory().await.unwrap(), &manifest).await;

    let (other, _) = make_writer_reader(&[b"a", b"b", b"x"]).await;
    let error = core.copy_prologue(&other).await.unwrap_err();
    assert!(
        matches!(error, HypercoreError::InvalidChecksum { .. }),
        "{error}"
    );
    let (shorter, _) = make_writer_reader(&[b"a", b"b"]).await;
    let error = core.copy_prologue(&shorter).await.unwrap_err();
    assert!(
        matches!(error, HypercoreError::BadArgument { .. }),
        "{error}"
    );
    let error = other.copy_prologue(&source).await.unwrap_err();
    assert!(
        matches!(error, HypercoreError::BadArgument { .. }),
        "{error}"
    );

    // Part of the prologue cannot be checked against its hash.
    let part = hypercore_schema::RequestUpgrade {
        start: 0,
        length: 2,
    };
    let proof = source.create_proof(None, None, None, Some(part)).await;
    let error = core
        .verify_and_apply_proof(proof.unwrap().unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(error, HypercoreError::InvalidOperation { .. }),
        "{error}"
    );
    assert_eq!(core.info().length, 0);
}

/// Peers get a core without a signer from its key alone, as they do any other.
#[tokio::test]
async fn a_core_without_a_signer_replicates_to_readers_with_only_its_key() {
    let (source, _) = make_writer_reader(&[b"a", b"b", b"c"]).await;
    let manifest = manifest_without_a_signer(prologue_of(&source));
    let core = make_core_from_manifest(Storage::new_memory().await.unwrap(), &manifest).await;
    core.copy_prologue(&source).await.unwrap();

    let reader = make_key_only_reader(Storage::new_memory().await.unwrap(), core.key()).await;
    assert_eq!(
        get_all_via_attached_replicator(&core, &reader).await,
        [b"a", b"b", b"c"]
    );
    assert_eq!(reader.manifest(), Some(manifest.clone()));
    let second_reader =
        make_key_only_reader(Storage::new_memory().await.unwrap(), core.key()).await;
    assert_eq!(
        get_all_via_attached_replicator(&reader, &second_reader).await,
        [b"a", b"b", b"c"]
    );
}

#[tokio::test]
async fn a_core_without_a_signer_reopens_from_disk() {
    let (source, _) = make_writer_reader(&[b"a", b"b"]).await;
    let manifest = manifest_without_a_signer(prologue_of(&source));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let storage = || async { Storage::new_disk(&path, false).await.unwrap() };
    let core = make_core_from_manifest(storage().await, &manifest).await;
    core.copy_prologue(&source).await.unwrap();
    drop(core);

    let reopened = HypercoreBuilder::new(storage().await)
        .open(true)
        .build()
        .await
        .unwrap();
    assert_eq!(reopened.key(), manifest.hash().unwrap());
    assert_eq!(reopened.manifest(), Some(manifest));
    assert_eq!(blocks_of(&reopened).await, [b"a", b"b"]);
}

/// With a signer as well, the core can go on after its prologue, but not start before it.
#[tokio::test]
async fn a_signer_appends_after_the_prologue() {
    let (source, _) = make_writer_reader(&[b"a", b"b"]).await;
    let signing_key = generate_signing_key();
    let public = signing_key.verifying_key();
    let manifest = Manifest {
        prologue: Some(prologue_of(&source)),
        ..Manifest::default_signer(public.to_bytes())
    };
    let core = HypercoreBuilder::new(Storage::new_memory().await.unwrap())
        .manifest(manifest.clone())
        .key_pair(PartialKeypair {
            public,
            secret: Some(signing_key),
        })
        .build()
        .await
        .unwrap();
    let error = core.append(b"too early").await.unwrap_err();
    assert!(
        matches!(error, HypercoreError::InvalidOperation { .. }),
        "{error}"
    );

    core.copy_prologue(&source).await.unwrap();
    core.append(b"c").await.unwrap();
    let reader = make_key_only_reader(Storage::new_memory().await.unwrap(), core.key()).await;
    assert_eq!(
        get_all_via_attached_replicator(&core, &reader).await,
        [b"a", b"b", b"c"]
    );
}

/// A replica keeps a core without a signer on disk, and serves it once reopened from its key, as a
/// seeder that restarts does.
#[tokio::test]
async fn a_replica_of_a_core_without_a_signer_serves_it_after_reopening() {
    let (source, _) = make_writer_reader(&[b"a", b"b", b"c"]).await;
    let manifest = manifest_without_a_signer(prologue_of(&source));
    let core = make_core_from_manifest(Storage::new_memory().await.unwrap(), &manifest).await;
    core.copy_prologue(&source).await.unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let storage = || async { Storage::new_disk(&path, false).await.unwrap() };
    let replica = make_key_only_reader(storage().await, core.key()).await;
    get_all_via_attached_replicator(&core, &replica).await;
    drop(replica);

    let reopened = make_key_only_reader(storage().await, core.key()).await;
    assert_eq!(reopened.manifest(), Some(manifest));
    assert_eq!(reopened.info().length, 3);
    let reader = make_key_only_reader(Storage::new_memory().await.unwrap(), core.key()).await;
    assert_eq!(
        get_all_via_attached_replicator(&reopened, &reader).await,
        [b"a", b"b", b"c"]
    );
}

/// A peer may want cores that we are not replicating. It is told that we do not have them, and the
/// core that we do replicate still works on the same connection.
#[tokio::test]
async fn a_channel_for_another_core_is_refused() {
    let (writer, _) = make_writer_reader(&[b"hello"]).await;
    // The writer waits for the peer to open, as only the side that connected opens by itself.
    let (peer_stream, writer_stream) = connected_pair();
    let _replicating = tokio::spawn(writer.replicate(writer_stream));
    let mut peer = Protocol::new(Box::new(peer_stream));
    let other_key = [7; 32];
    peer.open(other_key).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut next_event = async || peer.next().await.unwrap().unwrap();
        assert!(matches!(next_event().await, Event::Handshake(_)));
        assert_eq!(next_event().await, Event::Close(discovery_key(&other_key)));
        peer.open(writer.key()).await.unwrap();
        let opened = peer.next().await.unwrap().unwrap();
        assert!(
            matches!(&opened, Event::Channel(channel) if *channel.key() == writer.key()),
            "{opened:?}"
        );
    })
    .await
    .expect("the writer never answered");
}
