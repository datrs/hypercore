//! Tests that make proofs by hand, as a peer would send them. The proof API (`create_proof`,
//! `verify_and_apply_proof`, `missing_nodes_from_merkle_tree_index`) is internal, so these live in
//! the crate rather than in `tests/`.
use std::time::Duration;

use anyhow::Result;
use hypercore_handshake::{
    Cipher, CipherTrait,
    state_machine::{SecStream, hc_specific::generate_keypair},
};
use hypercore_schema::{Proof, RequestBlock, RequestUpgrade};
use tempfile::Builder;
use tokio_util::compat::TokioAsyncReadCompatExt;
use uint24le_framing::Uint24LELengthPrefixedFraming;

use crate::{Hypercore, HypercoreBuilder, PartialKeypair, Storage};

/// A proof of block `index` of `source`, with the nodes `reader` is missing, and `upgrade` if given.
async fn block_proof(
    source: &Hypercore,
    reader: &Hypercore,
    index: u64,
    upgrade: Option<RequestUpgrade>,
) -> Result<Proof> {
    let nodes = reader
        .inner
        .missing_nodes_from_merkle_tree_index(index * 2)
        .await?;
    let block = Some(RequestBlock { index, nodes });
    Ok(source
        .inner
        .create_proof(block, None, None, upgrade)
        .await?
        .expect("the source has the block"))
}

/// An upgrade of `source` to `length`, with no block.
async fn upgrade_proof(source: &Hypercore, length: u64) -> Result<Proof> {
    let upgrade = RequestUpgrade { start: 0, length };
    Ok(source
        .inner
        .create_proof(None, None, None, Some(upgrade))
        .await?
        .expect("the source has what was asked for"))
}

/// What a reader of `writer` is made with.
fn public_key_only(writer: &Hypercore) -> PartialKeypair {
    PartialKeypair {
        public: writer.key_pair().public,
        secret: None,
    }
}

/// A writer with `data` and a blank reader with the same public key.
async fn make_writer_reader(data: &[&[u8]]) -> Result<(Hypercore, Hypercore)> {
    let writer = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    for block in data {
        writer.append(block).await?;
    }
    let reader = HypercoreBuilder::new(Storage::new_memory().await?)
        .key_pair(public_key_only(&writer))
        .build()
        .await?;
    Ok((writer, reader))
}

/// A pair of connected in-memory encrypted streams.
fn connected_pair() -> (impl CipherTrait + 'static, impl CipherTrait + 'static) {
    let (a_b, b_a) = tokio::io::duplex(64 * 1024);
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
                .key_pair(public_key_only(&writer))
                .build()
                .await?;
        let upgrade = RequestUpgrade {
            start: 0,
            length: LENGTH,
        };
        let first = block_proof(&writer, &reader, 1, Some(upgrade)).await?;
        reader.inner.verify_and_apply_proof(first).await?;
        let third = block_proof(&writer, &reader, 3, None).await?;
        reader.inner.verify_and_apply_proof(third).await?;
        let arriving = block_proof(&writer, &reader, 2, None).await?;

        let mut clearing_reader = reader.clone();
        let (cleared, applied) = tokio::join!(
            clearing_reader.clear(1, 2),
            reader.inner.verify_and_apply_proof(arriving)
        );
        cleared?;
        assert!(applied?);
        assert_eq!(reader.get(2).await?, Some(vec![3; 10]), "round {round}");
        assert!(!reader.has(1));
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
        let mut reader = HypercoreBuilder::new(Storage::new_memory().await?)
            .key_pair(public_key_only(&writer))
            .build()
            .await?;
        let upgrade = RequestUpgrade {
            start: 0,
            length: LENGTH,
        };
        let proof = block_proof(&writer, &reader, held, Some(upgrade)).await?;
        assert!(reader.inner.verify_and_apply_proof(proof).await?);
        assert!(reader.has(held));

        reader.clear(held, held + 1).await?;
        assert!(!reader.has(held));
    }
    Ok(())
}

/// A `get` waiting on a block when the reader's replication is spawned (driven elsewhere): the
/// new peer registering (`PeerSync`) is what has to wake the `get` so it re-emits `Get` to that
/// peer. The reader is upgraded to the writer's length beforehand, so no `DataUpgrade` can wake
/// it instead.
#[tokio::test]
async fn get_waits_for_replication_spawned_later() -> Result<()> {
    let (writer, reader) = make_writer_reader(&[b"hello"]).await?;
    let upgrade_only = upgrade_proof(&writer, 1).await?;
    assert!(reader.inner.verify_and_apply_proof(upgrade_only).await?);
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
        .expect("timed out")?;
    assert_eq!(block, Some(b"hello".to_vec()));
    writer_rep.abort();
    reader_rep.abort();
    Ok(())
}
