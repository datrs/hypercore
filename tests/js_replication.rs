//! Live replication between this crate and JS hypercore 10 and 11 (`hypercore` and `hypercore-v11`
//! in `tests/js`), over TCP.
//!
//! `js_interop.rs` checks that the two agree on the bytes on disk; this checks that they
//! agree on the wire: the Noise handshake, the protomux channel, and hypercore's replication
//! messages (`Synchronize`, `Request`, `Data`, `Want`, `Bitfield`, `Range`), in each direction
//! and with each side as the Noise initiator.
//!
//! Each test runs a JS hypercore in a Node.js REPL (`rusty_nodejs_repl`), on storage in a temp
//! dir, and connects it to a Rust `Hypercore` the way JS peers connect to each other:
//! `socket.pipe(core.replicate(isInitiator)).pipe(socket)` on the JS side, and on the Rust side
//! a `Cipher` over the same TCP socket with hypercore's 24-bit length framing.
//!
//! Part of the plain `cargo test`, like hyperswarm's JS tests. Needs Node.js and npm; the first
//! run installs `tests/js`'s packages if they are missing.
//!
//! Unix only: `rusty_nodejs_repl` starts Node.js through `sh` and stops it with `kill`.
#![cfg(unix)]
pub mod js;

use std::time::Duration;

use anyhow::{Context, Result};
use hypercore::{
    Hypercore, HypercoreBuilder, Manifest, MultiSignature, PartialKeypair, Prologue, Storage,
    generate_signing_key,
};
use hypercore_handshake::{
    Cipher, CipherTrait,
    state_machine::{SecStream, hc_specific::generate_keypair},
};
use rusty_nodejs_repl::{Config, Repl};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::compat::TokioAsyncReadCompatExt;
use uint24le_framing::Uint24LELengthPrefixedFraming;

/// How long any one wait for the other side may take before the test fails instead of hanging.
const PATIENCE: Duration = Duration::from_secs(10);

/// Which side starts the Noise handshake. JS's `core.replicate(isInitiator)`.
#[derive(Clone, Copy, Debug)]
enum Initiator {
    Rust,
    Js,
}

/// The npm packages in `tests/js` with each version of hypercore.
const HYPERCORE_10: &str = "hypercore";
const HYPERCORE_11: &str = "hypercore-v11";

/// A JS hypercore in a Node.js REPL, on storage that lasts as long as this does.
struct JsPeer {
    repl: Repl,
    _storage: TempDir,
}

impl JsPeer {
    /// A JS hypercore 10 peer with a writable core of its own.
    async fn writer() -> Result<Self> {
        Self::start(HYPERCORE_10, "new Hypercore(storage)").await
    }

    /// A JS hypercore 10 peer with a read-only replica of the core with this `key`.
    async fn reader(key: &[u8; 32]) -> Result<Self> {
        Self::start_reader(HYPERCORE_10, key).await
    }

    /// Like [`JsPeer::writer`] with hypercore 11, whose cores' keys are manifest hashes.
    async fn writer_11() -> Result<Self> {
        Self::start(HYPERCORE_11, "new Hypercore(storage)").await
    }

    /// Like [`JsPeer::reader`] with hypercore 11.
    async fn reader_11(key: &[u8; 32]) -> Result<Self> {
        Self::start_reader(HYPERCORE_11, key).await
    }

    async fn start_reader(package: &str, key: &[u8; 32]) -> Result<Self> {
        let key = data_encoding::HEXLOWER.encode(key);
        let new_core = format!("new Hypercore(storage, Buffer.from('{key}', 'hex'))");
        Self::start(package, &new_core).await
    }

    /// Run the core made by the JS expression `new_core` on the hypercore in npm `package`.
    async fn start(package: &str, new_core: &str) -> Result<Self> {
        let storage = TempDir::new()?;
        let mut config = Config::build()?;
        config.imports.push(format!(
            "Hypercore = require('{package}');
net = require('net');"
        ));
        config.after.push(
            "if (globalThis.peerSocket) peerSocket.destroy();
if (globalThis.core) await core.close();"
                .into(),
        );
        config.path_to_node_modules = Some(js::node_modules());
        let mut repl = config.start().await?;
        let storage_path = storage.path().display().to_string();
        repl.run(format!(
            "storage = {storage_path:?}; core = {new_core}; await core.ready();"
        ))
        .await?;
        Ok(Self {
            repl,
            _storage: storage,
        })
    }

    async fn key(&mut self) -> Result<[u8; 32]> {
        let key = self.text("output(core.key.toString('hex'))").await?;
        data_encoding::HEXLOWER
            .decode(key.as_bytes())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("a core key is 32 bytes"))
    }

    async fn append(&mut self, blocks: &[Vec<u8>]) -> Result<()> {
        for block in blocks {
            let hex = data_encoding::HEXLOWER.encode(block);
            self.repl
                .run(format!("await core.append(Buffer.from('{hex}', 'hex'));"))
                .await?;
        }
        Ok(())
    }

    /// Run `code` and return what it passes to the REPL's `output`, failing after [`PATIENCE`].
    async fn text(&mut self, code: &str) -> Result<String> {
        tokio::time::timeout(PATIENCE, self.repl.str_run(code))
            .await
            .with_context(|| format!("JS did not finish in time: {code}"))?
            .map_err(Into::into)
    }

    /// Wait for the JS core to learn of a longer core from its peers, then its length.
    async fn update_and_length(&mut self) -> Result<u64> {
        let length = self
            .text("await core.update({ wait: true }); output(String(core.length))")
            .await?;
        Ok(length.parse()?)
    }

    /// The JS core's length as it stands, without waiting for news.
    async fn length(&mut self) -> Result<u64> {
        Ok(self.text("output(String(core.length))").await?.parse()?)
    }

    /// Every block from `start` to `end_exclusive`, as JS reads them (waiting for any it lacks).
    async fn blocks(&mut self, start: u64, end_exclusive: u64) -> Result<Vec<Vec<u8>>> {
        let hex = self
            .text(&format!(
                "const blocks = [];
for (let i = {start}; i < {end_exclusive}; i++) blocks.push((await core.get(i)).toString('hex'));
output(blocks.join('\\n'))"
            ))
            .await?;
        hex.lines()
            .map(|block| Ok(data_encoding::HEXLOWER.decode(block.as_bytes())?))
            .collect()
    }

    /// Whether JS has block `index` locally, and its contiguous length.
    async fn has_and_contiguous_length(&mut self, index: u64) -> Result<(bool, u64)> {
        let answer = self
            .text(&format!(
                "output(`${{await core.has({index})}} ${{core.contiguousLength}}`)"
            ))
            .await?;
        let (has, contiguous) = answer
            .split_once(' ')
            .with_context(|| format!("unexpected answer {answer:?}"))?;
        Ok((has.parse()?, contiguous.parse()?))
    }

    /// Download `start..end_exclusive` without reading it. JS's `core.download(range).done()`.
    async fn download(&mut self, start: u64, end_exclusive: u64) -> Result<()> {
        self.text(&format!(
            "await core.download({{ start: {start}, end: {end_exclusive} }}).done(); output('')"
        ))
        .await?;
        Ok(())
    }

    /// Stop replicating: close the connection to the other side.
    async fn disconnect(&mut self) -> Result<()> {
        self.text("peerSocket.destroy(); peerSocket = null; output('')")
            .await?;
        Ok(())
    }

    /// Start replicating with whoever accepts on `listener`'s port, as JS peers connect to
    /// each other.
    async fn connect(&mut self, listener: &TcpListener, initiator: Initiator) -> Result<()> {
        let port = listener.local_addr()?.port();
        let js_is_initiator = matches!(initiator, Initiator::Js);
        self.repl
            .run(format!(
                // Not `socket`: the REPL's own connection to us goes by that name.
                "peerSocket = net.connect({port}, '127.0.0.1');
peerSocket.pipe(core.replicate({js_is_initiator})).pipe(peerSocket);"
            ))
            .await?;
        Ok(())
    }

    async fn stop(mut self) -> Result<()> {
        self.repl.stop().await?;
        Ok(())
    }
}

/// Accept the JS peer's connection on `listener` and wrap it the way JS's `replicate` does:
/// hypercore's 24-bit length framing, then a Noise XX handshake.
async fn accept(
    listener: &TcpListener,
    initiator: Initiator,
) -> Result<impl CipherTrait + 'static> {
    let (socket, _) = tokio::time::timeout(PATIENCE, listener.accept())
        .await
        .context("the JS peer never connected")??;
    let framed = Box::new(Uint24LELengthPrefixedFraming::new(socket.compat()));
    Ok(match initiator {
        Initiator::Rust => Cipher::new(Some(framed), SecStream::new_initiator_xx(&[])?.into()),
        Initiator::Js => Cipher::new(
            Some(framed),
            SecStream::new_responder_xx(&generate_keypair()?, &[])?.into(),
        ),
    })
}

/// A Rust peer connected to `js` over TCP, replicating `core`.
async fn connect_rust(
    js: &mut JsPeer,
    core: &Hypercore,
    initiator: Initiator,
    how: Driving,
) -> Result<Option<tokio::task::JoinHandle<()>>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    js.connect(&listener, initiator).await?;
    let cipher = accept(&listener, initiator).await?;
    let replicator = core.replicate(cipher);
    Ok(match how {
        Driving::Spawned => Some(tokio::spawn(async move {
            let _ = replicator.await;
        })),
        Driving::Attached => {
            core.attach_replicator(replicator);
            None
        }
    })
}

/// How the Rust side's replicator runs.
#[derive(Clone, Copy)]
enum Driving {
    /// On a task of its own, for a Rust core that only serves: nothing else would poll it.
    Spawned,
    /// Attached to the core, so the core's own `get`, `update` and `download` drive it, as hrss
    /// does.
    Attached,
}

async fn rust_writer(blocks: &[Vec<u8>]) -> Result<Hypercore> {
    let core = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    for block in blocks {
        core.append(block).await?;
    }
    Ok(core)
}

/// A writer whose core's key is its manifest's hash, as JS hypercore 11 makes them.
async fn rust_manifest_writer(blocks: &[Vec<u8>]) -> Result<Hypercore> {
    let signing_key = generate_signing_key();
    let public = signing_key.verifying_key();
    let core = HypercoreBuilder::new(Storage::new_memory().await?)
        .manifest(Manifest::default_signer(public.to_bytes()))
        .key_pair(PartialKeypair {
            public,
            secret: Some(signing_key),
        })
        .build()
        .await?;
    for block in blocks {
        core.append(block).await?;
    }
    Ok(core)
}

/// A reader that knows only the core's key.
async fn rust_reader(key: [u8; 32]) -> Result<Hypercore> {
    Ok(HypercoreBuilder::new(Storage::new_memory().await?)
        .key(key)
        .build()
        .await?)
}

/// `count` distinct blocks of `size` bytes each, so a block in the wrong place shows.
fn blocks(count: usize, size: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut block = format!("block {i}:").into_bytes();
            block.resize(size.max(block.len()), (i % 251) as u8);
            block
        })
        .collect()
}

/// Read blocks `start..end_exclusive` from a Rust core, waiting for each, failing after
/// [`PATIENCE`].
async fn rust_blocks(core: &Hypercore, start: u64, end_exclusive: u64) -> Result<Vec<Vec<u8>>> {
    let mut read = Vec::new();
    for index in start..end_exclusive {
        let block = tokio::time::timeout(PATIENCE, core.get(index))
            .await
            .with_context(|| format!("Rust never got block {index}"))??
            .with_context(|| format!("block {index} is missing"))?;
        read.push(block);
    }
    Ok(read)
}

/// A Rust writer's blocks reach a JS reader, whichever side starts the handshake.
async fn rust_writer_to_js_reader(initiator: Initiator) -> Result<()> {
    let written = blocks(5, 32);
    let writer = rust_writer(&written).await?;
    let mut js = JsPeer::reader(&writer.key()).await?;
    let _serving = connect_rust(&mut js, &writer, initiator, Driving::Spawned).await?;

    assert_eq!(js.update_and_length().await?, 5);
    assert_eq!(js.blocks(0, 5).await?, written);
    js.stop().await
}

#[tokio::test]
async fn a_rust_writer_replicates_to_a_js_reader_js_initiating() -> Result<()> {
    rust_writer_to_js_reader(Initiator::Js).await
}

#[tokio::test]
async fn a_rust_writer_replicates_to_a_js_reader_rust_initiating() -> Result<()> {
    rust_writer_to_js_reader(Initiator::Rust).await
}

/// A JS writer's blocks reach a Rust reader, whichever side starts the handshake.
async fn js_writer_to_rust_reader(initiator: Initiator) -> Result<()> {
    let written = blocks(5, 32);
    let mut js = JsPeer::writer().await?;
    js.append(&written).await?;
    let reader = rust_reader(js.key().await?).await?;
    connect_rust(&mut js, &reader, initiator, Driving::Attached).await?;

    assert_eq!(rust_blocks(&reader, 0, 5).await?, written);
    assert_eq!(reader.info().length, 5);
    js.stop().await
}

#[tokio::test]
async fn a_js_writer_replicates_to_a_rust_reader_js_initiating() -> Result<()> {
    js_writer_to_rust_reader(Initiator::Js).await
}

#[tokio::test]
async fn a_js_writer_replicates_to_a_rust_reader_rust_initiating() -> Result<()> {
    js_writer_to_rust_reader(Initiator::Rust).await
}

/// A reader built from the writer's public key has the core key and discovery key JS gives the
/// core. Both are the public key's for a compat core.
#[tokio::test]
async fn a_rust_reader_has_the_key_and_discovery_key_js_gives_the_core() -> Result<()> {
    let mut js = JsPeer::writer().await?;
    let reader = rust_reader(js.key().await?).await?;
    let js_key = js.text("output(core.key.toString('hex'))").await?;
    let js_discovery_key = js.text("output(core.discoveryKey.toString('hex'))").await?;
    assert_eq!(data_encoding::HEXLOWER.encode(&reader.key()), js_key);
    assert_eq!(
        data_encoding::HEXLOWER.encode(&reader.discovery_key()),
        js_discovery_key
    );
    js.stop().await
}

/// Blocks the Rust writer appends while connected reach the JS reader as they are written.
#[tokio::test]
async fn rust_appends_reach_a_connected_js_reader() -> Result<()> {
    let written = blocks(6, 32);
    let writer = rust_writer(&written[..2]).await?;
    let mut js = JsPeer::reader(&writer.key()).await?;
    let _serving = connect_rust(&mut js, &writer, Initiator::Js, Driving::Spawned).await?;
    assert_eq!(js.update_and_length().await?, 2);

    for (index, block) in written.iter().enumerate().skip(2) {
        writer.append(block).await?;
        // `get` past the length waits for the writer to say it grew; `update` would race the
        // writer's announcement, in JS as here.
        assert_eq!(
            js.blocks(index as u64, index as u64 + 1).await?,
            std::slice::from_ref(block)
        );
        assert_eq!(js.length().await?, index as u64 + 1);
    }
    js.stop().await
}

/// Blocks the JS writer appends while connected reach the Rust reader through `update`.
#[tokio::test]
async fn js_appends_reach_a_connected_rust_reader() -> Result<()> {
    let written = blocks(6, 32);
    let mut js = JsPeer::writer().await?;
    js.append(&written[..2]).await?;
    let reader = rust_reader(js.key().await?).await?;
    connect_rust(&mut js, &reader, Initiator::Rust, Driving::Attached).await?;
    assert_eq!(rust_blocks(&reader, 0, 2).await?, written[..2]);

    for (index, block) in written.iter().enumerate().skip(2) {
        js.append(std::slice::from_ref(block)).await?;
        // `get` past the length waits for the writer to say it grew; `update` would race the
        // writer's announcement, in Rust as in JS.
        assert_eq!(
            rust_blocks(&reader, index as u64, index as u64 + 1).await?,
            std::slice::from_ref(block)
        );
        assert_eq!(reader.info().length, index as u64 + 1);
    }
    js.stop().await
}

/// A JS reader asking for one block in the middle gets just that block from a Rust writer:
/// a sparse replica, with the blocks before it still missing.
#[tokio::test]
async fn a_js_reader_gets_one_block_from_a_rust_writer_and_nothing_else() -> Result<()> {
    let written = blocks(20, 32);
    let writer = rust_writer(&written).await?;
    let mut js = JsPeer::reader(&writer.key()).await?;
    let _serving = connect_rust(&mut js, &writer, Initiator::Rust, Driving::Spawned).await?;

    assert_eq!(js.update_and_length().await?, 20);
    assert_eq!(js.blocks(13, 14).await?, [written[13].clone()]);
    assert_eq!(js.has_and_contiguous_length(0).await?, (false, 0));
    assert_eq!(js.has_and_contiguous_length(13).await?, (true, 0));
    js.stop().await
}

/// The same the other way: a Rust reader gets one block from a JS writer and nothing else.
#[tokio::test]
async fn a_rust_reader_gets_one_block_from_a_js_writer_and_nothing_else() -> Result<()> {
    let written = blocks(20, 32);
    let mut js = JsPeer::writer().await?;
    js.append(&written).await?;
    let reader = rust_reader(js.key().await?).await?;
    connect_rust(&mut js, &reader, Initiator::Js, Driving::Attached).await?;

    assert_eq!(rust_blocks(&reader, 13, 14).await?, [written[13].clone()]);
    assert!(!reader.has(0), "block 0 was never asked for");
    assert!(reader.has(13));
    assert_eq!(reader.info().contiguous_length, 0);
    js.stop().await
}

/// Many larger blocks, downloaded as a range: deeper merkle trees, proofs spanning several
/// subtrees, and more than one request in flight. Rust writer, JS reader.
#[tokio::test]
async fn a_js_reader_downloads_many_large_blocks_from_a_rust_writer() -> Result<()> {
    let written = blocks(300, 4096);
    let writer = rust_writer(&written).await?;
    let mut js = JsPeer::reader(&writer.key()).await?;
    let _serving = connect_rust(&mut js, &writer, Initiator::Js, Driving::Spawned).await?;

    assert_eq!(js.update_and_length().await?, 300);
    js.download(0, 300).await?;
    assert_eq!(js.has_and_contiguous_length(299).await?, (true, 300));
    assert_eq!(js.blocks(0, 300).await?, written);
    js.stop().await
}

/// The same the other way: JS writer, Rust reader downloading the range.
#[tokio::test]
async fn a_rust_reader_downloads_many_large_blocks_from_a_js_writer() -> Result<()> {
    let written = blocks(300, 4096);
    let mut js = JsPeer::writer().await?;
    js.append(&written).await?;
    let reader = rust_reader(js.key().await?).await?;
    connect_rust(&mut js, &reader, Initiator::Rust, Driving::Attached).await?;

    let download = reader.download(0..300);
    tokio::time::timeout(PATIENCE, download.done())
        .await
        .context("the download never finished")??;
    assert_eq!(reader.info().contiguous_length, 300);
    assert_eq!(rust_blocks(&reader, 0, 300).await?, written);
    js.stop().await
}

/// A Rust replica serves what it got from a JS writer to a second JS peer, after the writer
/// has gone: Rust proving blocks and upgrades it did not sign.
#[tokio::test]
async fn a_rust_replica_serves_a_js_writers_blocks_to_another_js_reader() -> Result<()> {
    let written = blocks(10, 64);
    let mut js_writer = JsPeer::writer().await?;
    js_writer.append(&written).await?;
    let key = js_writer.key().await?;
    let replica = rust_reader(key).await?;
    connect_rust(&mut js_writer, &replica, Initiator::Rust, Driving::Attached).await?;
    let download = replica.download(0..10);
    tokio::time::timeout(PATIENCE, download.done())
        .await
        .context("the replica never finished downloading")??;
    js_writer.disconnect().await?;
    js_writer.stop().await?;

    let mut js_reader = JsPeer::reader(&key).await?;
    let _serving = connect_rust(&mut js_reader, &replica, Initiator::Js, Driving::Spawned).await?;
    assert_eq!(js_reader.update_and_length().await?, 10);
    assert_eq!(js_reader.blocks(0, 10).await?, written);
    js_reader.stop().await
}

/// A JS replica serves what it got from a Rust writer to a second Rust peer, after the
/// writer's connection is gone.
#[tokio::test]
async fn a_js_replica_serves_a_rust_writers_blocks_to_another_rust_reader() -> Result<()> {
    let written = blocks(10, 64);
    let writer = rust_writer(&written).await?;
    let key = writer.key();
    let mut js_replica = JsPeer::reader(&key).await?;
    let serving = connect_rust(&mut js_replica, &writer, Initiator::Js, Driving::Spawned)
        .await?
        .expect("a spawned replicator");
    assert_eq!(js_replica.update_and_length().await?, 10);
    js_replica.download(0, 10).await?;
    js_replica.disconnect().await?;
    serving.abort();
    drop(writer);

    let reader = rust_reader(key).await?;
    connect_rust(&mut js_replica, &reader, Initiator::Rust, Driving::Attached).await?;
    assert_eq!(rust_blocks(&reader, 0, 10).await?, written);
    js_replica.stop().await
}

/// A Rust replica holding only some of the blocks serves those to a JS reader, after the
/// writer has gone.
#[tokio::test]
async fn a_partial_rust_replica_serves_the_blocks_it_has_to_a_js_reader() -> Result<()> {
    let written = blocks(10, 64);
    let mut js_writer = JsPeer::writer().await?;
    js_writer.append(&written).await?;
    let key = js_writer.key().await?;
    let replica = rust_reader(key).await?;
    connect_rust(&mut js_writer, &replica, Initiator::Rust, Driving::Attached).await?;
    assert_eq!(rust_blocks(&replica, 2, 5).await?, written[2..5]);
    js_writer.disconnect().await?;
    js_writer.stop().await?;

    let mut js_reader = JsPeer::reader(&key).await?;
    let _serving = connect_rust(&mut js_reader, &replica, Initiator::Js, Driving::Spawned).await?;
    assert_eq!(js_reader.update_and_length().await?, 10);
    assert_eq!(js_reader.blocks(2, 5).await?, written[2..5]);
    js_reader.stop().await
}

/// When the JS peer goes away, the Rust side notices: its replicator for that connection ends
/// and the peer leaves the core's peer count.
#[tokio::test]
async fn a_rust_writer_notices_a_js_reader_going_away() -> Result<()> {
    let writer = rust_writer(&blocks(3, 32)).await?;
    let mut js = JsPeer::reader(&writer.key()).await?;
    let serving = connect_rust(&mut js, &writer, Initiator::Js, Driving::Spawned)
        .await?
        .expect("a spawned replicator");
    assert_eq!(js.update_and_length().await?, 3);
    assert_eq!(writer.peer_count(), 1);

    js.stop().await?;
    tokio::time::timeout(PATIENCE, serving)
        .await
        .context("the Rust replicator never ended after the JS peer went away")??;
    assert_eq!(writer.peer_count(), 0);
    Ok(())
}

/// A Rust reader with only the key of `js_writer`'s hypercore 11 core, which holds `written`, gets
/// the manifest from it, and passes it on to a JS reader that has only the key too. Returns that
/// manifest.
async fn js_11_writer_through_rust_to_js_11_reader(
    mut js_writer: JsPeer,
    written: &[Vec<u8>],
) -> Result<Manifest> {
    let length = written.len() as u64;
    let key = js_writer.key().await?;
    let replica = rust_reader(key).await?;
    assert!(replica.manifest().is_none());
    connect_rust(&mut js_writer, &replica, Initiator::Js, Driving::Attached).await?;
    assert_eq!(rust_blocks(&replica, 0, length).await?, written);
    let manifest = replica.manifest().context("the manifest was not learned")?;
    assert_eq!(manifest.hash()?, key);
    js_writer.disconnect().await?;
    js_writer.stop().await?;

    let mut js_reader = JsPeer::reader_11(&key).await?;
    let _serving =
        connect_rust(&mut js_reader, &replica, Initiator::Rust, Driving::Spawned).await?;
    assert_eq!(js_reader.update_and_length().await?, length);
    assert_eq!(js_reader.blocks(0, length).await?, written);
    js_reader.stop().await?;
    Ok(manifest)
}

#[tokio::test]
async fn a_js_11_writer_replicates_by_key_through_rust_to_a_js_11_reader() -> Result<()> {
    let written = blocks(10, 64);
    let mut js_writer = JsPeer::writer_11().await?;
    js_writer.append(&written).await?;
    let manifest = js_11_writer_through_rust_to_js_11_reader(js_writer, &written).await?;
    assert_eq!(manifest.version, 1);
    Ok(())
}

#[tokio::test]
async fn a_version_3_manifest_replicates_by_key_through_rust_to_a_js_11_reader() -> Result<()> {
    let new_core = "((keyPair) => new Hypercore(storage, {
  keyPair,
  manifest: {
    version: 3,
    signers: [{ publicKey: keyPair.publicKey }],
    linked: [Buffer.alloc(32, 9)],
    userData: Buffer.from('hello')
  }
}))(require('hypercore-crypto').keyPair())";
    let written = blocks(10, 64);
    let mut js_writer = JsPeer::start(HYPERCORE_11, new_core).await?;
    js_writer.append(&written).await?;
    let manifest = js_11_writer_through_rust_to_js_11_reader(js_writer, &written).await?;
    assert_eq!(manifest.version, 3);
    assert_eq!(manifest.linked, Some(vec![[9; 32]]));
    assert_eq!(manifest.user_data.as_deref(), Some(&b"hello"[..]));
    Ok(())
}

/// An empty JS hypercore 11 core that two of three signers must sign. `manifest_options` go in its
/// manifest, as JS. `appendSignedBy` in its REPL appends blocks with the signatures of the signers with the
/// given indices, the first of which has also signed `unshared` blocks after them.
async fn js_11_two_of_three_writer(manifest_options: &str) -> Result<JsPeer> {
    let new_core = "((keyPairs) => {
  globalThis.keyPairs = keyPairs;
  const signers = keyPairs.map(({ publicKey }) => ({ publicKey }));
  return new Hypercore(storage, { manifest: { quorum: 2, signers, ...options } });
})([1, 2, 3].map(() => require('hypercore-crypto').keyPair()))"
        .replace("...options", manifest_options);
    let mut js = JsPeer::start(HYPERCORE_11, &new_core).await?;
    js.text(
        "const { assemble, partialSignature } = require('hypercore-v11/lib/multisig');
globalThis.appendSignedBy = async (signers, blocks, unshared = []) => {
  const draft = core.session({ name: 'draft' });
  const sign = (signer) => {
    const signature = core.core.verifier.sign(draft.state.createTreeBatch(), keyPairs[signer]);
    return partialSignature({ state: draft.state }, signer, blocks.length, draft.length, signature);
  };
  await draft.append(blocks);
  const proofs = await Promise.all(signers.slice(1).map(sign));
  await draft.append(unshared);
  const signature = assemble([await sign(signers[0]), ...proofs]);
  await core.append(blocks, { signature });
  await draft.close();
};
output('')",
    )
    .await?;
    Ok(js)
}

/// `blocks` as a JS expression.
fn js_blocks(blocks: &[Vec<u8>]) -> String {
    let blocks: Vec<String> = blocks
        .iter()
        .map(|block| {
            let hex = data_encoding::HEXLOWER.encode(block);
            format!("Buffer.from('{hex}', 'hex')")
        })
        .collect();
    format!("[{}]", blocks.join(", "))
}

/// Whichever two sign, and a third signature is no problem.
#[tokio::test]
async fn a_js_11_core_with_a_quorum_replicates_by_key_through_rust_to_a_js_11_reader() -> Result<()>
{
    let written = blocks(6, 64);
    for signers in ["[0, 1]", "[2, 0]", "[1, 2, 0]"] {
        let mut js_writer = js_11_two_of_three_writer("").await?;
        let js_written = js_blocks(&written);
        js_writer
            .text(&format!(
                "await appendSignedBy({signers}, {js_written}); output('')"
            ))
            .await?;
        let manifest = js_11_writer_through_rust_to_js_11_reader(js_writer, &written).await?;
        assert_eq!((manifest.quorum, manifest.signers.len()), (2, 3));
    }
    Ok(())
}

/// One of the signers was further than the core when it signed.
#[tokio::test]
async fn a_js_11_core_signed_at_different_lengths_replicates_through_rust_to_a_js_11_reader()
-> Result<()> {
    let written = blocks(8, 64);
    let (shared, unshared) = written.split_at(5);
    let mut js_writer = js_11_two_of_three_writer("allowPatch: true").await?;
    js_writer
        .text(&format!(
            "await appendSignedBy([2, 0], {}, {}); output('')",
            js_blocks(shared),
            js_blocks(unshared)
        ))
        .await?;
    js_11_writer_through_rust_to_js_11_reader(js_writer, shared).await?;
    Ok(())
}

/// A Rust writer that is one of three signers, any of which may sign alone, is not the first one,
/// so JS has to find its signature by index.
#[tokio::test]
async fn a_rust_writer_that_is_one_of_several_signers_replicates_to_a_js_11_reader() -> Result<()> {
    let written = blocks(5, 32);
    let signing_keys = [(); 3].map(|()| generate_signing_key());
    let public = signing_keys[1].verifying_key();
    let manifest = Manifest {
        signers: signing_keys
            .iter()
            .flat_map(|key| Manifest::default_signer(key.verifying_key().to_bytes()).signers)
            .collect(),
        ..Manifest::default_signer([0; 32])
    };
    let writer = HypercoreBuilder::new(Storage::new_memory().await?)
        .manifest(manifest)
        .key_pair(PartialKeypair {
            public,
            secret: Some(signing_keys[1].clone()),
        })
        .build()
        .await?;
    for block in &written {
        writer.append(block).await?;
    }
    let mut js = JsPeer::reader_11(&writer.key()).await?;
    let _serving = connect_rust(&mut js, &writer, Initiator::Js, Driving::Spawned).await?;
    assert_eq!(js.update_and_length().await?, 5);
    assert_eq!(js.blocks(0, 5).await?, written);
    js.stop().await
}

/// Two of three signers sign in Rust, for a core that none of them could append to alone. If the
/// manifest allows it, one of them has signed more blocks than the core gets.
#[tokio::test]
async fn a_rust_core_signed_by_a_quorum_replicates_by_key_to_a_js_11_reader() -> Result<()> {
    let signed = blocks(8, 32);
    let written = signed[..5].to_vec();
    let signing_keys = [(); 3].map(|()| generate_signing_key());
    let own_core = rust_writer(&signed).await?;
    for (allow_patch, signed_length) in [(false, 5), (true, 8)] {
        let manifest = Manifest {
            quorum: 2,
            allow_patch,
            signers: signing_keys
                .iter()
                .flat_map(|key| Manifest::default_signer(key.verifying_key().to_bytes()).signers)
                .collect(),
            ..Manifest::default_signer([0; 32])
        };
        let shared = HypercoreBuilder::new(Storage::new_memory().await?)
            .manifest(manifest.clone())
            .build()
            .await?;
        let proof = own_core
            .sign_for(&manifest, &signing_keys[2], signed_length)
            .await?;
        let proofs = vec![
            own_core.patch_proof(proof, 5..signed_length).await?,
            own_core.sign_for(&manifest, &signing_keys[1], 5).await?,
        ];
        shared
            .append_batch_with_signature(&written, &MultiSignature::assemble(proofs))
            .await?;

        let mut js = JsPeer::reader_11(&shared.key()).await?;
        let _serving = connect_rust(&mut js, &shared, Initiator::Js, Driving::Spawned).await?;
        assert_eq!(js.update_and_length().await?, 5);
        assert_eq!(js.blocks(0, 5).await?, written);
        js.stop().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_rust_manifest_writer_replicates_by_key_to_a_js_11_reader() -> Result<()> {
    let written = blocks(5, 32);
    let writer = rust_manifest_writer(&written).await?;
    let mut js = JsPeer::reader_11(&writer.key()).await?;
    let _serving = connect_rust(&mut js, &writer, Initiator::Js, Driving::Spawned).await?;
    assert_eq!(js.update_and_length().await?, 5);
    assert_eq!(js.blocks(0, 5).await?, written);
    js.stop().await
}

/// JS hypercore 11 asks for the manifest of a core that is still empty. The connection survives
/// that, and serves what is appended later.
#[tokio::test]
async fn a_js_11_reader_gets_the_manifest_of_an_empty_rust_core() -> Result<()> {
    let writer = rust_manifest_writer(&[]).await?;
    let mut js = JsPeer::reader_11(&writer.key()).await?;
    let _serving = connect_rust(&mut js, &writer, Initiator::Js, Driving::Spawned).await?;
    let wait_for_manifest = "while (!core.manifest) await new Promise((r) => setTimeout(r, 10));
output('')";
    js.text(wait_for_manifest).await?;

    let written = blocks(3, 32);
    for block in &written {
        writer.append(block).await?;
    }
    assert_eq!(js.blocks(0, 3).await?, written);
    js.stop().await
}

/// Hypercore 11 still makes cores whose key is their public key if told to. No manifest is sent
/// for those.
#[tokio::test]
async fn a_js_11_compat_writer_replicates_by_key_to_a_rust_reader() -> Result<()> {
    let written = blocks(5, 32);
    let mut js = JsPeer::start(HYPERCORE_11, "new Hypercore(storage, { compat: true })").await?;
    js.append(&written).await?;
    let key = js.key().await?;
    let reader = rust_reader(key).await?;
    connect_rust(&mut js, &reader, Initiator::Rust, Driving::Attached).await?;
    assert_eq!(rust_blocks(&reader, 0, 5).await?, written);
    let manifest = reader
        .manifest()
        .context("the core is known to be compat")?;
    assert_eq!(manifest.signers[0].public_key, key);
    js.stop().await
}

/// A JS hypercore 11 core without a signer, holding a prologue copied from a JS writer's blocks,
/// replicates to a Rust reader that has only its key.
#[tokio::test]
async fn a_js_11_core_without_a_signer_replicates_by_key_to_a_rust_reader() -> Result<()> {
    let written = blocks(5, 32);
    let mut js = JsPeer::writer_11().await?;
    js.append(&written).await?;
    js.text(
        "const source = core;
const prologue = { hash: await source.treeHash(), length: source.length };
core = new Hypercore(require('path').join(storage, 'fixed'), { manifest: { prologue } });
await core.ready();
await core.core.copyPrologue(source.state);
await source.close();
output('')",
    )
    .await?;
    let key = js.key().await?;
    let reader = rust_reader(key).await?;
    connect_rust(&mut js, &reader, Initiator::Rust, Driving::Attached).await?;
    assert_eq!(rust_blocks(&reader, 0, 5).await?, written);
    let manifest = reader.manifest().context("the manifest was not learned")?;
    assert!(manifest.signers.is_empty());
    assert_eq!(manifest.prologue.map(|prologue| prologue.length), Some(5));
    js.stop().await
}

/// A Rust core without a signer has the key JS gives the same prologue, and replicates to a JS
/// hypercore 11 reader that has only that key.
#[tokio::test]
async fn a_rust_core_without_a_signer_replicates_by_key_to_a_js_11_reader() -> Result<()> {
    let written = blocks(5, 32);
    let source = rust_writer(&written).await?;
    let manifest = Manifest {
        quorum: 0,
        signers: vec![],
        prologue: Some(Prologue {
            hash: source.tree_hash(),
            length: 5,
        }),
        ..Manifest::default_signer([0; 32])
    };
    let core = HypercoreBuilder::new(Storage::new_memory().await?)
        .manifest(manifest)
        .build()
        .await?;
    core.copy_prologue(&source).await?;

    let mut js = JsPeer::reader_11(&core.key()).await?;
    let _serving = connect_rust(&mut js, &core, Initiator::Js, Driving::Spawned).await?;
    assert_eq!(js.update_and_length().await?, 5);
    assert_eq!(js.blocks(0, 5).await?, written);
    js.stop().await
}

/// A core whose signer appended blocks after its prologue serves all of them to a JS reader.
#[tokio::test]
async fn a_rust_core_with_a_signer_and_a_prologue_replicates_to_a_js_11_reader() -> Result<()> {
    let written = blocks(5, 32);
    let source = rust_writer(&written[..2]).await?;
    let signing_key = generate_signing_key();
    let public = signing_key.verifying_key();
    let manifest = Manifest {
        prologue: Some(Prologue {
            hash: source.tree_hash(),
            length: 2,
        }),
        ..Manifest::default_signer(public.to_bytes())
    };
    let core = HypercoreBuilder::new(Storage::new_memory().await?)
        .manifest(manifest)
        .key_pair(PartialKeypair {
            public,
            secret: Some(signing_key),
        })
        .build()
        .await?;
    core.copy_prologue(&source).await?;
    for block in &written[2..] {
        core.append(block).await?;
    }

    let mut js = JsPeer::reader_11(&core.key()).await?;
    let _serving = connect_rust(&mut js, &core, Initiator::Js, Driving::Spawned).await?;
    assert_eq!(js.blocks(0, 5).await?, written);
    assert_eq!(js.length().await?, 5);
    js.stop().await
}

/// The other way round. JS answers a request for everything with just the prologue first, so the
/// Rust reader must ask again for the rest.
#[tokio::test]
async fn a_js_11_core_with_a_signer_and_a_prologue_replicates_to_a_rust_reader() -> Result<()> {
    let written = blocks(5, 32);
    let mut js = JsPeer::writer_11().await?;
    js.append(&written[..2]).await?;
    let hex: Vec<String> = written[2..]
        .iter()
        .map(|block| format!("'{}'", data_encoding::HEXLOWER.encode(block)))
        .collect();
    js.text(&format!(
        "const source = core;
const keyPair = require('hypercore-crypto').keyPair();
const prologue = {{ hash: await source.treeHash(), length: source.length }};
const manifest = {{ signers: [{{ publicKey: keyPair.publicKey }}], prologue }};
core = new Hypercore(require('path').join(storage, 'signed'), {{ manifest, keyPair }});
await core.ready();
await core.core.copyPrologue(source.state);
await source.close();
for (const block of [{}]) await core.append(Buffer.from(block, 'hex'));
output('')",
        hex.join(", ")
    ))
    .await?;
    let key = js.key().await?;
    let reader = rust_reader(key).await?;
    connect_rust(&mut js, &reader, Initiator::Rust, Driving::Attached).await?;
    assert_eq!(rust_blocks(&reader, 0, 5).await?, written);
    js.stop().await
}
