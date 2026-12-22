# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is the **hypercore** crate, a Rust implementation of the Hypercore protocol - a secure, distributed append-only log. It stores cores as JS hypercore 11 does, and interoperates with its wire protocol.

Key characteristics:
- **100% Safe Rust**: Uses `#![forbid(unsafe_code)]`
- **Structured concurrency**: Avoids `tokio::spawn`; work only happens when polled

## JavaScript implementation

The original JavaScript implementation of hypercore is located in  `/home/blake/git/hyper/js/hypercore/.`.

We are moving from JS hypercore **v10.31.10** (the tag that checkout is on) to compatibility with
JS hypercore **11**, so that a Rust hyperdrive can interoperate with the latest JS hyperdrive
(13.x, on hypercore 11 and corestore 7). Hypercore 11 sources are at the `v11.*` tags of the
same checkout. The on-disk format, wire protocol and manifests follow 11. `tests/js` installs both: `hypercore` (10.31.12) and `hypercore-v11`.

## Building and Testing

### Basic commands
```bash
# Run tests
cargo test

# Run linting (note: strict lints enabled)
cargo clippy
```

### Running specific tests
```bash
# Run a single test
cargo test test_name
```

### JavaScript interoperability tests
Live replication against JS hypercore (`tests/js_replication.rs`) runs in the plain `cargo test`
on Unix. It uses the `rusty_nodejs_repl` crate to run a JS hypercore in Node.js and replicate
with it over TCP, so Node.js and npm must be installed.

In `tests/js_interop.rs`, JS hypercore 11 (`tests/js/interop.js`) and Rust take turns on one core on
disk.

### Running examples
```bash
cargo run --example memory
cargo run --example disk
cargo run --example replication
```

## Architecture

## Style guide

Favor reduced nesting wherever  possible.

### Core Data Structures

The `Hypercore` struct is the main entry point, built using `HypercoreBuilder`. Internally, it consists of:

- **Storage** (`storage.rs`): a handle on one RocksDB database, on disk or in memory, through
  `hypercore-storage-rs` (path dependency in `../ayo/`), and conversions to and from its rows. It
  holds one core for now.

- **HypercoreInnerInner** (`core/inner.rs`): the core's state in memory, behind a mutex. `commit`
  writes every kind of change as one atomic batch, and only then applies it in memory.

- **MerkleTree** (`tree/`): Sparse merkle tree storing cryptographic hashes. Roots are in memory,
  other nodes are read from storage, which caches them.

- **Bitfield** (`bitfield/`): Tracks which blocks are available locally (for sparse replication). Has `fixed` and `dynamic` implementations. Kept in memory, one row per page.

### Replication

The `replication/` module (always compiled in) handles:

- **Events** (`events.rs`): Broadcast events to peers using `async-broadcast`
- **Peer**: Represents remote peers with protocol state

Replication works by creating proofs in a source hypercore and verifying/applying them to destination hypercores.

### Key Modules

- **crypto/**: Cryptographic operations (signing, verification, hashing) using ed25519-dalek and blake2; `Manifest` itself is in `hypercore_schema`, `verifier.rs` signs and verifies tree heads by a core's key and manifest
- **builder.rs**: Fluent API for constructing Hypercore instances
- **common/**: Shared types including error types

## Code Style and Lints

This crate has strict linting enabled (see `.clippy.toml` and `lib.rs`):
- `#![forbid(unsafe_code)]` - no unsafe code allowed
- `#![cfg_attr(test, deny(warnings))]` - warnings become errors in tests
- Additional lints: `unreachable_pub`, `redundant_lifetimes`, `clippy::needless_pass_by_value`, etc.

All public APIs must have documentation (`missing_docs` warning).

## Testing Strategy

Tests are organized in:
- `tests/core.rs`: Core functionality tests
- `tests/model.rs`: Property-based tests using `proptest`
- `tests/js_interop.rs`: Javascript interoperability verification (on-disk format)
- `tests/js_replication.rs`: live replication against JS hypercore 10 and 11 over TCP, many scenarios
- `tests/js_manifest.rs`: manifest encoding, hashing and core signatures against JS hypercore 11
- `tests/common/`: Shared test utilities
- `tests/js/`: Javascript test harness code

## Important Implementation Details

- **Syncing**: a local append syncs the write-ahead log before it returns; blocks from peers don't
- **Storage is synchronous**: reads and writes block the thread, with the core's mutex held
- **Node indexing**: Uses flat-tree indices for merkle tree navigation
- **Crash recovery**: a batch is in the write-ahead log whole or not at all
