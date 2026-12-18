# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is the **hypercore** crate, a Rust implementation of the Hypercore protocol - a secure, distributed append-only log. It aims for binary compatibility with the Javascript LTS version for disk storage while maintaining interoperability with the wire protocol.

Key characteristics:
- **100% Safe Rust**: Uses `#![forbid(unsafe_code)]`
- **Structured concurrency**: Avoids `tokio::spawn`; work only happens when polled

## JavaScript implementation

The original JavaScript implementation of hypercore is located in  `/home/blake/git/hyper/js/hypercore/.`.

We are moving from JS hypercore **v10.31.10** (the tag that checkout is on) to compatibility with
JS hypercore **11**, so that a Rust hyperdrive can interoperate with the latest JS hyperdrive
(13.x, on hypercore 11 and corestore 7). Hypercore 11 sources are at the `v11.*` tags of the
same checkout. The on-disk format stays hypercore 10's for now; the wire protocol and manifests
follow 11. `tests/js` installs both: `hypercore` (10.31.12) and `hypercore-v11`.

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

# Run tests with specific runtime
cargo test --no-default-features --features tokio
cargo test --no-default-features --features async-std
```

### JavaScript interoperability tests
Live replication against JS hypercore (`tests/js_replication.rs`) runs in the plain `cargo test`
on Unix. It uses the `rusty_nodejs_repl` crate to run a JS hypercore in Node.js and replicate
with it over TCP, so Node.js and npm must be installed.

The on-disk format checks (`tests/js_interop.rs`) are behind a feature, because their setup
deletes and reinstalls `tests/js/node_modules` from the network on every run:
```bash
cargo test --features js_interop_tests
```
They run npm scripts (`tests/js/interop.js`) and check that both implementations produce
identical on-disk results.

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

- **Oplog** (`oplog/`): Append-only operation log with dual-header structure for crash recovery. Headers alternate between two memory areas for atomic updates. Stores entries with CRC checksums.

- **MerkleTree** (`tree/`): Sparse merkle tree storing cryptographic hashes. Uses root indices to track tree state. Supports optional Moka cache for node lookups (with `cache` feature).

- **BlockStore** (`data/`): Stores actual data blocks indexed by position.

- **Bitfield** (`bitfield/`): Tracks which blocks are available locally (for sparse replication). Has `fixed` and `dynamic` implementations.

- **Storage** (`storage/`): Abstraction over storage backends (memory/disk). Splits data into four stores: `tree`, `data`, `bitfield`, and `oplog`. Non-WASM targets use `random-access-disk`; WASM uses `random-access-memory`.

### Replication

The `replication/` module (always compiled in) handles:

- **Events** (`events.rs`): Broadcast events to peers using `async-broadcast`
- **Peer**: Represents remote peers with protocol state

Replication works by creating proofs in a source hypercore and verifying/applying them to destination hypercores.

### Key Modules

- **crypto/**: Cryptographic operations (signing, verification, hashing) using ed25519-dalek and blake2; `Manifest` itself is in `hypercore_schema`, `verifier.rs` signs and verifies tree heads by a core's key and manifest
- **builder.rs**: Fluent API for constructing Hypercore instances
- **common/**: Shared types including error types, store definitions, and internal utilities

## Features

Default features: `sparse`, `cache`

- `tokio` / `async-std`: Choose async runtime (mutually exclusive, at least one required)
- `sparse`: Enables sparse file support for disk storage
- `cache`: Moka-based cache for merkle tree nodes
- `js_interop_tests`: Enables Javascript interoperability tests (dev-only)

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

- **Header structure**: Uses dual-header approach where headers alternate between two 4KB regions for atomic updates
- **Oplog entries**: Each entry has an 8-byte "leader" (4-byte CRC + 4-byte length/flags)
- **Storage flush**: Uses `skip_flush_count` for batching writes (mirrors JS `autoFlush`)
- **Node indexing**: Uses flat-tree indices for merkle tree navigation
- **Crash recovery**: Oplog design ensures consistency even if process crashes during write
