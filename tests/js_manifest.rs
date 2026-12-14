//! Manifests agree with JS hypercore 11 (`hypercore-v11` in `tests/js`): the same bytes, the same
//! manifest hash, and so the same core key.
//!
//! Needs Node.js and npm; the first run installs `tests/js`'s packages if they are missing.
//!
//! Unix only: `rusty_nodejs_repl` starts Node.js through `sh` and stops it with `kill`.
#![cfg(unix)]
pub mod js;

use anyhow::Result;
use compact_encoding::CompactEncoding;
use data_encoding::HEXLOWER;
use hypercore::{DEFAULT_NAMESPACE, Manifest, ManifestSigner, Prologue};
use rusty_nodejs_repl::{Config, Repl};

async fn start_js() -> Result<Repl> {
    let mut config = Config::build()?;
    config.imports.push(
        "Hypercore = require('hypercore-v11');
c = require('compact-encoding');
messages = require('hypercore-v11/lib/messages');
Verifier = require('hypercore-v11/lib/verifier');
hex = (s) => Buffer.from(s, 'hex');"
            .into(),
    );
    config.path_to_node_modules = Some(js::node_modules());
    Ok(config.start().await?)
}

/// `manifest` as a JS object literal in the shape JS's manifest encoding takes.
fn to_js(manifest: &Manifest) -> String {
    let signers: Vec<String> = manifest
        .signers
        .iter()
        .map(|signer| {
            format!(
                "{{ signature: 'ed25519', namespace: hex('{}'), publicKey: hex('{}') }}",
                HEXLOWER.encode(&signer.namespace),
                HEXLOWER.encode(&signer.public_key)
            )
        })
        .collect();
    let prologue = manifest
        .prologue
        .as_ref()
        .map_or("null".into(), |prologue| {
            format!(
                "{{ hash: hex('{}'), length: {} }}",
                HEXLOWER.encode(&prologue.hash),
                prologue.length
            )
        });
    let linked = manifest.linked.as_ref().map_or("null".into(), |linked| {
        let keys: Vec<String> = linked
            .iter()
            .map(|key| format!("hex('{}')", HEXLOWER.encode(key)))
            .collect();
        format!("[{}]", keys.join(", "))
    });
    let user_data = manifest.user_data.as_ref().map_or("null".into(), |data| {
        format!("hex('{}')", HEXLOWER.encode(data))
    });
    format!(
        "{{ version: {}, hash: 'blake2b', allowPatch: {}, quorum: {}, signers: [{}], prologue: {prologue}, linked: {linked}, userData: {user_data} }}",
        manifest.version,
        manifest.allow_patch,
        manifest.quorum,
        signers.join(", ")
    )
}

fn signer(byte: u8) -> ManifestSigner {
    ManifestSigner {
        namespace: [byte; 32],
        public_key: [byte + 1; 32],
    }
}

/// One manifest of every shape the encoding has: each version 0 type, and version 1 and 2 with
/// and without each optional field.
fn manifests() -> Vec<Manifest> {
    let single = Manifest::default_signer([1; 32]);
    let multiple = Manifest {
        allow_patch: true,
        quorum: 2,
        signers: vec![signer(1), signer(3), signer(5)],
        ..single.clone()
    };
    let prologue = Some(Prologue {
        hash: [7; 32],
        length: 300,
    });
    vec![
        Manifest {
            version: 0,
            ..single.clone()
        },
        Manifest {
            version: 0,
            ..multiple.clone()
        },
        Manifest {
            version: 0,
            quorum: 0,
            signers: vec![],
            prologue: Some(Prologue {
                hash: [7; 32],
                length: 0,
            }),
            ..single.clone()
        },
        single.clone(),
        multiple.clone(),
        Manifest {
            prologue: prologue.clone(),
            ..multiple.clone()
        },
        Manifest {
            quorum: 0,
            signers: vec![],
            prologue: prologue.clone(),
            ..single.clone()
        },
        Manifest {
            version: 2,
            ..single.clone()
        },
        Manifest {
            version: 2,
            prologue,
            linked: Some(vec![[9; 32], [10; 32]]),
            user_data: Some(b"hello".to_vec()),
            ..multiple
        },
        Manifest {
            version: 2,
            linked: Some(vec![]),
            user_data: Some(vec![]),
            ..single
        },
    ]
}

#[tokio::test]
async fn manifests_encode_and_hash_as_in_js() -> Result<()> {
    let mut repl = start_js().await?;
    for manifest in manifests() {
        let rust_encoded = HEXLOWER.encode(&manifest.to_encoded_bytes()?);
        let rust_hash = HEXLOWER.encode(&manifest.hash()?);
        let js_encoded = repl
            .str_run(format!(
                "output(c.encode(messages.manifest, {}).toString('hex'))",
                to_js(&manifest)
            ))
            .await?;
        let js_hash = repl
            .str_run(format!(
                "output(Verifier.manifestHash({}).toString('hex'))",
                to_js(&manifest)
            ))
            .await?;
        assert_eq!(rust_encoded, js_encoded, "encoding of {manifest:?}");
        assert_eq!(rust_hash, js_hash, "hash of {manifest:?}");

        let js_bytes = HEXLOWER.decode(js_encoded.as_bytes())?;
        let (decoded, rest) = Manifest::decode(&js_bytes)?;
        assert!(rest.is_empty());
        assert_eq!(decoded, manifest, "decoding JS's encoding");
    }
    Ok(())
}

/// The key corestore 7 gives a core it creates from a name: `Hypercore.key` of a version 1
/// manifest naming just the public key. That covers [`DEFAULT_NAMESPACE`] and JS's defaults.
#[tokio::test]
async fn default_signer_hash_is_the_key_corestore_7_gives() -> Result<()> {
    let mut repl = start_js().await?;
    let public_key = [42; 32];
    let js_key = repl
        .str_run(format!(
            "output(Hypercore.key({{ version: 1, signers: [{{ publicKey: hex('{}') }}] }}).toString('hex'))",
            HEXLOWER.encode(&public_key)
        ))
        .await?;
    let js_default_namespace = repl
        .str_run("output(require('hypercore-v11/lib/caps').DEFAULT_NAMESPACE.toString('hex'))")
        .await?;
    assert_eq!(HEXLOWER.encode(&DEFAULT_NAMESPACE), js_default_namespace);
    assert_eq!(
        HEXLOWER.encode(&Manifest::default_signer(public_key).hash()?),
        js_key
    );
    Ok(())
}
