//! Manifests agree with JS hypercore 11 (`hypercore-v11` in `tests/js`): the same bytes, the same
//! manifest hash and so the same core key, and the same signatures by a core that has one.
//!
//! Needs Node.js and npm; the first run installs `tests/js`'s packages if they are missing.
//!
//! Unix only: `rusty_nodejs_repl` starts Node.js through `sh` and stops it with `kill`.
#![cfg(unix)]
pub mod js;

use anyhow::Result;
use compact_encoding::CompactEncoding;
use data_encoding::HEXLOWER;
use hypercore::{
    DEFAULT_NAMESPACE, Hypercore, HypercoreBuilder, Manifest, ManifestSigner, MultiSignature,
    PartialKeypair, Prologue, SigningKey, Storage,
};
use hypercore_schema::RequestUpgrade;
use rusty_nodejs_repl::{Config, Repl};
use tempfile::TempDir;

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

/// One manifest of every shape the encoding has: each version 0 type, and versions 1 to 3 with
/// and without optional fields.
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
            ..multiple.clone()
        },
        Manifest {
            version: 2,
            linked: Some(vec![]),
            user_data: Some(vec![]),
            ..single.clone()
        },
        Manifest {
            version: 3,
            ..single
        },
        Manifest {
            version: 3,
            linked: Some(vec![[9; 32], [10; 32]]),
            user_data: Some(b"hello".to_vec()),
            ..multiple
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

/// The signature `core` serves its peers for its current length.
async fn served_signature(core: &Hypercore) -> Result<Vec<u8>> {
    let whole_core = RequestUpgrade {
        start: 0,
        length: core.info().length,
    };
    let proof = core
        .create_proof(None, None, None, Some(whole_core))
        .await?
        .expect("the core has what was asked for");
    Ok(proof.upgrade.expect("an upgrade was asked for").signature)
}

/// The same key pair and blocks give the same key and, after every append, the same signature as
/// in JS, for a compat core and for one whose key is its manifest hash. Ed25519 signatures are
/// deterministic, so equal bytes mean JS accepts ours and we accept JS's.
#[tokio::test]
async fn cores_sign_as_in_js() -> Result<()> {
    let signing_key = SigningKey::from_bytes(&[42; 32]);
    let public_key = signing_key.verifying_key().to_bytes();
    let key_pair = PartialKeypair {
        public: signing_key.verifying_key(),
        secret: Some(signing_key.clone()),
    };
    let own_namespace = Manifest {
        signers: vec![ManifestSigner {
            namespace: [9; 32],
            public_key,
        }],
        ..Manifest::default_signer(public_key)
    };
    let linked = Manifest {
        version: 2,
        linked: Some(vec![[8; 32]]),
        user_data: Some(b"hello".to_vec()),
        ..Manifest::default_signer(public_key)
    };
    let version_3 = Manifest {
        version: 3,
        ..linked.clone()
    };
    let mut repl = start_js().await?;
    for manifest in [
        None,
        Some(Manifest::default_signer(public_key)),
        Some(own_namespace),
        Some(linked),
        Some(version_3),
    ] {
        let mut builder =
            HypercoreBuilder::new(Storage::new_memory().await?).key_pair(key_pair.clone());
        if let Some(manifest) = &manifest {
            builder = builder.manifest(manifest.clone());
        }
        let core = builder.build().await?;

        let js_storage = TempDir::new()?;
        let js_manifest = manifest.as_ref().map_or("null".into(), to_js);
        repl.run(format!(
            "core = new Hypercore({:?}, {{ compat: {}, manifest: {js_manifest}, keyPair: {{ publicKey: hex('{}'), secretKey: hex('{}') }} }}); await core.ready();",
            js_storage.path().display().to_string(),
            manifest.is_none(),
            HEXLOWER.encode(&public_key),
            HEXLOWER.encode(&signing_key.to_keypair_bytes()),
        ))
        .await?;
        let js_key = repl.str_run("output(core.key.toString('hex'))").await?;
        assert_eq!(HEXLOWER.encode(&core.key()), js_key, "key of {manifest:?}");

        for length in 1..=5 {
            let block = format!("block {length}");
            core.append(block.as_bytes()).await?;
            let js_signature = repl
                .str_run(format!(
                    "await core.append(Buffer.from('{block}')); output(core.core.state.signature.toString('hex'))"
                ))
                .await?;
            assert_eq!(
                HEXLOWER.encode(&served_signature(&core).await?),
                js_signature,
                "signature at length {length} of {manifest:?}"
            );
        }
        repl.run("await core.close();").await?;
    }
    Ok(())
}

/// Signers each sign for a shared core from a core of their own, and get the same signatures, and
/// the same assembled one, as in JS. So some of the signers can use JS and others Rust.
///
/// One signs 7 blocks and the other 6, for a shared core of 4. Their patches have a node in common,
/// which is in the signature once.
#[tokio::test]
async fn signers_sign_for_a_shared_core_as_in_js() -> Result<()> {
    let signing_keys = [1, 2, 3].map(|byte| SigningKey::from_bytes(&[byte; 32]));
    let manifest = Manifest {
        quorum: 2,
        allow_patch: true,
        signers: signing_keys
            .iter()
            .flat_map(|key| Manifest::default_signer(key.verifying_key().to_bytes()).signers)
            .collect(),
        ..Manifest::default_signer([0; 32])
    };
    let mut repl = start_js().await?;
    let js_storage = TempDir::new()?;
    repl.run(format!(
        "multisig = require('hypercore-v11/lib/multisig');
shared = new Hypercore({:?}, {{ manifest: {} }});
await shared.ready();
own = shared.session({{ name: 'own' }});
proofs = [];",
        js_storage.path().display().to_string(),
        to_js(&manifest)
    ))
    .await?;

    let mut proofs = vec![];
    let own_core = HypercoreBuilder::new(Storage::new_memory().await?)
        .build()
        .await?;
    for (signer, signing_key, signed_length) in [(2, &signing_keys[2], 6), (0, &signing_keys[0], 7)]
    {
        while own_core.info().length < signed_length {
            own_core.append(b"block").await?;
            repl.run("await own.append(Buffer.from('block'));").await?;
        }
        let proof = own_core
            .sign_for(&manifest, signing_key, signed_length)
            .await?;
        let proof = own_core.patch_proof(proof, 4..signed_length).await?;
        assert_eq!(proof.signer, signer);
        let js_signature = repl
            .str_run(format!(
                "signature = shared.core.verifier.sign(own.state.createTreeBatch(), {{ publicKey: hex('{}'), secretKey: hex('{}') }});
proofs.push(await multisig.partialSignature({{ state: own.state }}, {signer}, 4, own.length, signature));
output(signature.toString('hex'))",
                HEXLOWER.encode(signing_key.verifying_key().as_bytes()),
                HEXLOWER.encode(&signing_key.to_keypair_bytes()),
            ))
            .await?;
        assert_eq!(HEXLOWER.encode(&proof.signature), js_signature);
        proofs.push(proof);
    }
    let js_assembled = repl
        .str_run("output(multisig.assemble(proofs).toString('hex'))")
        .await?;
    let node_counts: Vec<usize> = (proofs.iter())
        .map(|proof| proof.patch.as_ref().map_or(0, |patch| patch.nodes.len()))
        .collect();
    assert_eq!(node_counts, [1, 2]);
    let assembled = MultiSignature::assemble(proofs).to_encoded_bytes()?;
    assert_eq!(HEXLOWER.encode(&assembled), js_assembled);
    repl.run("await own.close(); await shared.close();").await?;
    Ok(())
}
