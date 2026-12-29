use hypercore::{
    HypercoreBuilder, PartialKeypair, Storage,
    hypercore_handshake::{
        Cipher, CipherTrait,
        state_machine::{SecStream, hc_specific::generate_keypair},
    },
};
use tempfile::Builder;
use tokio_util::compat::TokioAsyncReadCompatExt;
use uint24le_framing::Uint24LELengthPrefixedFraming;

/// Example on how to replicate a (disk) hypercore to another (memory) hypercore, over an
/// in-memory connection. With a real network, the streams would come from e.g. hyperswarm.
#[tokio::main]
async fn main() {
    // For the purposes of this example, first create a
    // temporary directory to hold hypercore.
    let dir = Builder::new()
        .prefix("examples_replication")
        .tempdir()
        .unwrap()
        .keep();

    // Create a disk storage, overwriting existing values.
    let overwrite = true;
    let storage = Storage::new_disk(&dir, overwrite)
        .await
        .expect("Could not create disk storage");

    // Build a new disk hypercore
    let origin_hypercore = HypercoreBuilder::new(storage)
        .build()
        .await
        .expect("Could not create disk hypercore");

    // Append values to the hypercore
    let batch: &[&[u8]] = &[b"Hello, ", b"from ", b"replicated ", b"hypercore!"];
    origin_hypercore.append_batch(batch).await.unwrap();

    // Store the public key
    let origin_public_key = origin_hypercore.key_pair().public;

    // Create a peer of the origin hypercore using the public key
    let replicated_hypercore = HypercoreBuilder::new(
        Storage::new_memory()
            .await
            .expect("Could not create memory storage"),
    )
    .key_pair(PartialKeypair {
        public: origin_public_key,
        secret: None,
    })
    .build()
    .await
    .expect("Could not create memory hypercore");

    // Connect the two. Attached, the replicated hypercore's replicator is driven by its own
    // `get`s while they wait for blocks.
    let (origin_stream, replicated_stream) = connected_pair();
    let origin_replication = origin_hypercore.replicate(origin_stream);
    replicated_hypercore.attach_replicator(replicated_hypercore.replicate(replicated_stream));

    // Read the four values in random order, converting binary back to string. Nothing is spawned:
    // the origin's side is polled here, alongside the reads, until they are done.
    let read_all = async {
        let mut values = Vec::new();
        for index in [3, 0, 2, 1] {
            let value = replicated_hypercore
                .get(index)
                .await
                .expect("Could not get value")
                .expect("A waiting get returns the value");
            values.push((index, String::from_utf8(value).unwrap()));
        }
        values.sort();
        values
            .into_iter()
            .map(|(_, value)| value)
            .collect::<String>()
    };
    tokio::select! {
        message = read_all => println!("{message}"), // prints "Hello, from replicated hypercore!"
        result = origin_replication => panic!("The connection closed early: {result:?}"),
    }
}

/// A pair of connected in-memory streams, encrypted as hypercore peers' connections are.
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
