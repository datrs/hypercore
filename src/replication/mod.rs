//! Hypercore to Hypercore replication
pub(crate) mod download;
pub mod events;
mod update;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures::{
    Stream, StreamExt,
    stream::{FuturesUnordered, SelectAll},
};
use hypercore_handshake::CipherTrait;
use hypercore_protocol::{
    Channel, Message, Protocol, discovery_key,
    schema::{Cancel, Data, NoData, Range, Request, Synchronize},
};
use range_set_blaze::RangeSetBlaze;
use tracing::{debug, error, trace, warn};

use crate::{
    AppendOutcome, Hypercore, HypercoreError, Info, PartialKeypair,
    core::inner::{
        CreateProofFuture, HypercoreInner, MissingNodesFuture, VerifyAndApplyProofFuture,
    },
};
use hypercore_schema::{RequestBlock, RequestSeek, RequestUpgrade};

pub use download::{Download, DownloadDoneFuture, DownloadRange};
pub use events::Event;
pub use update::{PeerBlockCount, UpdateFuture, UpdateOptions};

use async_broadcast::Receiver;

/// Methods related to just this core's information
pub trait CoreInfo {
    /// Get core info (see: [`crate::Hypercore::info`]
    fn info(&self) -> impl Future<Output = Info> + Send;
    /// Get the key_pair (see: [`crate::Hypercore::key_pair`]
    fn key_pair(&self) -> impl Future<Output = Option<PartialKeypair>> + Send;
}

/// Error for ReplicationMethods trait
#[derive(thiserror::Error, Debug)]
pub enum ReplicationMethodsError {
    /// Error from hypercore
    #[error("Got a hypercore error: [{0}]")]
    HypercoreError(#[from] HypercoreError),
    /// Error from CoreMethods
    #[error("Got a CoreMethods error: [{0}]")]
    CoreMethodsError(#[from] CoreMethodsError),
}

/// Methods needed for replication
pub trait ReplicationMethods: CoreInfo + Send {
    /// ref Core::verify_and_apply_proof
    fn verify_and_apply_proof(
        &self,
        proof: hypercore_schema::Proof,
    ) -> impl Future<Output = Result<bool, ReplicationMethodsError>> + Send;
    /// ref Core::missing_nodes
    fn missing_nodes(
        &self,
        index: u64,
    ) -> impl Future<Output = Result<u64, ReplicationMethodsError>> + Send;
    /// ref Core::create_proof
    fn create_proof(
        &self,
        block: Option<RequestBlock>,
        hash: Option<RequestBlock>,
        seek: Option<RequestSeek>,
        upgrade: Option<RequestUpgrade>,
    ) -> impl Future<Output = Result<Option<hypercore_schema::Proof>, ReplicationMethodsError>> + Send;
    /// subscribe to core events
    fn event_subscribe(&self) -> impl Future<Output = Receiver<Event>>;
}

/// Error for CoreMethods trait
#[derive(thiserror::Error, Debug)]
pub enum CoreMethodsError {
    /// Error from hypercore
    #[error("Got a hypercore error [{0}]")]
    HypercoreError(#[from] HypercoreError),
}

/// Trait for things that consume [`crate::Hypercore`].
pub trait CoreMethods: CoreInfo {
    /// Check if the core has the block at the given index locally
    fn has(&self, index: u64) -> impl Future<Output = bool> + Send;

    /// get a block
    fn get(
        &self,
        index: u64,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, CoreMethodsError>> + Send;

    /// Append data to the core
    fn append(
        &self,
        data: &[u8],
    ) -> impl Future<Output = Result<AppendOutcome, CoreMethodsError>> + Send;

    /// Append a batch of data to the core
    fn append_batch<A: AsRef<[u8]>, B: AsRef<[A]> + Send>(
        &self,
        batch: B,
    ) -> impl Future<Output = Result<AppendOutcome, CoreMethodsError>> + Send;
}

/// How many block requests for download ranges may be on the wire to one peer at once.
/// JS v10.31.10 allows 32 to 512 (`DEFAULT_MAX_INFLIGHT`), scaled up by the connection's RTT
/// past 50 ms (`getMaxInflight`); this one is fixed.
const MAX_BLOCK_REQUESTS_IN_FLIGHT_PER_PEER: usize = 16;

/// How long a block request may go unanswered before it is released, so another peer (or this
/// one) can be asked. JS has no such timeout; it is the backstop for a peer that neither
/// answers nor sends `NoData` nor closes. Generous because UDX recovers a lost packet only
/// after a retransmit timeout of at least a second, and repeated losses compound.
const BLOCK_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Request id of the upgrade request: one per peer at a time.
const UPGRADE_REQUEST_ID: u64 = 1;

/// A block request's id: its index plus 2, so a `NoData` names the block it answers and never
/// collides with [`UPGRADE_REQUEST_ID`]. 0 stays unused (JS uses it for fork-conflict checks).
fn block_request_id(index: u64) -> u64 {
    index + 2
}

/// Inverse of [`block_request_id`].
fn block_index_of_request_id(request_id: u64) -> Option<u64> {
    request_id.checked_sub(2)
}

// ── Remote bitfield ────────────────────────────────────────────────────────────

/// Which blocks a remote peer says it has. Stored as a set of ranges, because peers announce
/// what they have as contiguous runs, so this stays small even for long cores.
#[derive(Debug)]
struct RemoteBitfield(RangeSetBlaze<u64>);

impl RemoteBitfield {
    fn new() -> Self {
        Self(RangeSetBlaze::new())
    }

    fn get(&self, index: u64) -> bool {
        self.0.contains(index)
    }

    /// The first block at or after `index` the peer has.
    fn first_at_or_after(&self, index: u64) -> Option<u64> {
        self.0
            .ranges()
            .find(|range| *range.end() >= index)
            .map(|range| (*range.start()).max(index))
    }

    fn count_in(&self, blocks: &std::ops::Range<u64>) -> u64 {
        self.0
            .ranges()
            .map(|run| {
                let start = blocks.start.max(*run.start());
                let end = blocks.end.min(run.end().saturating_add(1));
                end.saturating_sub(start)
            })
            .sum()
    }

    fn set_range(&mut self, start: u64, length: u64, value: bool) {
        // `range-set-blaze` panics on an empty `start..start`, and a peer may send length 0.
        if length == 0 {
            return;
        }
        let range = start..=(start + length - 1);
        if value {
            self.0.ranges_insert(range);
        } else {
            self.0 = &self.0 - &RangeSetBlaze::from_iter([range]);
        }
    }
}

// ── PeerSyncState ──────────────────────────────────────────────────────────────

/// Generate paired getter/setter methods over atomic fields.
macro_rules! atomic_accessors {
    ($($get:ident / $set:ident : $ty:ty),* $(,)?) => {
        $(
            pub(crate) fn $get(&self) -> $ty {
                self.$get.load(Ordering::Relaxed)
            }
            pub(crate) fn $set(&self, value: $ty) {
                self.$get.store(value, Ordering::Relaxed)
            }
        )*
    };
}

/// The slice of one peer's protocol state that the core itself needs, in order to answer
/// "could any peer still upgrade me?" — see [`crate::Hypercore::update`].
///
/// Owned by the [`ChannelState`] that writes it. The core holds only [`std::sync::Weak`]
/// observers, so when a channel goes away its entry simply becomes unreachable and is pruned
/// on the next read; there is no deregistration to get wrong.
#[derive(Debug)]
pub(crate) struct PeerSyncState {
    /// Unique in this process, for telling peers apart in logs.
    pub(crate) peer_id: u64,
    /// The peer has sent us at least one [`Synchronize`].
    remote_synced: AtomicBool,
    remote_fork: AtomicU64,
    remote_length: AtomicU64,
    /// The peer says it can serve us an upgrade starting from the length we last told it.
    remote_can_upgrade: AtomicBool,
    /// The length of *ours* that the peer has echoed back to us.
    length_acked: AtomicU64,
    /// An upgrade [`Request`] is on the wire and its [`Data`] has not been applied yet.
    upgrade_inflight: AtomicBool,
    remote_bitfield: Mutex<RemoteBitfield>,
}

impl Default for PeerSyncState {
    fn default() -> Self {
        static NEXT_PEER_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            peer_id: NEXT_PEER_ID.fetch_add(1, Ordering::Relaxed),
            remote_synced: AtomicBool::default(),
            remote_fork: AtomicU64::default(),
            remote_length: AtomicU64::default(),
            remote_can_upgrade: AtomicBool::default(),
            length_acked: AtomicU64::default(),
            upgrade_inflight: AtomicBool::default(),
            remote_bitfield: Mutex::new(RemoteBitfield::new()),
        }
    }
}

impl PeerSyncState {
    atomic_accessors! {
        remote_synced / set_remote_synced: bool,
        remote_fork / set_remote_fork: u64,
        remote_length / set_remote_length: u64,
        remote_can_upgrade / set_remote_can_upgrade: bool,
        length_acked / set_length_acked: u64,
        upgrade_inflight / set_upgrade_inflight: bool,
    }

    fn remote_bitfield(&self) -> MutexGuard<'_, RemoteBitfield> {
        self.remote_bitfield.lock().unwrap()
    }
}

// ── PeerState ──────────────────────────────────────────────────────────────────

struct PeerState {
    can_upgrade: bool,
    remote_uploading: bool,
    remote_downloading: bool,
    /// The peer can send us the core's manifest.
    remote_has_manifest: bool,
    /// The subset of this state the core can observe. See [`PeerSyncState`].
    shared: Arc<PeerSyncState>,
}

impl Default for PeerState {
    fn default() -> Self {
        Self {
            can_upgrade: true,
            remote_uploading: true,
            remote_downloading: true,
            remote_has_manifest: false,
            shared: Arc::new(PeerSyncState::default()),
        }
    }
}

// ── ChannelState ───────────────────────────────────────────────────────────────

struct ChannelState {
    channel: Channel,
    state: PeerState,
    synced: bool,

    // Outgoing batches; drained one at a time through pending_send.
    outgoing: VecDeque<Vec<Message>>,
    pending_send: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,

    // Incoming Requests and Data, each handled one at a time in arrival order. They queue
    // rather than being dropped while the previous one is in flight: the peer never re-sends
    // a request, so a dropped upgrade request (or its answer) stalls this channel for good.
    incoming_requests: VecDeque<Request>,
    incoming_data: VecDeque<Data>,

    // Incoming Request → create_proof
    pending_create_proof: Option<CreateProofFuture>,
    pending_create_proof_id: u64,
    pending_create_proof_fork: u64,
    pending_create_proof_wants_manifest: bool,

    // Incoming Data → verify_and_apply_proof
    pending_verify_apply: Option<VerifyAndApplyProofFuture>,
    /// The block `pending_verify_apply` is storing, if its `Data` had one.
    block_being_applied: Option<u64>,
    /// The Data being applied carries an upgrade, so `upgrade_inflight` clears once it is.
    pending_data_has_upgrade: bool,

    // Block request queue: each index needs a missing_nodes call before we
    // can send the Request message.
    pending_request_indices: VecDeque<u64>,
    pending_missing_nodes: Option<(u64, MissingNodesFuture)>,
    /// Blocks claimed for a request to this peer (see [`HypercoreInner::try_claim_block_request`])
    /// whose `Data` or `NoData` has not arrived yet, including ones still waiting on
    /// `missing_nodes`, with when each was claimed. It caps download-range requests at
    /// [`MAX_BLOCK_REQUESTS_IN_FLIGHT_PER_PEER`], and a request older than
    /// [`BLOCK_REQUEST_TIMEOUT`] is released so the block can be asked for again.
    blocks_requested_in_flight: BTreeMap<u64, tokio::time::Instant>,
    /// Fires when the oldest request in `blocks_requested_in_flight` times out.
    block_request_timeout: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Blocks this peer answered `NoData` for or left unanswered past
    /// [`BLOCK_REQUEST_TIMEOUT`]. Not asked of it again, though it may still advertise them, so
    /// another peer gets the request instead of this one retrying in a loop.
    blocks_this_peer_did_not_serve: BTreeSet<u64>,

    // (our fork, our length, their length) of the last upgrade Request we sent, so that
    // re-checking every poll does not re-send the same request.
    last_upgrade_requested: Option<(u64, u64, u64)>,

    // Core events (Get / Have / DataUpgrade / Upgrade)
    core_events: async_broadcast::Receiver<events::Event>,
}

fn asks_only_for_manifest(request: &Request) -> bool {
    request.manifest
        && request.block.is_none()
        && request.hash.is_none()
        && request.seek.is_none()
        && request.upgrade.is_none()
}

impl ChannelState {
    /// Registers this peer with `inner`, so that [`crate::Hypercore::update`] can see its
    /// advertised length. The registry holds a `Weak`, so dropping this `ChannelState` is
    /// all the deregistration there is.
    fn new(channel: Channel, inner: &HypercoreInner) -> Self {
        let state = PeerState::default();
        debug!(peer_id = state.shared.peer_id, "replication channel opened");
        inner.register_peer(&state.shared);
        inner.send_event(events::PeerSync {});
        Self {
            channel,
            state,
            synced: false,
            outgoing: VecDeque::new(),
            pending_send: None,
            incoming_requests: VecDeque::new(),
            incoming_data: VecDeque::new(),
            pending_create_proof: None,
            pending_create_proof_id: 0,
            pending_create_proof_fork: 0,
            pending_create_proof_wants_manifest: false,
            pending_verify_apply: None,
            block_being_applied: None,
            pending_data_has_upgrade: false,
            pending_request_indices: VecDeque::new(),
            pending_missing_nodes: None,
            blocks_requested_in_flight: BTreeMap::new(),
            block_request_timeout: None,
            blocks_this_peer_did_not_serve: BTreeSet::new(),
            last_upgrade_requested: None,
            core_events: inner.event_subscribe(),
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        inner: &HypercoreInner,
    ) -> Poll<Result<(), HypercoreError>> {
        // ── Drive pending send ─────────────────────────────────────────────────
        if let Some(ref mut fut) = self.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => self.pending_send = None,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Pending => {}
            }
        }
        if self.pending_send.is_none()
            && let Some(batch) = self.outgoing.pop_front()
        {
            let channel = self.channel.clone();
            self.pending_send = Some(Box::pin(async move { channel.send_batch(&batch).await }));
            cx.waker().wake_by_ref();
        }

        // ── Initial sync ───────────────────────────────────────────────────────
        if !self.synced {
            self.announce_everything(inner);
            self.synced = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        // ── Poll core events ───────────────────────────────────────────────────
        let mut handled_core_event = false;
        loop {
            match Pin::new(&mut self.core_events).poll_recv(cx) {
                Poll::Ready(Some(Ok(event))) => {
                    self.on_core_event(event, inner);
                    handled_core_event = true;
                }
                // Some of the missed events may have been of new blocks, which the peer would never
                // learn we have.
                Poll::Ready(Some(Err(error))) => {
                    debug!(%error, "missed core events; announcing everything again");
                    self.announce_everything(inner);
                    handled_core_event = true;
                }
                Poll::Ready(None) => break,
                Poll::Pending => break,
            }
        }
        if handled_core_event {
            // More work to do
            cx.waker().wake_by_ref();
        }

        // ── Drive pending_missing_nodes ────────────────────────────────────────
        if let Some((index, ref mut fut)) = self.pending_missing_nodes {
            match Pin::new(fut).poll(cx) {
                Poll::Ready(Ok(nodes)) => {
                    self.pending_missing_nodes = None;
                    if !self.state.shared.remote_bitfield().get(index)
                        || self.state.shared.remote_length() <= index
                    {
                        self.release_block_request(index, inner);
                    } else {
                        let info = inner.info();
                        trace!(
                            index,
                            our_length = info.length,
                            peer_length = self.state.shared.remote_length(),
                            "send Request (block)"
                        );
                        self.outgoing.push_back(vec![Message::Request(Request {
                            id: block_request_id(index),
                            fork: info.fork,
                            block: Some(RequestBlock { index, nodes }),
                            hash: None,
                            seek: None,
                            upgrade: None,
                            manifest: false,
                            priority: 42,
                        })]);
                        cx.waker().wake_by_ref();
                    }
                    if let Some(next) = self.next_block_to_request(inner) {
                        self.pending_missing_nodes =
                            Some((next, inner.missing_nodes_from_merkle_tree_index(next * 2)));
                        cx.waker().wake_by_ref();
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        } else if let Some(index) = self.next_block_to_request(inner) {
            self.pending_missing_nodes =
                Some((index, inner.missing_nodes_from_merkle_tree_index(index * 2)));
            cx.waker().wake_by_ref();
        }

        // ── Drive pending_create_proof ─────────────────────────────────────────
        if self.pending_create_proof.is_none()
            && let Some(request) = self.incoming_requests.pop_front()
        {
            self.pending_create_proof_id = request.id;
            self.pending_create_proof_fork = request.fork;
            self.pending_create_proof_wants_manifest = request.manifest;
            self.pending_create_proof = Some(inner.create_proof(
                request.block,
                request.hash,
                request.seek,
                request.upgrade,
            ));
        }
        if let Some(ref mut fut) = self.pending_create_proof {
            match Pin::new(fut).poll(cx) {
                Poll::Ready(Ok(maybe_proof)) => {
                    let req_id = self.pending_create_proof_id;
                    let req_fork = self.pending_create_proof_fork;
                    self.pending_create_proof = None;
                    if !self.incoming_requests.is_empty() {
                        cx.waker().wake_by_ref();
                    }
                    let manifest = if self.pending_create_proof_wants_manifest {
                        inner.manifest_needed_by_peers().map(Box::new)
                    } else {
                        None
                    };
                    let reply = match maybe_proof {
                        Some(proof) => Message::Data(Data {
                            request: req_id,
                            fork: req_fork,
                            hash: proof.hash,
                            block: proof.block,
                            seek: proof.seek,
                            upgrade: proof.upgrade,
                            manifest,
                        }),
                        // We can't serve it (say, a block we no longer have). Say so, as JS
                        // does, so the peer asks someone else instead of waiting on us.
                        None => {
                            debug!(
                                peer_id = self.state.shared.peer_id,
                                request_id = req_id,
                                "send NoData"
                            );
                            Message::NoData(NoData { request: req_id })
                        }
                    };
                    self.outgoing.push_back(vec![reply]);
                    cx.waker().wake_by_ref();
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }

        // ── Drive pending_verify_apply ─────────────────────────────────────────
        if self.pending_verify_apply.is_none()
            && let Some(data) = self.incoming_data.pop_front()
        {
            // Answered, so another block can be requested, but this one stays claimed until it is
            // stored. Until then it counts as missing, and would be requested again.
            self.block_being_applied = data.block.as_ref().map(|block| block.index);
            if let Some(index) = self.block_being_applied {
                self.blocks_requested_in_flight.remove(&index);
            }
            self.pending_data_has_upgrade = data.upgrade.is_some();
            self.pending_verify_apply = Some(inner.verify_and_apply_proof(data.into_proof()));
        }
        if let Some(ref mut fut) = self.pending_verify_apply {
            match Pin::new(fut).poll(cx) {
                // Nothing is requested on the back of a reply: blocks are fetched only for a
                // waiting `get` or a download range (`next_block_to_request`), as in JS.
                Poll::Ready(result) => {
                    self.pending_verify_apply = None;
                    // Whether or not it verified: one that failed can be requested again.
                    if let Some(index) = self.block_being_applied.take() {
                        inner.release_block_request(index, &self.state.shared);
                    }
                    if std::mem::take(&mut self.pending_data_has_upgrade) {
                        self.state.shared.set_upgrade_inflight(false);
                    }
                    result?;
                    // A request slot freed up, and the next Data may be queued.
                    cx.waker().wake_by_ref();
                }
                Poll::Pending => {}
            }
        }

        // ── Release block requests that have gone unanswered too long ──────────
        self.release_timed_out_block_requests(cx, inner);

        // ── Re-check whether we should ask this peer for an upgrade ────────────
        // The peer's Synchronize may have arrived at a moment when we could not act on it
        // (e.g. it had not yet acked our length). This is the analogue of JS's `updateAll`.
        if self.maybe_request_upgrade(inner) {
            cx.waker().wake_by_ref();
        }

        // ── Poll channel for incoming messages ─────────────────────────────────
        match Pin::new(&mut self.channel).poll_next(cx) {
            Poll::Ready(Some(message)) => {
                self.on_message(message, inner);
                cx.waker().wake_by_ref();
            }
            Poll::Ready(None) => return Poll::Ready(Ok(())),
            Poll::Pending => {}
        }

        Poll::Pending
    }

    fn on_message(&mut self, message: Message, inner: &HypercoreInner) {
        match message {
            Message::Synchronize(msg) => self.on_synchronize(&msg, inner),
            Message::Request(request) if asks_only_for_manifest(&request) => {
                self.send_manifest(&request, inner)
            }
            Message::Request(request) => {
                if self.pending_create_proof.is_some() {
                    trace!(
                        request_id = request.id,
                        queued_requests = self.incoming_requests.len() + 1,
                        "recv Request while building a proof; queued"
                    );
                }
                self.incoming_requests.push_back(request);
            }
            Message::Data(data) => {
                if self.pending_verify_apply.is_some() {
                    trace!(
                        request_id = data.request,
                        queued_data = self.incoming_data.len() + 1,
                        "recv Data while applying a proof; queued"
                    );
                }
                self.incoming_data.push_back(data);
            }
            Message::Range(Range {
                start,
                length,
                drop,
            }) => {
                self.state
                    .shared
                    .remote_bitfield()
                    .set_range(start, length, !drop);
            }
            Message::NoData(NoData { request }) => self.on_no_data(request, inner),
            _ => {}
        }
    }

    /// Answer a request for nothing but our manifest. There is nothing to prove, and an empty core,
    /// which JS hypercore 11 asks for its manifest like this, can't make a proof.
    fn send_manifest(&mut self, request: &Request, inner: &HypercoreInner) {
        let reply = match inner.manifest_needed_by_peers() {
            Some(manifest) => Message::Data(Data {
                request: request.id,
                fork: inner.info().fork,
                block: None,
                hash: None,
                seek: None,
                upgrade: None,
                manifest: Some(Box::new(manifest)),
            }),
            None => Message::NoData(NoData {
                request: request.id,
            }),
        };
        self.outgoing.push_back(vec![reply]);
    }

    /// Tells the peer about our core, and that we believe its length is `remote_length`.
    fn synchronize_message(
        &self,
        inner: &HypercoreInner,
        info: &crate::Info,
        remote_length: u64,
    ) -> Message {
        Message::Synchronize(Synchronize {
            fork: info.fork,
            length: info.length,
            remote_length,
            can_upgrade: self.state.can_upgrade,
            uploading: true,
            downloading: true,
            has_manifest: inner.manifest_needed_by_peers().is_some(),
        })
    }

    fn on_synchronize(&mut self, msg: &Synchronize, inner: &HypercoreInner) {
        let info = inner.info();
        let first_sync = !self.state.shared.remote_synced();
        let same_fork = msg.fork == info.fork;

        // `msg.remote_length` is the peer's view of *our* length. It becomes our `length_acked`,
        // which gates `maybe_request_upgrade` — so when replication stalls with the peer ahead of
        // us, this is the line that shows whether the peer's view of us has gone stale.
        trace!(
            our_length = info.length,
            peer_length = msg.length,
            peer_thinks_our_length_is = msg.remote_length,
            first_sync,
            same_fork,
            "recv Synchronize"
        );

        let shared = &self.state.shared;
        shared.set_remote_fork(msg.fork);
        shared.set_remote_length(msg.length);
        shared.set_remote_can_upgrade(msg.can_upgrade);
        shared.set_remote_synced(true);
        shared.set_length_acked(if same_fork { msg.remote_length } else { 0 });
        self.state.remote_uploading = msg.uploading;
        self.state.remote_downloading = msg.downloading;
        self.state.remote_has_manifest = msg.has_manifest;

        // Like JS `onsync`'s `signalUpgrade`, also answer when we are ahead: the peer only
        // requests an upgrade once we have acked its length, and every Synchronize we sent
        // before this one carried our older view of it.
        if first_sync || (same_fork && info.length > msg.length) {
            let reply = self.synchronize_message(inner, &info, self.state.shared.remote_length());
            self.outgoing.push_back(vec![reply]);
        }

        self.maybe_request_upgrade(inner);

        // Wake any `Hypercore::update` waiting on this peer's advertised length.
        inner.send_event(events::PeerSync {});
    }

    /// The next block to request from this peer, claimed for it: first one a waiting `get`
    /// asked for, then the next one a download range wants.
    fn next_block_to_request(&mut self, inner: &HypercoreInner) -> Option<u64> {
        let index = self
            .pop_block_wanted_by_get(inner)
            .or_else(|| self.next_block_in_download_ranges(inner))?;
        self.blocks_requested_in_flight
            .insert(index, tokio::time::Instant::now());
        Some(index)
    }

    /// The peer can't serve one of our requests. Release a block request so another peer is
    /// asked; for the upgrade request, stop waiting on it (the same request is not re-sent to
    /// this peer until our length or theirs changes).
    fn on_no_data(&mut self, request_id: u64, inner: &HypercoreInner) {
        let peer_id = self.state.shared.peer_id;
        if request_id == UPGRADE_REQUEST_ID {
            debug!(peer_id, "recv NoData for our upgrade request");
            self.state.shared.set_upgrade_inflight(false);
            return;
        }
        let Some(index) = block_index_of_request_id(request_id) else {
            return;
        };
        if !self.blocks_requested_in_flight.contains_key(&index) {
            return;
        }
        debug!(peer_id, index, "recv NoData for a block; asking elsewhere");
        self.release_block_request(index, inner);
        self.blocks_this_peer_did_not_serve.insert(index);
        inner.send_event(events::BlockRequestReleased {});
    }

    /// Release requests this peer has left unanswered for [`BLOCK_REQUEST_TIMEOUT`], tell it
    /// with `Cancel`, and wake whoever wants those blocks so they are asked for again. Arms
    /// [`Self::block_request_timeout`] for the oldest request still waiting.
    fn release_timed_out_block_requests(&mut self, cx: &mut Context<'_>, inner: &HypercoreInner) {
        let now = tokio::time::Instant::now();
        let timed_out: Vec<u64> = self
            .blocks_requested_in_flight
            .iter()
            .filter(|(_, requested_at)| now.duration_since(**requested_at) >= BLOCK_REQUEST_TIMEOUT)
            .map(|(index, _)| *index)
            .collect();
        for &index in &timed_out {
            warn!(
                peer_id = self.state.shared.peer_id,
                index,
                timeout = ?BLOCK_REQUEST_TIMEOUT,
                "block request unanswered; releasing it so the block is asked for again"
            );
            self.release_block_request(index, inner);
            self.blocks_this_peer_did_not_serve.insert(index);
            self.outgoing.push_back(vec![Message::Cancel(Cancel {
                request: block_request_id(index),
            })]);
        }
        if !timed_out.is_empty() {
            inner.send_event(events::BlockRequestReleased {});
            cx.waker().wake_by_ref();
        }

        let Some(oldest) = self.blocks_requested_in_flight.values().min() else {
            self.block_request_timeout = None;
            return;
        };
        let deadline = *oldest + BLOCK_REQUEST_TIMEOUT;
        let timer = self
            .block_request_timeout
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        if timer.deadline() != deadline {
            timer.as_mut().reset(deadline);
        }
        if timer.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
    }

    /// Undo [`Self::next_block_to_request`]'s claim on a block this peer will not send, or whose
    /// request was not sent.
    fn release_block_request(&mut self, index: u64, inner: &HypercoreInner) {
        self.blocks_requested_in_flight.remove(&index);
        inner.release_block_request(index, &self.state.shared);
    }

    /// The next block index a waiting `get` queued, claimed for this peer.
    ///
    /// Drops indices past our verified length. Verifying those needs tree nodes we only get
    /// with an upgrade, so requesting them alone fails (JS bundles an upgrade into such a
    /// request instead). They are not lost: a waiting `Hypercore::get` re-emits its `Get` on
    /// every `DataUpgrade`.
    ///
    /// Also drops indices already stored locally, and ones some peer already has a request on
    /// the wire for: duplicate requests bring duplicate replies.
    fn pop_block_wanted_by_get(&mut self, inner: &HypercoreInner) -> Option<u64> {
        let our_length = inner.info().length;
        while let Some(index) = self.pending_request_indices.pop_front() {
            if index >= our_length {
                trace!(
                    index,
                    our_length,
                    "not requesting block past our verified length; waiting for the upgrade"
                );
                continue;
            }
            if inner.has(index)
                || self.blocks_this_peer_did_not_serve.contains(&index)
                || !inner.try_claim_block_request(index, &self.state.shared)
            {
                continue;
            }
            return Some(index);
        }
        None
    }

    /// The first block of the oldest download range that has one this peer can serve: not
    /// stored locally, inside both our verified length and the peer's length, held by the
    /// peer, and not already on the wire to some peer. Claimed for this peer.
    ///
    /// Nothing once this peer has [`MAX_BLOCK_REQUESTS_IN_FLIGHT_PER_PEER`] requests
    /// outstanding. Blocks past our verified length wait for the upgrade, as in
    /// [`Self::pop_block_wanted_by_get`].
    fn next_block_in_download_ranges(&self, inner: &HypercoreInner) -> Option<u64> {
        if self.blocks_requested_in_flight.len() >= MAX_BLOCK_REQUESTS_IN_FLIGHT_PER_PEER {
            return None;
        }
        let info = inner.info();
        let shared = &self.state.shared;
        if !shared.remote_synced() || shared.remote_fork() != info.fork {
            return None;
        }
        let verifiable_end = info.length.min(shared.remote_length());
        for range in inner.download_ranges() {
            let end = range
                .end_exclusive
                .map_or(verifiable_end, |end| end.min(verifiable_end));
            let mut candidate = range.start;
            while candidate < end {
                let missing = inner.first_missing_block_at_or_after(candidate);
                if missing >= end {
                    break;
                }
                let Some(peer_has) = self
                    .state
                    .shared
                    .remote_bitfield()
                    .first_at_or_after(missing)
                else {
                    break;
                };
                if peer_has != missing {
                    // We may have `peer_has` already, so look again from there.
                    candidate = peer_has;
                    continue;
                }
                if !self.blocks_this_peer_did_not_serve.contains(&missing)
                    && inner.try_claim_block_request(missing, shared)
                {
                    return Some(missing);
                }
                candidate = missing + 1;
            }
        }
        None
    }

    /// Ask this peer to grow our verified length, if it has advertised a longer one and we are
    /// not already waiting on an upgrade from it. Returns whether a request was queued.
    ///
    /// Called both when a [`Synchronize`] arrives and once per poll, because the conditions can
    /// become true after the fact — most often `length_acked` catching up to our own length.
    /// This is the analogue of JS's `_updatePeerNonPrimary` upgrade branch.
    fn maybe_request_upgrade(&mut self, inner: &HypercoreInner) -> bool {
        let info = inner.info();
        let shared = &self.state.shared;
        if !shared.remote_synced() || shared.upgrade_inflight() {
            return false;
        }
        let remote_length = shared.remote_length();
        if remote_length <= info.length || shared.length_acked() != info.length {
            if remote_length > info.length {
                // Peer is longer than us AND hasn't acked our length, so we don't request to
                // upgrade. If this repeats, we are stalled and need a fresh Synchronize.
                trace!(
                    our_length = info.length,
                    peer_length = remote_length,
                    length_acked = shared.length_acked(),
                    "not requesting upgrade: peer is ahead but has not acked our length"
                );
            }
            return false;
        }
        // Don't re-send the same request on every poll.
        let request = (info.fork, info.length, remote_length);
        if self.last_upgrade_requested == Some(request) {
            return false;
        }
        trace!(
            our_length = info.length,
            peer_length = remote_length,
            "send Request (upgrade)"
        );
        self.last_upgrade_requested = Some(request);
        shared.set_upgrade_inflight(true);
        self.outgoing.push_back(vec![Message::Request(Request {
            id: UPGRADE_REQUEST_ID,
            fork: info.fork,
            hash: None,
            block: None,
            seek: None,
            upgrade: Some(RequestUpgrade {
                start: info.length,
                length: remote_length - info.length,
            }),
            // Without it we could not verify the upgrade. A peer that does not offer one has a
            // compat core, which needs none.
            manifest: self.state.remote_has_manifest && inner.manifest().is_none(),
            priority: 42, // TODO
        })]);
        true
    }

    /// Tell the peer our length and every block we have.
    fn announce_everything(&mut self, inner: &HypercoreInner) {
        let info = inner.info();
        let remote_length = if info.fork == self.state.shared.remote_fork() {
            self.state.shared.remote_length()
        } else {
            0
        };
        let mut messages = vec![self.synchronize_message(inner, &info, remote_length)];
        // Every run of blocks we hold, not just the contiguous prefix: a reader that has
        // streamed part of a feed can serve those blocks to peers that connect later. (JS
        // sends the prefix and answers `Want` with bitfield pages; Rust handles neither
        // `Want` nor `Bitfield`, and `Range` is understood by both.)
        for (start, length) in inner.local_block_runs() {
            messages.push(Message::Range(Range {
                drop: false,
                start,
                length,
            }));
        }
        trace!(
            length = info.length,
            contiguous_length = info.contiguous_length,
            remote_length,
            "send Synchronize (everything)"
        );
        self.outgoing.push_back(messages);
    }

    fn on_core_event(&mut self, event: events::Event, inner: &HypercoreInner) {
        match event {
            events::Event::Get(evt) => {
                if self.state.shared.remote_length() > evt.index
                    && self.state.shared.remote_bitfield().get(evt.index)
                {
                    self.pending_request_indices.push_back(evt.index);
                }
            }
            events::Event::Have(evt) => {
                trace!(
                    start = evt.start,
                    length = evt.length,
                    drop = evt.drop,
                    "send Range (have)"
                );
                self.outgoing.push_back(vec![Message::Range(Range {
                    drop: evt.drop,
                    start: evt.start,
                    length: evt.length,
                })]);
            }
            events::Event::DataUpgrade(_) => {
                let info = inner.info();
                // `remote_length` here is our (possibly stale) view of the peer's length, which
                // becomes the peer's `length_acked`. A stale value here is what stalls the peer.
                trace!(
                    our_length = info.length,
                    peer_length = self.state.shared.remote_length(),
                    "send Synchronize (data upgrade)"
                );
                let message =
                    self.synchronize_message(inner, &info, self.state.shared.remote_length());
                self.outgoing.push_back(vec![message]);
            }
            // Pure wake-ups. `Upgrade` is handled by the `maybe_request_upgrade` re-check that
            // runs every poll, `DownloadRequested` by the download-range scan that runs every
            // poll, and `PeerSync` is only ever of interest to `Hypercore::update`.
            events::Event::PeerSync(_)
            | events::Event::Upgrade(_)
            | events::Event::DownloadRequested(_)
            | events::Event::BlockRequestReleased(_) => {}
        }
    }
}

// ── ConnectionReplicator ───────────────────────────────────────────────────────

/// Drives replication for a single peer connection. Used internally by
/// [`Replicator`].
struct ConnectionReplicator {
    inner: HypercoreInner,
    protocol: Protocol,
    discovery_key: [u8; 32],
    key: [u8; 32],
    /// An open or reject still to be handed to `protocol`. No event is handled before it is.
    pending_command: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    channel_state: Option<ChannelState>,
}

impl ConnectionReplicator {
    fn new(inner: HypercoreInner, stream: impl CipherTrait + 'static) -> Self {
        let protocol = Protocol::new(Box::new(stream));
        let key = inner.key();
        let discovery_key = discovery_key(&key);
        Self {
            inner,
            protocol,
            discovery_key,
            key,
            pending_command: None,
            channel_state: None,
        }
    }

    fn poll_inner(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), HypercoreError>> {
        if let Some(ref mut fut) = self.pending_command {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => self.pending_command = None,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Pending => return Poll::Pending,
            }
        }

        match Pin::new(&mut self.protocol).poll_next(cx) {
            Poll::Ready(Some(Ok(event))) => {
                self.on_protocol_event(event);
                cx.waker().wake_by_ref();
            }
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e.into())),
            Poll::Ready(None) => return Poll::Ready(Ok(())),
            Poll::Pending => {}
        }

        if let Some(ref mut cs) = self.channel_state {
            match cs.poll(cx, &self.inner) {
                Poll::Ready(Ok(())) => self.channel_state = None,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }

        Poll::Pending
    }

    fn on_protocol_event(&mut self, event: hypercore_protocol::Event) {
        match event {
            hypercore_protocol::Event::Handshake(_) => {
                if self.protocol.is_initiator() {
                    self.pending_command = Some(Box::pin(self.protocol.open(self.key)));
                }
            }
            hypercore_protocol::Event::DiscoveryKey(dkey) => {
                if self.discovery_key == dkey {
                    self.pending_command = Some(Box::pin(self.protocol.open(self.key)));
                } else {
                    debug!("refusing a channel for another core: {dkey:?}");
                    self.pending_command = Some(Box::pin(self.protocol.commands().reject(dkey)));
                }
            }
            hypercore_protocol::Event::Channel(channel) => {
                if self.discovery_key == *channel.discovery_key() {
                    self.channel_state = Some(ChannelState::new(channel, &self.inner));
                } else {
                    error!("Wrong discovery key?");
                }
            }
            hypercore_protocol::Event::Close(_) => {}
            _ => {}
        }
    }
}

impl Future for ConnectionReplicator {
    type Output = Result<(), HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().poll_inner(cx)
    }
}

// ── Replicator ─────────────────────────────────────────────────────────────────

type BoxReplicatorStream = Pin<Box<dyn Stream<Item = ConnectionReplicator> + Send>>;

/// Drives replication for one or more peer connections.
///
/// Created by [`Hypercore::replicator`]. Add connections via
/// [`with_connection`](Replicator::with_connection) or whole connection streams
/// via [`with_connection_stream`](Replicator::with_connection_stream), then
/// `.await` to drive all replication. Resolves when all connections have closed
/// and all connection streams have ended.
pub struct Replicator {
    inner: HypercoreInner,
    active: FuturesUnordered<ConnectionReplicator>,
    pending: SelectAll<BoxReplicatorStream>,
}

impl std::fmt::Debug for Replicator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replicator")
            .field("active_count", &self.active.len())
            .finish_non_exhaustive()
    }
}

impl Replicator {
    fn new(inner: HypercoreInner) -> Self {
        Self {
            inner,
            active: FuturesUnordered::new(),
            pending: SelectAll::new(),
        }
    }

    /// Add a single connection to replicate over.
    pub fn with_connection(self, stream: impl CipherTrait + 'static) -> Self {
        self.active
            .push(ConnectionReplicator::new(self.inner.clone(), stream));
        self
    }

    /// Add a stream of connections. Each connection yielded by the stream will
    /// be replicated in parallel with all others.
    ///
    /// ```rust,ignore
    /// core.replicator()
    ///     .with_connection_stream(swarm.connections().filter_map(|r| async move {
    ///         r.ok().map(|e| e.connection)
    ///     }))
    ///     .await?;
    /// ```
    pub fn with_connection_stream<S, C>(mut self, stream: S) -> Self
    where
        S: Stream<Item = C> + Send + 'static,
        C: CipherTrait + 'static,
    {
        let inner = self.inner.clone();
        let boxed: BoxReplicatorStream =
            Box::pin(stream.map(move |conn| ConnectionReplicator::new(inner.clone(), conn)));
        self.pending.push(boxed);
        self
    }
}

impl Future for Replicator {
    type Output = Result<(), HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        // Drain pending connection streams → push new ConnectionReplicators into active.
        loop {
            let pending_result = Pin::new(&mut this.pending).poll_next(cx);
            trace!(
                "[replicator] pending.poll_next = {:?}",
                match &pending_result {
                    Poll::Ready(Some(_)) => "Ready(Some(conn))",
                    Poll::Ready(None) => "Ready(None)",
                    Poll::Pending => "Pending",
                }
            );
            match pending_result {
                Poll::Ready(Some(rep)) => this.active.push(rep),
                Poll::Ready(None) | Poll::Pending => break,
            }
        }

        // Drive all active connection replicators.
        loop {
            match Pin::new(&mut this.active).poll_next(cx) {
                Poll::Ready(Some(Ok(()))) => {}
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) | Poll::Pending => break,
            }
        }

        if this.pending.is_empty() && this.active.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

// ── ChannelReplicator ──────────────────────────────────────────────────────────

/// Drives replication for a single core over a [`Channel`] already opened on a
/// [`Protocol`] someone else owns (e.g. a corestore-like multiplexer serving
/// several cores over one physical connection).
///
/// Unlike [`ConnectionReplicator`], this does not create or drive a `Protocol`
/// itself — it only runs the per-core wire protocol over an already-open
/// channel. Returned as an opaque `impl Future` from [`Hypercore::attach_channel`].
struct ChannelReplicator {
    inner: HypercoreInner,
    state: ChannelState,
}

impl ChannelReplicator {
    fn new(inner: HypercoreInner, channel: Channel) -> Self {
        Self {
            state: ChannelState::new(channel, &inner),
            inner,
        }
    }
}

impl Future for ChannelReplicator {
    type Output = Result<(), HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.state.poll(cx, &this.inner)
    }
}

// ── Hypercore::replicator / replicate ─────────────────────────────────────────
impl Hypercore {
    /// Create a [`Replicator`] for this core. Add connections or connection
    /// streams, then `.await` to drive all replication.
    ///
    /// ```rust,ignore
    /// // Single connection
    /// core.replicator().with_connection(stream).await?;
    ///
    /// // Stream of connections (e.g. from hyperswarm)
    /// core.replicator()
    ///     .with_connection_stream(swarm.connections().filter_map(|r| async move {
    ///         r.ok().map(|e| e.connection)
    ///     }))
    ///     .await?;
    /// ```
    pub fn replicator(&self) -> Replicator {
        Replicator::new(self.inner.clone())
    }

    /// Shorthand for `self.replicator().with_connection(stream)`.
    pub fn replicate(&self, stream: impl CipherTrait + 'static) -> Replicator {
        self.replicator().with_connection(stream)
    }

    /// Attach a replicator to this core so that [`Hypercore::get`] and
    /// [`Hypercore::update`] drive it while they wait, instead of it being spawned.
    ///
    /// A `get` already waiting when this is called picks the replicator up.
    ///
    /// Only one replicator can be attached at a time; calling this again replaces
    /// the previous one.
    pub fn attach_replicator(&self, replicator: Replicator) {
        *self.inner.background.lock().unwrap() = Some(Box::pin(replicator));
        // Wake gets already waiting with nothing to drive, so they start driving this one.
        self.inner.send_event(events::PeerSync {});
    }

    /// Drive this core's replication over a [`Channel`] already opened on a
    /// [`Protocol`] the caller owns and drives itself.
    ///
    /// Use this (instead of [`Hypercore::replicate`]) when multiplexing several
    /// cores over one physical connection: the caller owns a single `Protocol`
    /// for the connection, opens a channel per core's discovery key, and calls
    /// this once per core with the resulting channel. Resolves when the channel
    /// closes.
    pub fn attach_channel(
        &self,
        channel: Channel,
    ) -> impl Future<Output = Result<(), HypercoreError>> + Send + 'static {
        ChannelReplicator::new(self.inner.clone(), channel)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{PeerSyncState, RemoteBitfield};

    #[test]
    fn remote_bitfield_first_at_or_after() {
        let mut remote_bitfield = RemoteBitfield::new();
        assert_eq!(remote_bitfield.first_at_or_after(0), None);
        remote_bitfield.set_range(3, 2, true);
        remote_bitfield.set_range(10, 1, true);
        assert_eq!(remote_bitfield.first_at_or_after(0), Some(3));
        assert_eq!(remote_bitfield.first_at_or_after(4), Some(4));
        assert_eq!(remote_bitfield.first_at_or_after(5), Some(10));
        assert_eq!(remote_bitfield.first_at_or_after(11), None);
    }

    /// Each block is on the wire to one live peer at a time, and a peer that goes away gives
    /// up its claims.
    #[tokio::test]
    async fn block_requests_are_claimed_by_one_live_peer() {
        let core = crate::core::tests::create_hypercore_with_data(0)
            .await
            .unwrap();
        let inner = &core.inner;
        let peer_a = Arc::new(PeerSyncState::default());
        let peer_b = Arc::new(PeerSyncState::default());

        assert!(inner.try_claim_block_request(7, &peer_a));
        assert!(!inner.try_claim_block_request(7, &peer_a));
        assert!(!inner.try_claim_block_request(7, &peer_b));

        // Only the owner's release counts.
        inner.release_block_request(7, &peer_b);
        assert!(!inner.try_claim_block_request(7, &peer_b));
        inner.release_block_request(7, &peer_a);
        assert!(inner.try_claim_block_request(7, &peer_b));

        // peer_b's channel goes away without answering.
        drop(peer_b);
        assert!(inner.try_claim_block_request(7, &peer_a));
    }

    #[test]
    fn remote_bitfield_set_range() {
        let mut remote_bitfield = RemoteBitfield::new();
        for index in 0..20 {
            assert!(!remote_bitfield.get(index));
        }

        remote_bitfield.set_range(2, 3, true);
        for index in [2, 3, 4] {
            assert!(remote_bitfield.get(index));
        }
        assert!(!remote_bitfield.get(1));
        assert!(!remote_bitfield.get(5));

        remote_bitfield.set_range(3, 2, false);
        assert!(remote_bitfield.get(2));
        for index in [3, 4] {
            assert!(!remote_bitfield.get(index));
        }

        // Zero-length ranges are a no-op rather than a panic.
        remote_bitfield.set_range(10, 0, true);
        remote_bitfield.set_range(2, 0, false);
        assert!(!remote_bitfield.get(10));
        assert!(remote_bitfield.get(2));
    }
}
