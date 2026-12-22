//! Fetching a range of blocks ahead of reading them. Javascript's `core.download(range)`.
//!
//! See [`Hypercore::download`].

use std::{
    future::Future,
    ops::{Range, RangeFrom},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::Stream as _;

use crate::{
    Hypercore, HypercoreError,
    core::inner::{AttachedReplicatorState, poll_attached_replicator},
    replication::events,
};

/// Which blocks [`Hypercore::download`] fetches. Build one from a Rust range:
/// `3..10` is blocks 3 to 9, and `0..` is the whole core, including blocks appended later
/// (Javascript's `end: -1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadRange {
    /// First block to download.
    pub start: u64,
    /// One past the last block to download. `None` keeps following the core as it grows.
    pub end_exclusive: Option<u64>,
}

impl From<Range<u64>> for DownloadRange {
    fn from(range: Range<u64>) -> Self {
        Self {
            start: range.start,
            end_exclusive: Some(range.end),
        }
    }
}

impl From<RangeFrom<u64>> for DownloadRange {
    fn from(range: RangeFrom<u64>) -> Self {
        Self {
            start: range.start,
            end_exclusive: None,
        }
    }
}

/// A range of blocks being downloaded. Returned by [`Hypercore::download`].
///
/// Replicators fetch the range's blocks from peers for as long as this handle (or a future
/// from [`Download::done`]) is alive. Dropping it cancels the download, Javascript's
/// `download.destroy()`. Blocks already requested still arrive and are kept.
#[must_use = "dropping a Download cancels it"]
#[derive(Debug)]
pub struct Download {
    core: Hypercore,
    range: Arc<DownloadRange>,
}

impl Download {
    /// The blocks this download fetches.
    pub fn range(&self) -> DownloadRange {
        *self.range
    }

    /// Resolves once every block in the range is stored locally. Javascript's
    /// `download.done()`.
    ///
    /// Never resolves for a range without an end, nor while a peer that has the blocks has
    /// yet to connect. Wrap it in a timeout to bound the wait.
    ///
    /// Like [`Hypercore::get`], it drives a replicator attached with
    /// [`Hypercore::attach_replicator`] while it waits.
    pub fn done(&self) -> DownloadDoneFuture {
        DownloadDoneFuture {
            core: self.core.clone(),
            range: self.range.clone(),
            events: None,
        }
    }
}

/// Future returned by [`Download::done`]. Holds the download open while it waits.
#[derive(Debug)]
pub struct DownloadDoneFuture {
    core: Hypercore,
    range: Arc<DownloadRange>,
    events: Option<async_broadcast::Receiver<events::Event>>,
}

impl Future for DownloadDoneFuture {
    type Output = Result<(), HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        // Subscribe before checking the bitfield, so a block landing in between still wakes us.
        let events = this
            .events
            .get_or_insert_with(|| this.core.inner.event_subscribe());
        // Payloads are ignored: the channel drops events under load, so each one only means
        // "look again".
        while let Poll::Ready(Some(_)) = Pin::new(&mut *events).poll_next(cx) {}

        if let Some(end_exclusive) = this.range.end_exclusive
            && this
                .core
                .inner
                .first_missing_block_at_or_after(this.range.start)
                >= end_exclusive
        {
            return Poll::Ready(Ok(()));
        }

        // Its connections closing is no reason to stop: another peer may connect, as for `get`.
        match poll_attached_replicator(&this.core.background, cx) {
            Err(e) => Poll::Ready(Err(e)),
            Ok(
                AttachedReplicatorState::NoneAttached
                | AttachedReplicatorState::Running
                | AttachedReplicatorState::Finished,
            ) => Poll::Pending,
        }
    }
}

impl Hypercore {
    /// Download a range of blocks from peers without reading them. Javascript's
    /// `core.download({ start, end })`.
    ///
    /// ```rust,ignore
    /// let episode = core.download(first_block..first_block + block_count);
    /// episode.done().await?;            // every block is now local
    /// let seed_everything = core.download(0..); // keep fetching, including future appends
    /// ```
    ///
    /// Blocks are fetched in order from `start`, several at a time from each peer, and each
    /// block from only one peer at a time. Blocks past the verified length are fetched once a
    /// peer upgrades us, which replicators do on their own when a peer is longer.
    ///
    /// The download lasts as long as the returned [`Download`]. Replication must be driven by
    /// someone, as for [`Hypercore::get`].
    pub fn download(&self, range: impl Into<DownloadRange>) -> Download {
        let range = Arc::new(range.into());
        self.inner.register_download_range(&range);
        Download {
            core: self.clone(),
            range,
        }
    }
}
