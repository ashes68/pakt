//! Bounded ordered window for pure-STORE data brick sealing.
//!
//! Workers receive encoded STORE frames, build padded brick plaintext, drop
//! the frames, seal the brick with the archive DEK and precompute its Merkle
//! leaf. The coordinator remains the only writer of archive state and appends
//! sealed bricks strictly in submission order, so archive bytes stay identical
//! to the synchronous path.

use crate::archive::build_m1_brick_plaintext;
use crate::ordered_window::OrderedWindow;
use pakt_crypto::brick::seal_brick;
use pakt_crypto::merkle::leaf_hash;
use pakt_spec::brick::BrickHeader;
use pakt_spec::error::PaktError;
use std::sync::Arc;
use zeroize::Zeroizing;

struct SealJob {
    brick_index: u64,
    frames: Vec<Vec<u8>>,
}

pub(crate) struct SealedDataBrick {
    pub(crate) header: BrickHeader,
    pub(crate) payload: Vec<u8>,
    pub(crate) leaf: [u8; 32],
}

/// Dynamic bounded ordered window for STORE brick sealing jobs.
pub(crate) struct SealWindow {
    inner: OrderedWindow<SealJob, SealedDataBrick>,
}

impl SealWindow {
    pub(crate) fn new(capacity: usize, dek: &[u8; 32], pad: usize) -> Result<Self, PaktError> {
        let dek = Arc::new(Zeroizing::new(*dek));
        let work = Arc::new(move |job: SealJob| -> Result<SealedDataBrick, PaktError> {
            let SealJob {
                brick_index,
                frames,
            } = job;
            let plaintext = build_m1_brick_plaintext(&frames, pad)?;
            drop(frames);
            let sealed = seal_brick(&dek, brick_index, 0, &plaintext)?;
            drop(plaintext);
            let leaf = leaf_hash(&sealed.header, &sealed.payload)?;
            Ok(SealedDataBrick {
                header: sealed.header,
                payload: sealed.payload,
                leaf,
            })
        });
        Ok(Self {
            inner: OrderedWindow::new(capacity, "pakt-seal-worker", work)?,
        })
    }

    pub(crate) const fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    pub(crate) fn in_flight(&self) -> usize {
        self.inner.in_flight()
    }

    pub(crate) fn submit(
        &mut self,
        brick_index: u64,
        frames: Vec<Vec<u8>>,
    ) -> Result<(), PaktError> {
        self.inner.submit(SealJob {
            brick_index,
            frames,
        })
    }

    pub(crate) fn wait_next(&mut self) -> Result<SealedDataBrick, PaktError> {
        self.inner.wait_next()
    }

    pub(crate) fn close(&mut self) {
        self.inner.close();
    }
}
