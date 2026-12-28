use std::{
    cell::{Cell, OnceCell},
    fmt,
    marker::PhantomData,
    rc::Rc,
};

use binius_verifier::transcript::fiat_shamir::Challenger;
use bytes::{Buf, BufMut};
use digest::Digest;

use crate::hash_suite::{DIGEST_BYTES, ProtocolHash};

pub(crate) const MAX_STREAM_BYTES: usize = 256 * DIGEST_BYTES;
const ERROR_BYTES: [u8; 1] = [0];

pub(crate) type CounterChallenger = DigestCounterChallenger<ProtocolHash, DIGEST_BYTES>;
/// Published SHA256 framing remains selectable without changing its digest construction.
#[allow(dead_code)]
pub(crate) type PublishedCounterChallenger = DigestCounterChallenger<sha2_11::Sha256, 32>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamError {
    BeforeObservation,
    Exhausted,
    UnconsumedRead,
}

impl fmt::Display for StreamError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeObservation => {
                formatter.write_str("counter stream sampled before protocol observation")
            }
            Self::Exhausted => {
                formatter.write_str("counter stream exceeded its 256-block capacity at one point")
            }
            Self::UnconsumedRead => {
                formatter.write_str("counter stream observed new bytes after an unconsumed chunk")
            }
        }
    }
}

impl std::error::Error for StreamError {}

/// Shared error state retained by the API while the backend owns the challenger.
#[derive(Clone, Debug, Default)]
pub(crate) struct StreamStatus(Rc<Cell<Option<StreamError>>>);

impl StreamStatus {
    pub(crate) fn check(&self) -> Result<(), StreamError> {
        self.error().map_or(Ok(()), Err)
    }

    pub(crate) fn error(&self) -> Option<StreamError> {
        self.0.get()
    }

    fn fail(&self, error: StreamError) {
        if self.error().is_none() {
            self.0.set(Some(error));
        }
    }
}

pub(crate) struct DigestCounterChallenger<D: Digest, const BLOCK_BYTES: usize> {
    digest_type: PhantomData<D>,
    status: StreamStatus,
    pending_input: Vec<u8>,
    observations: Vec<u8>,
    observed: bool,
    consumed: usize,
    unconsumed_chunk: Cell<bool>,
    base_digest: OnceCell<[u8; BLOCK_BYTES]>,
    extension: OnceCell<[u8; BLOCK_BYTES]>,
}

impl<D: Digest, const BLOCK_BYTES: usize> Default for DigestCounterChallenger<D, BLOCK_BYTES> {
    fn default() -> Self {
        let mut pending_input = Vec::with_capacity(BLOCK_BYTES + 8);
        assert!(BLOCK_BYTES > 0);
        assert_eq!(<D as Digest>::output_size(), BLOCK_BYTES);
        pending_input.extend_from_slice(&D::digest([]));
        pending_input.extend_from_slice(&0u64.to_le_bytes());
        Self {
            digest_type: PhantomData,
            status: StreamStatus::default(),
            pending_input,
            observations: Vec::new(),
            observed: false,
            consumed: 0,
            unconsumed_chunk: Cell::new(false),
            base_digest: OnceCell::new(),
            extension: OnceCell::new(),
        }
    }
}

impl<D: Digest, const BLOCK_BYTES: usize> DigestCounterChallenger<D, BLOCK_BYTES> {
    pub(crate) const MAX_BYTES: usize = 256 * BLOCK_BYTES;
    pub(crate) fn status(&self) -> StreamStatus {
        self.status.clone()
    }

    fn digest(&self) -> &[u8; BLOCK_BYTES] {
        self.base_digest.get_or_init(|| {
            let mut output = [0; BLOCK_BYTES];
            output.copy_from_slice(&D::digest(&self.pending_input));
            output
        })
    }

    fn absorb_observations(&mut self) {
        if self.observations.is_empty() {
            return;
        }
        if self.unconsumed_chunk.get() {
            self.status.fail(StreamError::UnconsumedRead);
            return;
        }

        if self.consumed > 0 {
            let digest = *self.digest();
            self.pending_input.clear();
            self.pending_input.extend_from_slice(&digest);
            self.pending_input
                .extend_from_slice(&(self.consumed as u64).to_le_bytes());
        }
        // A sampler visit without exposing or consuming bytes has no transcript effect.
        self.pending_input.append(&mut self.observations);
        self.observed = true;
        self.consumed = 0;
        self.base_digest.take();
        self.extension.take();
    }

    fn can_read(&self) -> bool {
        if self.status.error().is_some() {
            return false;
        }
        if !self.observed {
            self.status.fail(StreamError::BeforeObservation);
            return false;
        }
        if self.consumed >= Self::MAX_BYTES {
            self.status.fail(StreamError::Exhausted);
            return false;
        }
        true
    }
}

impl<D: Digest, const BLOCK_BYTES: usize> Drop for DigestCounterChallenger<D, BLOCK_BYTES> {
    fn drop(&mut self) {
        // Vec writes are visible when sampling resumes or when the transcript is finalized.
        // Finalization must drop the challenger before the API checks its status handle.
        if self.unconsumed_chunk.get() && !self.observations.is_empty() {
            self.status.fail(StreamError::UnconsumedRead);
        }
    }
}

impl<D: Digest, const BLOCK_BYTES: usize> Challenger for DigestCounterChallenger<D, BLOCK_BYTES> {
    fn sampler(&mut self) -> &mut impl Buf {
        self.absorb_observations();
        self
    }

    fn observer(&mut self) -> &mut impl BufMut {
        &mut self.observations
    }
}

impl<D: Digest, const BLOCK_BYTES: usize> Buf for DigestCounterChallenger<D, BLOCK_BYTES> {
    fn remaining(&self) -> usize {
        // Backend callers require an infinite buffer. The API must check status.
        usize::MAX
    }

    fn chunk(&self) -> &[u8] {
        if !self.can_read() {
            return &ERROR_BYTES;
        }
        self.unconsumed_chunk.set(true);
        let block_index = self.consumed / BLOCK_BYTES;
        let block = if block_index == 0 {
            self.digest()
        } else {
            self.extension.get_or_init(|| {
                let mut hasher = D::new();
                hasher.update(self.digest());
                // can_read bounds block_index to 1..=255.
                hasher.update([block_index as u8]);
                let mut output = [0; BLOCK_BYTES];
                output.copy_from_slice(&hasher.finalize());
                output
            })
        };
        let offset = self.consumed % BLOCK_BYTES;
        let available = (BLOCK_BYTES - offset).min(Self::MAX_BYTES - self.consumed);
        &block[offset..offset + available]
    }

    fn advance(&mut self, count: usize) {
        if count == 0 || !self.can_read() {
            return;
        }
        if count > Self::MAX_BYTES - self.consumed {
            self.status.fail(StreamError::Exhausted);
            return;
        }
        // Advancing counts as consuming even when no chunk was requested.
        self.digest();
        self.unconsumed_chunk.set(false);
        let previous_block = self.consumed / BLOCK_BYTES;
        self.consumed += count;
        if self.consumed / BLOCK_BYTES != previous_block {
            self.extension.take();
        }
    }
}

#[cfg(test)]
#[path = "counter_stream_tests.rs"]
mod tests;
