// SPDX-License-Identifier: MIT

//! Bounded HTTP(S) Range streaming `RimRead` backend (Phase 5A / R13).
//!
//! Translates arbitrary random-access `RimRead::read_at(offset, buf)` calls into aligned,
//! bounded HTTP `Range: bytes=start-end` requests with an in-memory block cache.
//!
//! Safety guarantees (Section 5A / R13):
//! - Rejects servers that do not support `Range` (no silent unbounded full-file download).
//! - Verifies exact response byte lengths and stable `ETag` identity across requests.
//! - Bounds RAM cache strictly to `max_cached_blocks * block_size`.
//! - Bounds transient retries (`max_retries`).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use rimio::{RimIOError, RimIOResult, RimRead};

/// Default HTTP Range fetch granularity (64 KiB).
pub const DEFAULT_HTTP_BLOCK_SIZE: usize = 64 * 1024;
/// Default maximum cached blocks in RAM (64 * 64 KiB = 4 MiB).
pub const DEFAULT_HTTP_MAX_CACHED_BLOCKS: usize = 64;
/// Default transient retry limit per Range request.
pub const DEFAULT_HTTP_MAX_RETRIES: usize = 2;

/// Metadata returned by a `HEAD` (or initial 1-byte `Range`) probe on a remote resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteResourceMeta {
    pub content_length: u64,
    pub accept_ranges: bool,
    pub etag: Option<String>,
}

/// Explicit errors returned by a [`RangeTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpRangeError {
    /// Server does not advertise or honor `Accept-Ranges: bytes` (e.g. returned 200 instead of 206).
    RangeNotSupported,
    /// Resource length is unknown or zero.
    UnknownLength,
    /// Server returned fewer or more bytes than requested.
    ShortOrMismatchedResponse,
    /// Remote `ETag` changed between requests (media modified mid-stream).
    MediaChanged,
    /// Requested offset exceeds remote `Content-Length`.
    OutOfBounds,
    /// Transient transport/network error (eligible for bounded retry).
    Transient(&'static str),
    /// Fatal transport/protocol error.
    Fatal(&'static str),
}

impl HttpRangeError {
    pub fn to_rim_io_error(self) -> RimIOError {
        match self {
            Self::RangeNotSupported => {
                RimIOError::Other("HTTP server does not support Range requests (206 required)")
            }
            Self::UnknownLength => RimIOError::Other("Remote HTTP resource has unknown length"),
            Self::ShortOrMismatchedResponse => {
                RimIOError::Other("HTTP Range response length mismatch")
            }
            Self::MediaChanged => RimIOError::Other("Remote HTTP resource ETag changed mid-stream"),
            Self::OutOfBounds => RimIOError::OutOfBounds,
            Self::Transient(msg) | Self::Fatal(msg) => RimIOError::Other(msg),
        }
    }
}

/// Transport abstraction implemented by UEFI `EFI_HTTP_PROTOCOL` (runtime) or `std` HTTP (host tests).
pub trait RangeTransport {
    /// Probes remote resource size, `Accept-Ranges: bytes` support, and optional `ETag`.
    fn probe_meta(&mut self) -> Result<RemoteResourceMeta, HttpRangeError>;

    /// Fetches the exact inclusive byte range `[start..=end_inclusive]`.
    ///
    /// Implementations MUST return `Err(HttpRangeError::RangeNotSupported)` if the server
    /// responds with `200 OK` instead of `206 Partial Content`, and `Err(HttpRangeError::MediaChanged)`
    /// if `expected_etag` is `Some` and the server returns a different `ETag`.
    fn fetch_range(
        &mut self,
        start: u64,
        end_inclusive: u64,
        expected_etag: Option<&str>,
    ) -> Result<Vec<u8>, HttpRangeError>;
}

/// Configuration for [`HttpRangeRimRead`].
#[derive(Debug, Clone, Copy)]
pub struct HttpRangeOptions {
    pub block_size: usize,
    pub max_cached_blocks: usize,
    pub max_retries: usize,
}

impl Default for HttpRangeOptions {
    fn default() -> Self {
        Self {
            block_size: DEFAULT_HTTP_BLOCK_SIZE,
            max_cached_blocks: DEFAULT_HTTP_MAX_CACHED_BLOCKS,
            max_retries: DEFAULT_HTTP_MAX_RETRIES,
        }
    }
}

/// Streaming `RimRead` adapter over any [`RangeTransport`] with bounded block caching.
pub struct HttpRangeRimRead<T: RangeTransport> {
    transport: T,
    total_len: u64,
    etag: Option<String>,
    block_size: usize,
    max_cached_blocks: usize,
    max_retries: usize,
    cache: VecDeque<(u64, Vec<u8>)>,
    network_bytes_fetched: u64,
    network_requests: u64,
}

impl<T: RangeTransport> HttpRangeRimRead<T> {
    /// Probes the remote resource and constructs a bounded streaming reader.
    ///
    /// Fails immediately if the server does not support `Range` requests or has unknown length.
    pub fn open(mut transport: T, options: HttpRangeOptions) -> Result<Self, HttpRangeError> {
        if options.block_size == 0 {
            return Err(HttpRangeError::Fatal("HTTP block_size must be > 0"));
        }

        let meta = transport.probe_meta()?;
        if !meta.accept_ranges {
            return Err(HttpRangeError::RangeNotSupported);
        }
        if meta.content_length == 0 {
            return Err(HttpRangeError::UnknownLength);
        }

        Ok(Self {
            transport,
            total_len: meta.content_length,
            etag: meta.etag,
            block_size: options.block_size,
            max_cached_blocks: options.max_cached_blocks.max(1),
            max_retries: options.max_retries,
            cache: VecDeque::new(),
            network_bytes_fetched: 0,
            network_requests: 0,
        })
    }

    #[inline]
    pub fn network_bytes_fetched(&self) -> u64 {
        self.network_bytes_fetched
    }

    #[inline]
    pub fn network_requests(&self) -> u64 {
        self.network_requests
    }

    #[inline]
    pub fn cached_blocks(&self) -> usize {
        self.cache.len()
    }

    fn get_or_fetch_block(&mut self, block_index: u64) -> Result<&[u8], HttpRangeError> {
        if let Some(pos) = self.cache.iter().position(|(idx, _)| *idx == block_index) {
            // Move to back (LRU refresh)
            if let Some(entry) = self.cache.remove(pos) {
                self.cache.push_back(entry);
            }
            return Ok(self.cache.back().unwrap().1.as_slice());
        }

        let start = block_index
            .checked_mul(self.block_size as u64)
            .ok_or(HttpRangeError::OutOfBounds)?;
        if start >= self.total_len {
            return Err(HttpRangeError::OutOfBounds);
        }
        let expected_len = ((self.total_len - start).min(self.block_size as u64)) as usize;
        let end_inclusive = start + (expected_len as u64) - 1;

        let mut last_err = HttpRangeError::Fatal("HTTP fetch failed");
        let mut fetched = None;
        for _ in 0..=self.max_retries {
            self.network_requests += 1;
            match self
                .transport
                .fetch_range(start, end_inclusive, self.etag.as_deref())
            {
                Ok(data) => {
                    if data.len() != expected_len {
                        return Err(HttpRangeError::ShortOrMismatchedResponse);
                    }
                    self.network_bytes_fetched =
                        self.network_bytes_fetched.saturating_add(data.len() as u64);
                    fetched = Some(data);
                    break;
                }
                Err(HttpRangeError::Transient(msg)) => {
                    last_err = HttpRangeError::Transient(msg);
                }
                Err(other) => return Err(other),
            }
        }

        let data = fetched.ok_or(last_err)?;
        if self.cache.len() >= self.max_cached_blocks {
            self.cache.pop_front();
        }
        self.cache.push_back((block_index, data));
        Ok(self.cache.back().unwrap().1.as_slice())
    }
}

impl<T: RangeTransport> RimRead for HttpRangeRimRead<T> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> RimIOResult {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(RimIOError::OutOfBounds)?;
        if end > self.total_len {
            return Err(RimIOError::OutOfBounds);
        }

        let bs = self.block_size as u64;
        let mut cur_off = offset;
        let mut written = 0usize;

        while written < buf.len() {
            let block_idx = cur_off / bs;
            let in_block_off = (cur_off % bs) as usize;
            let block = self
                .get_or_fetch_block(block_idx)
                .map_err(HttpRangeError::to_rim_io_error)?;

            let avail = block.len().saturating_sub(in_block_off);
            let to_copy = (buf.len() - written).min(avail);
            if to_copy == 0 {
                return Err(RimIOError::OutOfBounds);
            }

            buf[written..written + to_copy]
                .copy_from_slice(&block[in_block_off..in_block_off + to_copy]);
            written += to_copy;
            cur_off += to_copy as u64;
        }

        Ok(())
    }

    fn total_size(&mut self) -> RimIOResult<u64> {
        Ok(self.total_len)
    }
}
