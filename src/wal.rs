//! Crash-consistent Write-Ahead Log (WAL) simulator with binary framing,
//! IEEE 802.3 CRC-32 checksums, explicit `fsync` durability boundaries,
//! torn-write truncation recovery, and bit-flip corruption detection.
//!
//! Frame layout (little-endian):
//! ```text
//! +------------+---------+------+-------+------------+------------------+----------+
//! | Magic (4B) | Ver(1B) | T(1B)| Fl(2B)| Len (4B)   | Payload (Len B)  | CRC (4B) |
//! | "FLWL"     | 0x01    | 1..4 | 0x0000| u32 LE     | record bytes     | IEEE 32  |
//! +------------+---------+------+-------+------------+------------------+----------+
//! ```
//! The CRC-32 covers every byte from `Magic` through the end of `Payload`.

use std::fmt;

/// Magic signature identifying a valid `faultline` WAL frame.
pub const WAL_MAGIC: [u8; 4] = *b"FLWL";
/// Current WAL binary frame format version.
pub const WAL_VERSION: u8 = 1;
/// Header length in bytes (`magic + version + type + flags + payload_len`).
pub const WAL_HEADER_LEN: usize = 12;
/// Trailer length in bytes (`crc32`).
pub const WAL_CRC_LEN: usize = 4;
/// Minimum valid frame size in bytes.
pub const WAL_MIN_FRAME_LEN: usize = WAL_HEADER_LEN + WAL_CRC_LEN;
/// Maximum allowed payload size (16 MiB) guarding against corrupt length fields.
pub const WAL_MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

const REC_META: u8 = 1;
const REC_APPEND: u8 = 2;
const REC_TRUNCATE: u8 = 3;
const REC_SNAPSHOT: u8 = 4;

/// Precomputed IEEE 802.3 CRC-32 lookup table (reflected polynomial `0xEDB88320`).
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Computes the IEEE 802.3 CRC-32 checksum for `data`.
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xff) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Raw log entry persisted in a WAL frame (payload is opaque to `wal`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalLogEntry {
    pub index: u64,
    pub term: u64,
    pub payload: Vec<u8>,
}

/// Typed records persisted into the binary WAL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalRecord {
    /// Persisted consensus metadata (`current_term`, `voted_for`).
    Meta { term: u64, voted_for: Option<usize> },
    /// Appends a replicated log entry at `index` and `term`.
    AppendEntry {
        index: u64,
        term: u64,
        payload: Vec<u8>,
    },
    /// Truncates all log entries with index `>= from_index`.
    TruncateFrom { from_index: u64 },
    /// Installs a compacted state-machine snapshot covering `1..=last_included_index`.
    Snapshot {
        last_included_index: u64,
        last_included_term: u64,
        payload: Vec<u8>,
    },
}

impl WalRecord {
    fn type_tag(&self) -> u8 {
        match self {
            Self::Meta { .. } => REC_META,
            Self::AppendEntry { .. } => REC_APPEND,
            Self::TruncateFrom { .. } => REC_TRUNCATE,
            Self::Snapshot { .. } => REC_SNAPSHOT,
        }
    }

    fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Meta { term, voted_for } => {
                out.extend_from_slice(&term.to_le_bytes());
                match voted_for {
                    Some(id) => {
                        out.push(1);
                        out.extend_from_slice(&(*id as u64).to_le_bytes());
                    }
                    None => {
                        out.push(0);
                        out.extend_from_slice(&0u64.to_le_bytes());
                    }
                }
            }
            Self::AppendEntry {
                index,
                term,
                payload,
            } => {
                out.extend_from_slice(&index.to_le_bytes());
                out.extend_from_slice(&term.to_le_bytes());
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                out.extend_from_slice(payload);
            }
            Self::TruncateFrom { from_index } => {
                out.extend_from_slice(&from_index.to_le_bytes());
            }
            Self::Snapshot {
                last_included_index,
                last_included_term,
                payload,
            } => {
                out.extend_from_slice(&last_included_index.to_le_bytes());
                out.extend_from_slice(&last_included_term.to_le_bytes());
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                out.extend_from_slice(payload);
            }
        }
        out
    }

    fn decode_payload(tag: u8, bytes: &[u8]) -> Result<Self, WalError> {
        match tag {
            REC_META => {
                if bytes.len() != 17 {
                    return Err(WalError::MalformedPayload("meta length mismatch"));
                }
                let term = read_u64(bytes, 0)?;
                let voted_flag = bytes[8];
                let raw_id = read_u64(bytes, 9)?;
                let voted_for = match voted_flag {
                    0 => None,
                    1 => Some(raw_id as usize),
                    _ => return Err(WalError::MalformedPayload("invalid voted_for flag")),
                };
                Ok(Self::Meta { term, voted_for })
            }
            REC_APPEND => {
                if bytes.len() < 20 {
                    return Err(WalError::MalformedPayload("append entry header truncated"));
                }
                let index = read_u64(bytes, 0)?;
                let term = read_u64(bytes, 8)?;
                let len = read_u32(bytes, 16)? as usize;
                if bytes.len() != 20 + len {
                    return Err(WalError::MalformedPayload("append entry payload mismatch"));
                }
                Ok(Self::AppendEntry {
                    index,
                    term,
                    payload: bytes[20..].to_vec(),
                })
            }
            REC_TRUNCATE => {
                if bytes.len() != 8 {
                    return Err(WalError::MalformedPayload("truncate length mismatch"));
                }
                Ok(Self::TruncateFrom {
                    from_index: read_u64(bytes, 0)?,
                })
            }
            REC_SNAPSHOT => {
                if bytes.len() < 20 {
                    return Err(WalError::MalformedPayload("snapshot header truncated"));
                }
                let last_included_index = read_u64(bytes, 0)?;
                let last_included_term = read_u64(bytes, 8)?;
                let len = read_u32(bytes, 16)? as usize;
                if bytes.len() != 20 + len {
                    return Err(WalError::MalformedPayload("snapshot payload mismatch"));
                }
                Ok(Self::Snapshot {
                    last_included_index,
                    last_included_term,
                    payload: bytes[20..].to_vec(),
                })
            }
            _ => Err(WalError::UnknownRecordType(tag)),
        }
    }

    /// Encodes this record as a complete CRC32-protected binary frame.
    pub fn encode_frame(&self) -> Vec<u8> {
        let payload = self.encode_payload();
        let mut frame = Vec::with_capacity(WAL_HEADER_LEN + payload.len() + WAL_CRC_LEN);
        frame.extend_from_slice(&WAL_MAGIC);
        frame.push(WAL_VERSION);
        frame.push(self.type_tag());
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        let crc = crc32_ieee(&frame);
        frame.extend_from_slice(&crc.to_le_bytes());
        frame
    }
}

/// Errors encountered while scanning or validating WAL frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalError {
    BadMagic {
        offset: usize,
    },
    UnsupportedVersion {
        offset: usize,
        version: u8,
    },
    UnknownRecordType(u8),
    PayloadTooLarge {
        offset: usize,
        len: usize,
    },
    TruncatedFrame {
        offset: usize,
        expected: usize,
        available: usize,
    },
    CrcMismatch {
        offset: usize,
        expected: u32,
        actual: u32,
    },
    MalformedPayload(&'static str),
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic { offset } => write!(f, "bad WAL magic at offset {offset}"),
            Self::UnsupportedVersion { offset, version } => {
                write!(f, "unsupported WAL version {version} at offset {offset}")
            }
            Self::UnknownRecordType(t) => write!(f, "unknown WAL record type {t}"),
            Self::PayloadTooLarge { offset, len } => {
                write!(f, "WAL payload too large ({len} B) at offset {offset}")
            }
            Self::TruncatedFrame {
                offset,
                expected,
                available,
            } => write!(
                f,
                "truncated WAL frame at offset {offset}: expected {expected} B, got {available} B"
            ),
            Self::CrcMismatch {
                offset,
                expected,
                actual,
            } => write!(
                f,
                "WAL CRC32 mismatch at offset {offset}: expected 0x{expected:08x}, got 0x{actual:08x}"
            ),
            Self::MalformedPayload(msg) => write!(f, "malformed WAL payload: {msg}"),
        }
    }
}

impl std::error::Error for WalError {}

/// Reconstructed durable state obtained by replaying a WAL.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WalState {
    pub current_term: u64,
    pub voted_for: Option<usize>,
    pub snapshot_index: u64,
    pub snapshot_term: u64,
    pub snapshot_payload: Vec<u8>,
    pub entries: Vec<WalLogEntry>,
}

impl WalState {
    /// Applies a single decoded `WalRecord` onto this reconstructed state.
    pub fn apply(&mut self, record: WalRecord) {
        match record {
            WalRecord::Meta { term, voted_for } => {
                self.current_term = term;
                self.voted_for = voted_for;
            }
            WalRecord::AppendEntry {
                index,
                term,
                payload,
            } => {
                if index <= self.snapshot_index {
                    return;
                }
                let expected_next = self.snapshot_index + self.entries.len() as u64 + 1;
                if index == expected_next {
                    self.entries.push(WalLogEntry {
                        index,
                        term,
                        payload,
                    });
                } else if index < expected_next {
                    let pos = (index - self.snapshot_index - 1) as usize;
                    self.entries.truncate(pos);
                    self.entries.push(WalLogEntry {
                        index,
                        term,
                        payload,
                    });
                }
            }
            WalRecord::TruncateFrom { from_index } => {
                if from_index <= self.snapshot_index + 1 {
                    self.entries.clear();
                } else {
                    let keep = (from_index - self.snapshot_index - 1) as usize;
                    if keep < self.entries.len() {
                        self.entries.truncate(keep);
                    }
                }
            }
            WalRecord::Snapshot {
                last_included_index,
                last_included_term,
                payload,
            } => {
                if last_included_index >= self.snapshot_index {
                    let drop_count = (last_included_index - self.snapshot_index) as usize;
                    if drop_count >= self.entries.len() {
                        self.entries.clear();
                    } else {
                        self.entries.drain(..drop_count);
                    }
                    self.snapshot_index = last_included_index;
                    self.snapshot_term = last_included_term;
                    self.snapshot_payload = payload;
                }
            }
        }
    }
}

/// Summary returned by [`Wal::recover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub state: WalState,
    pub valid_records: usize,
    pub valid_bytes: usize,
    pub truncated_bytes: usize,
    pub crc_errors: usize,
    pub bad_magic_errors: usize,
    pub stop_error: Option<WalError>,
}

/// Crash-consistent virtual WAL with explicit page-cache vs `fsync` boundary.
#[derive(Debug, Clone)]
pub struct Wal {
    /// Complete virtual disk buffer (`[..synced_len]` is durable; `[synced_len..]` is unsynced).
    disk: Vec<u8>,
    /// Durable byte prefix guaranteed committed by `fsync`.
    synced_len: usize,
    /// Number of `fsync` barriers issued.
    fsync_count: u64,
    /// Total bytes appended over the lifetime of this WAL.
    bytes_written: u64,
    /// Total bytes truncated across crash recoveries.
    bytes_truncated: u64,
    /// Number of valid records appended since creation/compaction.
    record_count: usize,
}

impl Default for Wal {
    fn default() -> Self {
        Self::new()
    }
}

impl Wal {
    /// Creates an empty WAL.
    pub fn new() -> Self {
        Self {
            disk: Vec::new(),
            synced_len: 0,
            fsync_count: 0,
            bytes_written: 0,
            bytes_truncated: 0,
            record_count: 0,
        }
    }

    /// Appends a framed record into the unsynced page-cache tail.
    ///
    /// Returns `(byte_offset, frame_len)`. Call [`Self::fsync`] to guarantee durability.
    pub fn append(&mut self, record: &WalRecord) -> (usize, usize) {
        let offset = self.disk.len();
        let frame = record.encode_frame();
        let len = frame.len();
        self.disk.extend_from_slice(&frame);
        self.bytes_written += len as u64;
        self.record_count += 1;
        (offset, len)
    }

    /// Appends a raw slice of bytes into the unsynced tail (used to inject partial/torn writes).
    pub fn append_raw_unsynced(&mut self, bytes: &[u8]) {
        self.disk.extend_from_slice(bytes);
    }

    /// Flushes all pending bytes across the durability boundary.
    pub fn fsync(&mut self) {
        self.synced_len = self.disk.len();
        self.fsync_count += 1;
    }

    /// Returns total bytes currently in the virtual disk buffer (synced + unsynced).
    #[inline]
    pub fn disk_len(&self) -> usize {
        self.disk.len()
    }

    /// Returns the durable `fsync` boundary offset.
    #[inline]
    pub fn synced_len(&self) -> usize {
        self.synced_len
    }

    /// Returns the number of unsynced bytes vulnerable to power loss.
    #[inline]
    pub fn unsynced_len(&self) -> usize {
        self.disk.len().saturating_sub(self.synced_len)
    }

    /// Returns total `fsync` calls performed.
    #[inline]
    pub fn fsync_count(&self) -> u64 {
        self.fsync_count
    }

    /// Returns cumulative bytes truncated during recovery.
    #[inline]
    pub fn bytes_truncated(&self) -> u64 {
        self.bytes_truncated
    }

    /// Returns cumulative bytes written to the WAL.
    #[inline]
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Returns the number of records written since creation/last compaction.
    #[inline]
    pub fn record_count(&self) -> usize {
        self.record_count
    }

    /// Provides read-only access to the underlying raw disk bytes.
    #[inline]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.disk
    }

    /// Simulates an abrupt power loss.
    ///
    /// Keeps all `fsync`ed bytes `[..synced_len]`, plus at most `keep_unsynced_bytes`
    /// of the unsynced tail `[synced_len..]`. Passing `0` drops the entire unsynced tail;
    /// passing a partial frame length creates a torn write.
    ///
    /// Returns the number of unsynced bytes immediately lost to power failure.
    pub fn simulate_power_loss(&mut self, keep_unsynced_bytes: usize) -> usize {
        let unsynced = self.unsynced_len();
        let kept = keep_unsynced_bytes.min(unsynced);
        let new_len = self.synced_len + kept;
        let dropped = self.disk.len().saturating_sub(new_len);
        self.disk.truncate(new_len);
        dropped
    }

    /// Flips a single bit at `byte_offset` (`bit` in `0..8`). Returns `false` if out of range.
    pub fn inject_bit_flip(&mut self, byte_offset: usize, bit: u8) -> bool {
        if byte_offset >= self.disk.len() {
            return false;
        }
        self.disk[byte_offset] ^= 1u8 << (bit & 7);
        true
    }

    /// Truncates the raw disk buffer by `bytes` from the end (simulating a torn write).
    pub fn truncate_tail_raw(&mut self, bytes: usize) {
        let new_len = self.disk.len().saturating_sub(bytes);
        self.disk.truncate(new_len);
        if self.synced_len > self.disk.len() {
            self.synced_len = self.disk.len();
        }
    }

    /// Scans the durable `fsync`ed prefix `[..synced_len]` and fails if any frame is corrupt.
    pub fn verify_synced_integrity(&self) -> Result<usize, WalError> {
        let slice = &self.disk[..self.synced_len];
        let mut offset = 0usize;
        let mut records = 0usize;
        while offset < slice.len() {
            let (rec, next_offset) = decode_frame(slice, offset)?;
            let _ = rec;
            offset = next_offset;
            records += 1;
        }
        Ok(records)
    }

    /// Performs crash recovery by replaying all valid contiguous frames from offset `0`.
    ///
    /// Any incomplete frame (torn write) or corrupt trailing frame is truncated back to
    /// the last known-good frame boundary, and `synced_len` is reset to that boundary.
    pub fn recover(&mut self) -> RecoveryReport {
        let mut offset = 0usize;
        let mut state = WalState::default();
        let mut valid_records = 0usize;
        let mut crc_errors = 0usize;
        let mut bad_magic_errors = 0usize;
        let mut stop_error = None;

        while offset < self.disk.len() {
            match decode_frame(&self.disk, offset) {
                Ok((record, next_offset)) => {
                    state.apply(record);
                    valid_records += 1;
                    offset = next_offset;
                }
                Err(err) => {
                    match err {
                        WalError::CrcMismatch { .. } => crc_errors += 1,
                        WalError::BadMagic { .. } => bad_magic_errors += 1,
                        _ => {}
                    }
                    stop_error = Some(err);
                    break;
                }
            }
        }

        let truncated_bytes = self.disk.len().saturating_sub(offset);
        if truncated_bytes > 0 {
            self.disk.truncate(offset);
            self.bytes_truncated += truncated_bytes as u64;
        }
        self.synced_len = offset;
        self.record_count = valid_records;

        RecoveryReport {
            state,
            valid_records,
            valid_bytes: offset,
            truncated_bytes,
            crc_errors,
            bad_magic_errors,
            stop_error,
        }
    }

    /// Atomically rewrites the WAL with a compacted snapshot, remaining entries, and metadata.
    pub fn compact(
        &mut self,
        term: u64,
        voted_for: Option<usize>,
        snapshot_index: u64,
        snapshot_term: u64,
        snapshot_payload: Vec<u8>,
        entries: &[WalLogEntry],
    ) {
        let mut next = Wal::new();
        next.fsync_count = self.fsync_count;
        next.bytes_written = self.bytes_written;
        next.bytes_truncated = self.bytes_truncated;

        next.append(&WalRecord::Snapshot {
            last_included_index: snapshot_index,
            last_included_term: snapshot_term,
            payload: snapshot_payload,
        });
        for entry in entries {
            if entry.index > snapshot_index {
                next.append(&WalRecord::AppendEntry {
                    index: entry.index,
                    term: entry.term,
                    payload: entry.payload.clone(),
                });
            }
        }
        next.append(&WalRecord::Meta { term, voted_for });
        next.fsync();
        *self = next;
    }
}

/// Decodes a single frame starting at `offset`, returning `(record, next_offset)`.
pub fn decode_frame(bytes: &[u8], offset: usize) -> Result<(WalRecord, usize), WalError> {
    let rem = bytes.len().saturating_sub(offset);
    if rem < WAL_MIN_FRAME_LEN {
        return Err(WalError::TruncatedFrame {
            offset,
            expected: WAL_MIN_FRAME_LEN,
            available: rem,
        });
    }
    if bytes[offset..offset + 4] != WAL_MAGIC {
        return Err(WalError::BadMagic { offset });
    }
    let version = bytes[offset + 4];
    if version != WAL_VERSION {
        return Err(WalError::UnsupportedVersion { offset, version });
    }
    let tag = bytes[offset + 5];
    let payload_len = read_u32(bytes, offset + 8)? as usize;
    if payload_len > WAL_MAX_PAYLOAD_LEN {
        return Err(WalError::PayloadTooLarge {
            offset,
            len: payload_len,
        });
    }
    let total_len = WAL_HEADER_LEN + payload_len + WAL_CRC_LEN;
    if rem < total_len {
        return Err(WalError::TruncatedFrame {
            offset,
            expected: total_len,
            available: rem,
        });
    }
    let crc_offset = offset + WAL_HEADER_LEN + payload_len;
    let expected_crc = read_u32(bytes, crc_offset)?;
    let actual_crc = crc32_ieee(&bytes[offset..crc_offset]);
    if expected_crc != actual_crc {
        return Err(WalError::CrcMismatch {
            offset,
            expected: expected_crc,
            actual: actual_crc,
        });
    }
    let payload = &bytes[offset + WAL_HEADER_LEN..crc_offset];
    let record = WalRecord::decode_payload(tag, payload)?;
    Ok((record, offset + total_len))
}

#[inline]
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, WalError> {
    let end = offset + 4;
    let slice = bytes
        .get(offset..end)
        .ok_or(WalError::MalformedPayload("u32 bounds"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, WalError> {
    let end = offset + 8;
    let slice = bytes
        .get(offset..end)
        .ok_or(WalError::MalformedPayload("u64 bounds"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_ieee_matches_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn unsynced_entries_lost_on_power_loss() {
        let mut wal = Wal::new();
        wal.append(&WalRecord::Meta {
            term: 3,
            voted_for: Some(1),
        });
        wal.append(&WalRecord::AppendEntry {
            index: 1,
            term: 3,
            payload: b"put:a=1".to_vec(),
        });
        wal.fsync();

        wal.append(&WalRecord::AppendEntry {
            index: 2,
            term: 3,
            payload: b"put:b=2".to_vec(),
        });
        assert!(wal.unsynced_len() > 0);
        let dropped = wal.simulate_power_loss(0);
        assert!(dropped > 0);

        let report = wal.recover();
        assert_eq!(report.valid_records, 2);
        assert_eq!(report.truncated_bytes, 0);
        assert_eq!(report.state.current_term, 3);
        assert_eq!(report.state.voted_for, Some(1));
        assert_eq!(report.state.entries.len(), 1);
        assert_eq!(report.state.entries[0].index, 1);
    }

    #[test]
    fn torn_write_truncates_cleanly() {
        let mut wal = Wal::new();
        wal.append(&WalRecord::AppendEntry {
            index: 1,
            term: 1,
            payload: b"hello".to_vec(),
        });
        wal.fsync();
        let (_, frame_len) = wal.append(&WalRecord::AppendEntry {
            index: 2,
            term: 1,
            payload: b"world-torn".to_vec(),
        });
        wal.simulate_power_loss(frame_len / 2);

        let report = wal.recover();
        assert_eq!(report.valid_records, 1);
        assert_eq!(report.truncated_bytes, frame_len / 2);
        assert!(matches!(
            report.stop_error,
            Some(WalError::TruncatedFrame { .. })
        ));
        assert_eq!(wal.verify_synced_integrity(), Ok(1));
    }

    #[test]
    fn bit_flip_is_detected_by_crc() {
        let mut wal = Wal::new();
        wal.append(&WalRecord::Meta {
            term: 2,
            voted_for: None,
        });
        let (off, _) = wal.append(&WalRecord::AppendEntry {
            index: 1,
            term: 2,
            payload: b"sensitive".to_vec(),
        });
        wal.fsync();
        assert!(wal.inject_bit_flip(off + WAL_HEADER_LEN + 5, 3));
        assert!(matches!(
            wal.verify_synced_integrity(),
            Err(WalError::CrcMismatch { .. })
        ));
        let report = wal.recover();
        assert_eq!(report.valid_records, 1);
        assert_eq!(report.crc_errors, 1);
    }
}
