//! Canonical QLMF v1 public-content manifest.
use super::{
    chunk_engine::{ChunkInfo, ChunkPolicy, StreamSummary, MAX_CHUNKS},
    stream_cas::{StreamBlob, MAX_BLOB_BYTES},
};
use std::io::{self, ErrorKind, Read, Write};
pub const HEADER_BYTES: usize = 52;
pub const RECORD_BYTES: usize = 36;
pub const TRAILER_BYTES: usize = 32;
pub const MAX_MANIFEST_BYTES: u64 =
    HEADER_BYTES as u64 + RECORD_BYTES as u64 * MAX_CHUNKS + TRAILER_BYTES as u64;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkManifest {
    summary: StreamSummary,
    chunks: Vec<ChunkInfo>,
}

use super::chunk_engine::{validate_chunk_layout, AVG_CHUNK, MAX_CHUNK, MIN_CHUNK};
use sha2::{Digest, Sha256};
const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid QLMF v1 manifest")
}
fn encoded_size(count: u64) -> io::Result<u64> {
    if count > MAX_CHUNKS {
        return Err(invalid());
    }
    (count
        .checked_mul(RECORD_BYTES as u64)
        .and_then(|n| n.checked_add((HEADER_BYTES + TRAILER_BYTES) as u64)))
    .filter(|n| *n <= MAX_MANIFEST_BYTES)
    .ok_or_else(invalid)
}
pub(crate) fn exact_read(source: &mut impl Read, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match source.read(buf) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) if n <= buf.len() => buf = &mut buf[n..],
            Ok(_) => return Err(invalid()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
pub(crate) fn exact_write(output: &mut impl Write, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match output.write(buf) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) if n <= buf.len() => buf = &buf[n..],
            Ok(_) => return Err(invalid()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
pub(crate) fn eof(source: &mut impl Read) -> io::Result<()> {
    let mut one = [0u8; 1];
    loop {
        match source.read(&mut one) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(invalid()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
pub(crate) fn digest_raw(blob: &StreamBlob) -> io::Result<[u8; 32]> {
    let bytes = blob.digest().as_bytes();
    if bytes.len() != 64 {
        return Err(invalid());
    }
    let mut raw = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        let hex = std::str::from_utf8(pair).map_err(|_| invalid())?;
        raw[i] = u8::from_str_radix(hex, 16).map_err(|_| invalid())?;
    }
    Ok(raw)
}
pub(crate) fn raw_blob(raw: &[u8; 32], size: u64) -> io::Result<StreamBlob> {
    use std::fmt::Write as _;
    let mut hash = String::with_capacity(64);
    for byte in raw {
        write!(&mut hash, "{byte:02x}").map_err(|_| invalid())?;
    }
    StreamBlob::from_parts(&hash, size).map_err(|_| invalid())
}
fn check_header_count(policy: ChunkPolicy, size: u64, count: u64) -> io::Result<()> {
    if size > MAX_BLOB_BYTES || count > MAX_CHUNKS {
        return Err(invalid());
    }
    let valid = match policy {
        ChunkPolicy::FixedV1 => count == size.div_ceil(AVG_CHUNK as u64),
        ChunkPolicy::GearV1 => {
            count >= size.div_ceil(MAX_CHUNK as u64) && count <= size.div_ceil(MIN_CHUNK as u64)
        }
    };
    if valid {
        Ok(())
    } else {
        Err(invalid())
    }
}
fn header(summary: &StreamSummary) -> io::Result<[u8; HEADER_BYTES]> {
    check_header_count(summary.policy, summary.whole.size(), summary.chunks)?;
    let mut h = [0u8; HEADER_BYTES];
    h[..4].copy_from_slice(b"QLMF");
    h[4] = 1;
    h[5] = match summary.policy {
        ChunkPolicy::FixedV1 => 1,
        ChunkPolicy::GearV1 => 2,
    };
    h[8..16].copy_from_slice(&summary.whole.size().to_be_bytes());
    h[16..48].copy_from_slice(&digest_raw(&summary.whole)?);
    let count = u32::try_from(summary.chunks).map_err(|_| invalid())?;
    h[48..52].copy_from_slice(&count.to_be_bytes());
    Ok(h)
}
fn parse_header(h: &[u8; HEADER_BYTES]) -> io::Result<StreamSummary> {
    if &h[..4] != b"QLMF" || h[4] != 1 || h[6] != 0 || h[7] != 0 {
        return Err(invalid());
    }
    let policy = match h[5] {
        1 => ChunkPolicy::FixedV1,
        2 => ChunkPolicy::GearV1,
        _ => return Err(invalid()),
    };
    let size = u64::from_be_bytes(h[8..16].try_into().map_err(|_| invalid())?);
    let count = u32::from_be_bytes(h[48..52].try_into().map_err(|_| invalid())?) as u64;
    check_header_count(policy, size, count)?;
    let whole = raw_blob(h[16..48].try_into().map_err(|_| invalid())?, size)?;
    Ok(StreamSummary {
        policy,
        whole,
        chunks: count,
    })
}
impl ChunkManifest {
    pub fn new(summary: StreamSummary, chunks: Vec<ChunkInfo>) -> io::Result<Self> {
        validate_chunk_layout(&summary, &chunks)?;
        check_header_count(summary.policy, summary.whole.size(), summary.chunks)?;
        if summary.whole.size() == 0 && summary.whole.digest() != EMPTY_SHA {
            return Err(invalid());
        }
        Ok(Self { summary, chunks })
    }
    pub fn summary(&self) -> &StreamSummary {
        &self.summary
    }
    pub fn chunks(&self) -> &[ChunkInfo] {
        &self.chunks
    }
    /// Stream canonical bytes and return the digest of the entire serialized
    /// manifest, including its trailer. Failure may leave partial caller output.
    pub fn encode(&self, mut output: impl Write) -> io::Result<StreamBlob> {
        let header = header(&self.summary)?;
        let len = encoded_size(self.summary.chunks)?;
        let mut hasher = Sha256::new();
        exact_write(&mut output, &header)?;
        hasher.update(header);
        for info in &self.chunks {
            let mut record = [0u8; RECORD_BYTES];
            let size = u32::try_from(info.blob.size()).map_err(|_| invalid())?;
            record[..4].copy_from_slice(&size.to_be_bytes());
            record[4..].copy_from_slice(&digest_raw(&info.blob)?);
            exact_write(&mut output, &record)?;
            hasher.update(record);
        }
        let trailer = hasher.clone().finalize();
        exact_write(&mut output, &trailer)?;
        hasher.update(trailer);
        StreamBlob::from_parts(&format!("{:x}", hasher.finalize()), len)
    }
    /// Structural validity and self-checksum only; NOT authenticated.
    pub fn decode_checked(source: impl Read) -> io::Result<Self> {
        Self::decode(source, None)
    }
    /// A separately trusted full-file digest and length are required.
    pub fn decode_trusted(source: impl Read, expected: &StreamBlob) -> io::Result<Self> {
        if expected.size() < (HEADER_BYTES + TRAILER_BYTES) as u64
            || expected.size() > MAX_MANIFEST_BYTES
        {
            return Err(invalid());
        }
        Self::decode(source, Some(expected))
    }
    fn decode(mut source: impl Read, expected: Option<&StreamBlob>) -> io::Result<Self> {
        let mut h = [0u8; HEADER_BYTES];
        exact_read(&mut source, &mut h)?;
        let summary = parse_header(&h)?;
        let len = encoded_size(summary.chunks)?;
        if expected.is_some_and(|e| e.size() != len) {
            return Err(invalid());
        }
        let mut hasher = Sha256::new();
        hasher.update(h);
        // Do not reserve the untrusted count: allocation grows only after
        // successfully reading bounded fixed-width records.
        let mut chunks = Vec::new();
        let mut offset = 0u64;
        for _ in 0..summary.chunks {
            let mut record = [0u8; RECORD_BYTES];
            exact_read(&mut source, &mut record)?;
            hasher.update(record);
            let size = u32::from_be_bytes(record[..4].try_into().map_err(|_| invalid())?) as u64;
            let blob = raw_blob(record[4..].try_into().map_err(|_| invalid())?, size)?;
            chunks.push(ChunkInfo { offset, blob });
            offset = offset
                .checked_add(size)
                .filter(|n| *n <= summary.whole.size())
                .ok_or_else(invalid)?;
        }
        let mut trailer = [0u8; TRAILER_BYTES];
        exact_read(&mut source, &mut trailer)?;
        let want: [u8; 32] = hasher.clone().finalize().into();
        if trailer != want {
            return Err(invalid());
        }
        eof(&mut source)?;
        hasher.update(trailer);
        let actual = StreamBlob::from_parts(&format!("{:x}", hasher.finalize()), len)?;
        if expected.is_some_and(|e| *e != actual) {
            return Err(invalid());
        }
        Self::new(summary, chunks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qlfs::chunk_engine::{chunk_stream, AVG_CHUNK};
    use sha2::{Digest, Sha256};
    fn sample(data: &[u8], policy: ChunkPolicy) -> ChunkManifest {
        let mut chunks = Vec::new();
        let summary = chunk_stream(data, policy, data.len() as u64, |x, _| {
            chunks.push(x.clone());
            Ok(())
        })
        .unwrap();
        ChunkManifest::new(summary, chunks).unwrap()
    }
    fn serialized(m: &ChunkManifest) -> (Vec<u8>, StreamBlob) {
        let mut b = Vec::new();
        let d = m.encode(&mut b).unwrap();
        (b, d)
    }
    fn checksum(b: &mut [u8]) {
        let n = b.len() - TRAILER_BYTES;
        let h = Sha256::digest(&b[..n]);
        b[n..].copy_from_slice(&h);
    }
    #[test]
    fn canonical_roundtrip_and_duplicate_content() {
        let data = vec![0x55; AVG_CHUNK * 2 + 1];
        let m = sample(&data, ChunkPolicy::FixedV1);
        assert_eq!(m.chunks()[0].blob, m.chunks()[1].blob);
        let (bytes, descriptor) = serialized(&m);
        assert_eq!(&bytes[..8], b"QLMF\x01\x01\x00\x00");
        assert_eq!(bytes.len(), HEADER_BYTES + 3 * RECORD_BYTES + TRAILER_BYTES);
        assert_eq!(descriptor.size(), bytes.len() as u64);
        assert_eq!(descriptor.digest(), format!("{:x}", Sha256::digest(&bytes)));
        assert_eq!(ChunkManifest::decode_checked(&bytes[..]).unwrap(), m);
        assert_eq!(
            ChunkManifest::decode_trusted(&bytes[..], &descriptor).unwrap(),
            m
        );
        assert_eq!(
            serialized(&ChunkManifest::decode_checked(&bytes[..]).unwrap()).0,
            bytes
        );
        let (empty, expected) = serialized(&sample(&[], ChunkPolicy::GearV1));
        assert_eq!(empty.len(), 84);
        assert_eq!(&empty[..8], b"QLMF\x01\x02\x00\x00");
        assert!(ChunkManifest::decode_trusted(&empty[..], &expected)
            .unwrap()
            .chunks()
            .is_empty());
    }
    #[test]
    fn strict_parser_rejects_truncation_trailing_and_rechecks_header() {
        let m = sample(b"abc", ChunkPolicy::FixedV1);
        let (bytes, _) = serialized(&m);
        for i in 0..bytes.len() {
            assert!(
                ChunkManifest::decode_checked(&bytes[..i]).is_err(),
                "accepted truncation {i}"
            );
        }
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(ChunkManifest::decode_checked(&extended[..]).is_err());
        for i in [0, 4, 5, 6, 7] {
            let mut bad = bytes.clone();
            bad[i] = 0xff;
            checksum(&mut bad);
            assert!(
                ChunkManifest::decode_checked(&bad[..]).is_err(),
                "header {i}"
            );
        }
        let mut oversized = bytes.clone();
        oversized[48..52].copy_from_slice(&((MAX_CHUNKS + 1) as u32).to_be_bytes());
        checksum(&mut oversized);
        assert!(ChunkManifest::decode_checked(&oversized[..]).is_err());
        let mut size = bytes.clone();
        size[8..16].copy_from_slice(&(MAX_BLOB_BYTES + 1).to_be_bytes());
        checksum(&mut size);
        assert!(ChunkManifest::decode_checked(&size[..]).is_err());
        let mut chunk = bytes.clone();
        chunk[52..56].copy_from_slice(&0u32.to_be_bytes());
        checksum(&mut chunk);
        assert!(ChunkManifest::decode_checked(&chunk[..]).is_err());
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(ChunkManifest::decode_checked(&bad[..]).is_err());
    }
    #[test]
    fn self_checksum_is_not_authorization() {
        let first = sample(b"abc", ChunkPolicy::FixedV1);
        let second = sample(b"xyz", ChunkPolicy::FixedV1);
        let (_, trusted) = serialized(&first);
        let (other, _) = serialized(&second);
        assert!(ChunkManifest::decode_checked(&other[..]).is_ok());
        assert!(ChunkManifest::decode_trusted(&other[..], &trusted).is_err());
        let (good, _) = serialized(&first);
        let bad_length = StreamBlob::from_parts(trusted.digest(), trusted.size() - 1).unwrap();
        assert!(ChunkManifest::decode_trusted(&good[..], &bad_length).is_err());
    }

    #[test]
    fn read_write_and_header_guards_do_not_hide_errors() {
        struct ReadOnce {
            fail: ErrorKind,
            used: bool,
        }
        impl Read for ReadOnce {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                if !self.used {
                    self.used = true;
                    return Err(self.fail.into());
                }
                if b.is_empty() {
                    Ok(0)
                } else {
                    b[0] = 0;
                    Ok(1)
                }
            }
        }
        let mut b = [0u8; 1];
        assert_eq!(
            exact_read(
                &mut ReadOnce {
                    fail: ErrorKind::PermissionDenied,
                    used: false
                },
                &mut b
            )
            .unwrap_err()
            .kind(),
            ErrorKind::PermissionDenied
        );
        struct WriteOnce {
            used: bool,
        }
        impl Write for WriteOnce {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                if !self.used {
                    self.used = true;
                    Err(ErrorKind::PermissionDenied.into())
                } else {
                    Ok(b.len())
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(
            exact_write(&mut WriteOnce { used: false }, b"x")
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        struct EofOnce(ErrorKind, bool);
        impl Read for EofOnce {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                if self.1 {
                    Ok(0)
                } else {
                    self.1 = true;
                    Err(self.0.into())
                }
            }
        }
        assert!(eof(&mut EofOnce(ErrorKind::Interrupted, false)).is_ok());
        assert_eq!(
            eof(&mut EofOnce(ErrorKind::PermissionDenied, false))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert!(check_header_count(
            ChunkPolicy::GearV1,
            MAX_BLOB_BYTES + 1,
            (MAX_BLOB_BYTES + 1).div_ceil(MAX_CHUNK as u64)
        )
        .is_err());
        struct MustNotRead;
        impl Read for MustNotRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("invalid trusted length touched reader")
            }
        }
        let short =
            StreamBlob::from_parts(&"1".repeat(64), (HEADER_BYTES + TRAILER_BYTES - 1) as u64)
                .unwrap();
        let long = StreamBlob::from_parts(&"1".repeat(64), MAX_MANIFEST_BYTES + 1).unwrap();
        assert_eq!(
            ChunkManifest::decode_trusted(MustNotRead, &short)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            ChunkManifest::decode_trusted(MustNotRead, &long)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        let max = StreamBlob::from_parts(&"1".repeat(64), MAX_MANIFEST_BYTES).unwrap();
        assert_eq!(
            ChunkManifest::decode_trusted(
                ReadOnce {
                    fail: ErrorKind::PermissionDenied,
                    used: false
                },
                &max
            )
            .unwrap_err()
            .kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn golden_empty_manifest_and_io_contracts() {
        let m = sample(&[], ChunkPolicy::GearV1);
        let (bytes, descriptor) = serialized(&m);
        assert_eq!(
            descriptor.digest(),
            "c5747adfa8bcadd4f08c3f5438e5417f7756aab4a36edef106c704d27cd615dd"
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes[..HEADER_BYTES])),
            "01699a899b9ec510d1d815693d96ef8c420dba5ca0a24ac2fb2e3a9e7e220153"
        );
        assert_eq!(encoded_size(MAX_CHUNKS).unwrap(), 11_796_564);
        assert!(encoded_size(MAX_CHUNKS + 1).is_err());
        assert!(check_header_count(ChunkPolicy::GearV1, MAX_BLOB_BYTES, MAX_CHUNKS).is_ok());
        assert!(check_header_count(ChunkPolicy::GearV1, MAX_BLOB_BYTES, MAX_CHUNKS + 1).is_err());
        assert!(check_header_count(
            ChunkPolicy::GearV1,
            MAX_BLOB_BYTES,
            MAX_BLOB_BYTES.div_ceil(MAX_CHUNK as u64) - 1
        )
        .is_err());
        let mut max_header = header(&StreamSummary {
            policy: ChunkPolicy::GearV1,
            whole: StreamBlob::from_parts(&"1".repeat(64), MAX_BLOB_BYTES).unwrap(),
            chunks: MAX_CHUNKS,
        })
        .unwrap()
        .to_vec();
        assert_eq!(
            ChunkManifest::decode_checked(&max_header[..])
                .unwrap_err()
                .kind(),
            ErrorKind::UnexpectedEof
        );
        max_header[48..52].copy_from_slice(&((MAX_CHUNKS + 1) as u32).to_be_bytes());
        assert_eq!(
            ChunkManifest::decode_checked(&max_header[..])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        let too_small = StreamBlob::from_parts(descriptor.digest(), 83).unwrap();
        assert!(ChunkManifest::decode_trusted(&bytes[..], &too_small).is_err());
        let too_large =
            StreamBlob::from_parts(descriptor.digest(), MAX_MANIFEST_BYTES + 1).unwrap();
        assert!(ChunkManifest::decode_trusted(&bytes[..], &too_large).is_err());
        struct Fragment<'a> {
            data: &'a [u8],
            interrupt: bool,
        }
        impl Read for Fragment<'_> {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                if self.interrupt {
                    self.interrupt = false;
                    return Err(ErrorKind::Interrupted.into());
                }
                let n = b.len().min(self.data.len()).min(3);
                b[..n].copy_from_slice(&self.data[..n]);
                self.data = &self.data[n..];
                Ok(n)
            }
        }
        assert_eq!(
            ChunkManifest::decode_trusted(
                Fragment {
                    data: &bytes,
                    interrupt: true
                },
                &descriptor
            )
            .unwrap(),
            m
        );
        struct FragmentWrite {
            out: Vec<u8>,
            interrupt: bool,
        }
        impl Write for FragmentWrite {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                if self.interrupt {
                    self.interrupt = false;
                    return Err(ErrorKind::Interrupted.into());
                }
                let n = b.len().min(2);
                self.out.extend_from_slice(&b[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = FragmentWrite {
            out: Vec::new(),
            interrupt: true,
        };
        assert_eq!(m.encode(&mut writer).unwrap(), descriptor);
        assert_eq!(writer.out, bytes);
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                Ok(b.len() + 1)
            }
        }
        impl Write for Broken {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                Ok(b.len() + 1)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(
            ChunkManifest::decode_checked(Broken).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(m.encode(Broken).unwrap_err().kind(), ErrorKind::InvalidData);
        struct ZeroWriter;
        impl Write for ZeroWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Ok(0)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(
            m.encode(ZeroWriter).unwrap_err().kind(),
            ErrorKind::WriteZero
        );
    }

    #[test]
    fn invalid_layout_and_empty_digest_refused() {
        let m = sample(b"abc", ChunkPolicy::GearV1);
        let mut chunks = m.chunks.clone();
        chunks[0].offset = 1;
        assert!(ChunkManifest::new(m.summary.clone(), chunks).is_err());
        let mut summary = m.summary.clone();
        summary.chunks = 2;
        assert!(ChunkManifest::new(summary, m.chunks.clone()).is_err());
        let bad_empty = StreamSummary {
            policy: ChunkPolicy::GearV1,
            whole: StreamBlob::from_parts(&"0".repeat(64), 0).unwrap(),
            chunks: 0,
        };
        assert!(ChunkManifest::new(bad_empty, Vec::new()).is_err());
    }
}

#[cfg(windows)]
mod restore {
    use super::*;
    use crate::qlfs::stream_cas::StreamingCas;
    use std::path::Path;

    use crate::{
        qlfs::{
            chunk_engine::{copy_chunked_verified, ChunkedObject},
            stream_cas::pump,
        },
        safe_io,
    };
    use std::{
        fs::File,
        io::{Seek, SeekFrom},
    };
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum RestorePhase {
        Verified,
        Published,
        Durable,
    }
    struct Stage {
        file: File,
        published: bool,
    }
    impl Drop for Stage {
        fn drop(&mut self) {
            if !self.published {
                safe_io::discard(&self.file);
            }
        }
    }
    /// Restore verified public bytes into a new ASCII leaf under a trusted NTFS
    /// root. The manifest does not supply paths. Never overwrite an existing
    /// destination. After publication an error is ambiguous; the committed
    /// object is preserved and can be verified independently.
    pub fn restore_to_new_file(
        store: &StreamingCas,
        source: impl Read,
        trusted: &StreamBlob,
        root: &Path,
        leaf: &str,
    ) -> io::Result<StreamBlob> {
        restore_with(store, source, trusted, root, leaf, |_| Ok(()))
    }
    fn restore_with(
        store: &StreamingCas,
        source: impl Read,
        trusted: &StreamBlob,
        root: &Path,
        leaf: &str,
        checkpoint: impl FnMut(RestorePhase) -> io::Result<()>,
    ) -> io::Result<StreamBlob> {
        safe_io::storage_leaf(leaf)?;
        let manifest = ChunkManifest::decode_trusted(source, trusted)?;
        let object = ChunkedObject::from_parts(manifest.summary, manifest.chunks)?;
        let pins = safe_io::pin(root)?;
        let parent = pins.last().ok_or_else(invalid)?;
        restore_object_at(store, object, parent, leaf, checkpoint)
    }
    pub(crate) fn restore_at(
        store: &StreamingCas,
        source: impl Read,
        trusted: &StreamBlob,
        parent: &File,
        leaf: &str,
    ) -> io::Result<StreamBlob> {
        let manifest = ChunkManifest::decode_trusted(source, trusted)?;
        let object = ChunkedObject::from_parts(manifest.summary, manifest.chunks)?;
        restore_object_at(store, object, parent, leaf, |_| Ok(()))
    }
    fn restore_object_at(
        store: &StreamingCas,
        object: ChunkedObject,
        parent: &File,
        leaf: &str,
        mut checkpoint: impl FnMut(RestorePhase) -> io::Result<()>,
    ) -> io::Result<StreamBlob> {
        let temp = format!(".qlmanifest-{}.stage", crate::platform::uuid()?);
        let file = safe_io::stage_at(parent, &temp)?;
        let mut stage = Stage {
            file,
            published: false,
        };
        copy_chunked_verified(store, &object, &mut stage.file)?;
        stage.file.sync_all()?;
        stage.file.seek(SeekFrom::Start(0))?;
        let expected = &object.summary().whole;
        let got = pump(&mut stage.file, io::sink(), expected.size())?;
        if &got != expected {
            return Err(invalid());
        }
        let key = safe_io::regular_file_key(&stage.file)?;
        checkpoint(RestorePhase::Verified)?;
        safe_io::publish_at(&stage.file, parent, leaf)?;
        stage.published = true;
        checkpoint(RestorePhase::Published)?;
        stage.file.sync_all()?;
        drop(stage);
        let published = safe_io::reader_at(parent, leaf)?;
        crate::qlfs::stream_cas::verify_published_identity(
            safe_io::regular_file_key(&published)?,
            key,
            published.metadata()?.len(),
            expected.size(),
        )?;
        checkpoint(RestorePhase::Durable)?;
        Ok(got)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::qlfs::chunk_engine::{put_chunked_public, ChunkPolicy, AVG_CHUNK};
        use std::fs;

        const FIXTURE: &[u8] = b"QLFS QLMF staged recovery fixture";
        fn fixture_manifest() -> (Vec<u8>, StreamBlob, StreamBlob) {
            use crate::qlfs::chunk_engine::chunk_stream;
            let mut chunks = Vec::new();
            let summary = chunk_stream(
                FIXTURE,
                ChunkPolicy::FixedV1,
                FIXTURE.len() as u64,
                |info, _| {
                    chunks.push(info.clone());
                    Ok(())
                },
            )
            .unwrap();
            let expected = summary.whole.clone();
            let m = ChunkManifest::new(summary, chunks).unwrap();
            let mut bytes = Vec::new();
            let descriptor = m.encode(&mut bytes).unwrap();
            (bytes, descriptor, expected)
        }
        #[test]
        fn injected_restore_boundaries_preserve_only_verified_publication() {
            for phase in [
                RestorePhase::Verified,
                RestorePhase::Published,
                RestorePhase::Durable,
            ] {
                let root = std::env::temp_dir().join(format!(
                    "qlfs-manifest-boundary-{}",
                    crate::platform::uuid().unwrap()
                ));
                fs::create_dir(&root).unwrap();
                let cas = root.join("cas");
                let out = root.join("out");
                fs::create_dir(&cas).unwrap();
                fs::create_dir(&out).unwrap();
                let store = StreamingCas::open(&cas).unwrap();
                let (manifest, descriptor, expected) = fixture_manifest();
                store.put_verified_public(FIXTURE, &expected).unwrap();
                let result =
                    restore_with(&store, &manifest[..], &descriptor, &out, "data.bin", |p| {
                        if p == phase {
                            Err(ErrorKind::PermissionDenied.into())
                        } else {
                            Ok(())
                        }
                    });
                assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
                let published = out.join("data.bin");
                if phase == RestorePhase::Verified {
                    assert!(!published.exists());
                    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
                } else {
                    assert_eq!(fs::read(&published).unwrap(), FIXTURE);
                }
                drop(store);
                fs::remove_dir_all(root).unwrap();
            }
        }
        #[test]
        #[ignore = "explicit isolated manifest restore powercut fixture"]
        fn manifest_powercut_fixture() {
            use std::{io::Write as _, time::Duration};
            let root = std::path::PathBuf::from(std::env::var("QLFS_MANIFEST_ROOT").unwrap());
            assert!(root
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("qlfs-manifest-powercut-"));
            let phase = std::env::var("QLFS_MANIFEST_PHASE").unwrap();
            assert!(["Verified", "Published"].contains(&phase.as_str()));
            let cas = root.join("cas");
            let out = root.join("out");
            let (manifest, descriptor, expected) = fixture_manifest();
            match std::env::var("QLFS_MANIFEST_MODE").unwrap().as_str() {
                "write" => {
                    fs::create_dir(&cas).unwrap();
                    fs::create_dir(&out).unwrap();
                    let store = StreamingCas::open(&cas).unwrap();
                    store.put_verified_public(FIXTURE, &expected).unwrap();
                    restore_with(&store, &manifest[..], &descriptor, &out, "data.bin", |p| {
                        if format!("{p:?}") == phase {
                            println!(
                                "QLFS_MANIFEST_READY {phase} {} {} {} {}",
                                expected.digest(),
                                expected.size(),
                                descriptor.digest(),
                                descriptor.size()
                            );
                            io::stdout().flush().unwrap();
                            std::thread::sleep(Duration::from_secs(180));
                            panic!("fixture must be interrupted");
                        }
                        Ok(())
                    })
                    .unwrap();
                    panic!("no powercut checkpoint");
                }
                "verify" => {
                    assert_eq!(
                        std::env::var("QLFS_MANIFEST_SHA").unwrap(),
                        descriptor.digest()
                    );
                    assert_eq!(
                        std::env::var("QLFS_MANIFEST_SIZE").unwrap(),
                        descriptor.size().to_string()
                    );
                    assert_eq!(
                        std::env::var("QLFS_MANIFEST_PAYLOAD_SHA").unwrap(),
                        expected.digest()
                    );
                    assert_eq!(
                        std::env::var("QLFS_MANIFEST_PAYLOAD_SIZE").unwrap(),
                        expected.size().to_string()
                    );
                    let store = StreamingCas::open(&cas).unwrap();
                    store.verify(&expected).unwrap();
                    let dest = out.join("data.bin");
                    if phase == "Verified" {
                        assert!(!dest.exists());
                        assert_eq!(
                            restore_to_new_file(
                                &store,
                                &manifest[..],
                                &descriptor,
                                &out,
                                "data.bin"
                            )
                            .unwrap(),
                            expected
                        );
                    } else {
                        assert!(dest.exists());
                        assert!(restore_to_new_file(
                            &store,
                            &manifest[..],
                            &descriptor,
                            &out,
                            "data.bin"
                        )
                        .is_err());
                    }
                    assert_eq!(fs::read(dest).unwrap(), FIXTURE);
                    println!("QLFS_MANIFEST_VERIFIED {phase}");
                }
                _ => panic!("invalid fixture mode"),
            }
        }

        #[test]
        fn verified_staged_restore_never_overwrites_or_exposes_untrusted_output() {
            let root = std::env::temp_dir().join(format!(
                "qlfs-manifest-restore-{}",
                crate::platform::uuid().unwrap()
            ));
            fs::create_dir(&root).unwrap();
            let cas = root.join("cache");
            let out = root.join("output");
            fs::create_dir(&cas).unwrap();
            fs::create_dir(&out).unwrap();
            let store = StreamingCas::open(&cas).unwrap();
            let mut data = vec![7; AVG_CHUNK + 37];
            *data.last_mut().unwrap() = 11;
            let obj =
                put_chunked_public(&store, &data[..], ChunkPolicy::FixedV1, data.len() as u64)
                    .unwrap();
            let m = ChunkManifest::new(obj.summary().clone(), obj.chunks().to_vec()).unwrap();
            let mut bytes = Vec::new();
            let descriptor = m.encode(&mut bytes).unwrap();
            let mut damaged = bytes.clone();
            damaged[15] ^= 1;
            assert!(
                restore_to_new_file(&store, &damaged[..], &descriptor, &out, "changed.bin")
                    .is_err()
            );
            assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
            assert!(
                restore_to_new_file(&store, &bytes[..], &descriptor, &out, "../escape.bin")
                    .is_err()
            );
            assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
            assert_eq!(
                restore_to_new_file(&store, &bytes[..], &descriptor, &out, "restored.bin").unwrap(),
                obj.summary().whole
            );
            assert_eq!(fs::read(out.join("restored.bin")).unwrap(), data);
            fs::write(out.join("existing.bin"), b"do not overwrite").unwrap();
            assert!(
                restore_to_new_file(&store, &bytes[..], &descriptor, &out, "existing.bin").is_err()
            );
            assert_eq!(
                fs::read(out.join("existing.bin")).unwrap(),
                b"do not overwrite"
            );
            let blob = obj.chunks().last().unwrap().blob.digest();
            let file = cas
                .join(".qlcas-v1")
                .join(&blob[..2])
                .join(format!("{blob}.blob"));
            fs::remove_file(file).unwrap();
            assert!(
                restore_to_new_file(&store, &bytes[..], &descriptor, &out, "missing.bin").is_err()
            );
            assert_eq!(fs::read_dir(&out).unwrap().count(), 2);
            drop(store);
            fs::remove_dir_all(root).unwrap();
        }
    }
}
#[cfg(windows)]
pub(crate) use restore::restore_at;
#[cfg(windows)]
pub use restore::restore_to_new_file;
