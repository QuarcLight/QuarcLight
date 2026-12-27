//! QLFS v2 chunk engine boundary. Public-content data only.
use super::stream_cas::{StreamBlob, MAX_BLOB_BYTES};
use std::io::{self, Error, ErrorKind, Read};
pub const MIN_CHUNK: usize = 64 * 1024;
pub const AVG_CHUNK: usize = 256 * 1024;
pub const MAX_CHUNK: usize = 1024 * 1024;
pub const MAX_CHUNKS: u64 = MAX_BLOB_BYTES.div_ceil(MIN_CHUNK as u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChunkPolicy {
    FixedV1,
    GearV1,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkInfo {
    pub offset: u64,
    pub blob: StreamBlob,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamSummary {
    pub policy: ChunkPolicy,
    pub whole: StreamBlob,
    pub chunks: u64,
}

/// The QL-Gear v1 table is independently generated from a fixed SplitMix64
/// seed. This is a format parameter, not a cryptographic primitive.
const fn gear_table() -> [u64; 256] {
    let mut table = [0; 256];
    let mut state = 0x514c_4653_4745_4152u64;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut v = state;
        v = (v ^ (v >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        v = (v ^ (v >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        table[i] = v ^ (v >> 31);
        i += 1;
    }
    table
}
const GEAR: [u64; 256] = gear_table();
const MASK_EARLY: u64 = (1 << 19) - 1;
const MASK_LATE: u64 = (1 << 17) - 1;
fn gear_step(len: usize, gear: u64, byte: u8) -> Option<u64> {
    if len < MIN_CHUNK {
        None
    } else {
        Some(gear.wrapping_shl(1).wrapping_add(GEAR[byte as usize]))
    }
}
fn gear_mask(len: usize) -> u64 {
    if len < AVG_CHUNK {
        MASK_EARLY
    } else {
        MASK_LATE
    }
}

fn emit_chunk(
    buf: &mut Vec<u8>,
    offset: &mut u64,
    count: &mut u64,
    emit: &mut impl FnMut(&ChunkInfo, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    use sha2::{Digest, Sha256};
    if buf.is_empty() || *count >= MAX_CHUNKS {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid chunk count or size",
        ));
    }
    let size = buf.len() as u64;
    let blob = StreamBlob::from_parts(&format!("{:x}", Sha256::digest(&*buf)), size)?;
    let info = ChunkInfo {
        offset: *offset,
        blob,
    };
    emit(&info, buf)?;
    *offset = offset
        .checked_add(size)
        .ok_or_else(|| Error::from(ErrorKind::InvalidData))?;
    *count += 1;
    buf.clear();
    Ok(())
}

/// Split a bounded input into deterministic ordered chunks. The callback may
/// have received a prefix if a later read/output fails. Callers must only
/// publish a manifest after the complete summary is returned successfully.
/// Buffer storage <= MAX_CHUNK + MIN_CHUNK; no whole-file allocation.
pub fn chunk_stream(
    mut source: impl Read,
    policy: ChunkPolicy,
    limit: u64,
    mut emit: impl FnMut(&ChunkInfo, &[u8]) -> io::Result<()>,
) -> io::Result<StreamSummary> {
    use sha2::{Digest, Sha256};
    if limit > MAX_BLOB_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "invalid chunked stream limit",
        ));
    }
    let mut block = vec![0u8; MIN_CHUNK];
    let mut chunk = Vec::with_capacity(match policy {
        ChunkPolicy::FixedV1 => AVG_CHUNK,
        ChunkPolicy::GearV1 => MAX_CHUNK,
    });
    let mut whole = Sha256::new();
    let mut total = 0u64;
    let mut offset = 0u64;
    let mut chunks = 0u64;
    let mut gear = 0u64;
    loop {
        let remaining = limit - total;
        let request = (remaining + 1).min(MIN_CHUNK as u64) as usize;
        let n = match source.read(&mut block[..request]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n > request || n as u64 > remaining {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "chunked stream exceeds allowed bytes",
            ));
        }
        let data = &block[..n];
        whole.update(data);
        total += n as u64;
        match policy {
            ChunkPolicy::FixedV1 => {
                let mut data = data;
                while !data.is_empty() {
                    let take = data.len().min(AVG_CHUNK - chunk.len());
                    chunk.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if chunk.len() == AVG_CHUNK {
                        emit_chunk(&mut chunk, &mut offset, &mut chunks, &mut emit)?;
                    }
                }
            }
            ChunkPolicy::GearV1 => {
                for &byte in data {
                    chunk.push(byte);
                    let len = chunk.len();
                    let Some(next_gear) = gear_step(len, gear, byte) else {
                        continue;
                    };
                    gear = next_gear;
                    let mask = gear_mask(len);
                    if len == MAX_CHUNK || gear & mask == 0 {
                        emit_chunk(&mut chunk, &mut offset, &mut chunks, &mut emit)?;
                        gear = 0;
                    }
                }
            }
        }
    }
    if !chunk.is_empty() {
        emit_chunk(&mut chunk, &mut offset, &mut chunks, &mut emit)?;
    }
    if total != offset {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "chunked stream size mismatch",
        ));
    }
    Ok(StreamSummary {
        policy,
        whole: StreamBlob::from_parts(&format!("{:x}", whole.finalize()), total)?,
        chunks,
    })
}

fn valid_count(declared: u64, actual: u64) -> bool {
    declared == actual && declared <= MAX_CHUNKS
}
fn valid_size(policy: ChunkPolicy, size: u64, last: bool) -> bool {
    match policy {
        ChunkPolicy::FixedV1 => size <= AVG_CHUNK as u64 && (last || size == AVG_CHUNK as u64),
        ChunkPolicy::GearV1 => size <= MAX_CHUNK as u64 && (last || size >= MIN_CHUNK as u64),
    }
}
pub(crate) fn validate_chunk_layout(
    summary: &StreamSummary,
    index: &[ChunkInfo],
) -> io::Result<()> {
    if !valid_count(summary.chunks, index.len() as u64) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid chunk index count",
        ));
    }
    let mut offset = 0u64;
    for (i, info) in index.iter().enumerate() {
        let size = info.blob.size();
        let last = i + 1 == index.len();
        let bounds = valid_size(summary.policy, size, last);
        if info.offset != offset || size == 0 || !bounds {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "noncanonical chunk index",
            ));
        }
        offset = offset
            .checked_add(size)
            .filter(|n| *n <= MAX_BLOB_BYTES)
            .ok_or_else(|| Error::from(ErrorKind::InvalidData))?;
    }
    if offset != summary.whole.size() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "chunk index total mismatch",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    struct Fragmented<'a> {
        data: &'a [u8],
        max: usize,
        interrupt: bool,
    }
    impl Read for Fragmented<'_> {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            assert!(b.len() <= MIN_CHUNK);
            if self.interrupt {
                self.interrupt = false;
                return Err(ErrorKind::Interrupted.into());
            }
            let n = b.len().min(self.max).min(self.data.len());
            b[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }
    pub(super) fn random_bytes(n: usize) -> Vec<u8> {
        let mut seed = 0x123456789abcdef0u64;
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed >> 21) as u8
            })
            .collect()
    }
    fn summarize(
        source: impl Read,
        policy: ChunkPolicy,
        expected: &[u8],
    ) -> (StreamSummary, Vec<ChunkInfo>) {
        let mut reconstructed = Vec::new();
        let mut metadata = Vec::new();
        let result = chunk_stream(source, policy, expected.len() as u64, |info, data| {
            assert_eq!(info.offset, reconstructed.len() as u64);
            assert_eq!(info.blob.size(), data.len() as u64);
            assert_eq!(info.blob.digest(), super::super::sha256(data));
            assert!(data.len() <= MAX_CHUNK);
            reconstructed.extend_from_slice(data);
            metadata.push(info.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(reconstructed, expected);
        assert_eq!(result.whole.digest(), super::super::sha256(expected));
        assert_eq!(result.whole.size(), expected.len() as u64);
        assert_eq!(result.chunks, metadata.len() as u64);
        (result, metadata)
    }
    #[test]
    fn policies_are_deterministic_and_bounded_across_fragmented_reads() {
        let data = random_bytes(3 * MAX_CHUNK + 17);
        for policy in [ChunkPolicy::FixedV1, ChunkPolicy::GearV1] {
            let a = summarize(&data[..], policy, &data);
            let b = summarize(
                Fragmented {
                    data: &data,
                    max: 137,
                    interrupt: true,
                },
                policy,
                &data,
            );
            assert_eq!(a, b);
            if policy == ChunkPolicy::GearV1 {
                assert_eq!(
                    a.1.iter().map(|x| x.blob.size()).collect::<Vec<_>>(),
                    [
                        116591, 214267, 309546, 363355, 294050, 314381, 154038, 109152, 304574,
                        341153, 84038, 338184, 176093, 26323
                    ]
                );
            }
            if policy == ChunkPolicy::GearV1 {
                println!(
                    "QLFS_GEAR_GOLDEN_LENGTHS {:?}",
                    a.1.iter().map(|x| x.blob.size()).collect::<Vec<_>>()
                );
            }
            assert!(a
                .1
                .iter()
                .take(a.1.len() - 1)
                .all(|x| x.blob.size() >= MIN_CHUNK as u64));
            if policy == ChunkPolicy::FixedV1 {
                assert!(a
                    .1
                    .iter()
                    .take(a.1.len() - 1)
                    .all(|x| x.blob.size() == AVG_CHUNK as u64));
                assert_eq!(a.1.last().unwrap().blob.size(), 17);
            }
        }
        for policy in [ChunkPolicy::FixedV1, ChunkPolicy::GearV1] {
            let a = summarize(&[][..], policy, &[]);
            assert!(a.1.is_empty());
        }
    }
    #[test]
    fn cdc_resynchronizes_after_shift_on_seeded_fixture() {
        let data = random_bytes(4 * MAX_CHUNK);
        let mut inserted = data[..8192].to_vec();
        inserted.extend_from_slice(&[0x9a; 4096]);
        inserted.extend_from_slice(&data[8192..]);
        let reuse = |policy| {
            let a = summarize(&data[..], policy, &data).1;
            let b = summarize(&inserted[..], policy, &inserted).1;
            let hashes: BTreeSet<_> = a.iter().map(|x| x.blob.digest()).collect();
            b.iter()
                .filter(|x| hashes.contains(x.blob.digest()))
                .map(|x| x.blob.size())
                .sum::<u64>()
        };
        let fixed = reuse(ChunkPolicy::FixedV1);
        let cdc = reuse(ChunkPolicy::GearV1);
        println!(
            "QLFS_CHUNK_REUSE fixed_bytes={fixed} gear_bytes={cdc} baseline_bytes={}",
            data.len()
        );
        assert!(
            cdc >= data.len() as u64 * 70 / 100,
            "cdc reuse={cdc}, fixed={fixed}"
        );
        assert!(cdc > fixed);
    }

    #[test]
    fn exact_boundaries_and_failed_reads_are_fail_closed() {
        let mut b = Vec::new();
        let mut offset = 0u64;
        let mut count = 0u64;
        assert!(
            emit_chunk(&mut b, &mut offset, &mut count, &mut |_, _| panic!(
                "empty emitted"
            ))
            .is_err()
        );
        b.push(1);
        count = MAX_CHUNKS;
        assert!(
            emit_chunk(&mut b, &mut offset, &mut count, &mut |_, _| panic!(
                "cap exceeded"
            ))
            .is_err()
        );
        assert!(chunk_stream(&[][..], ChunkPolicy::FixedV1, MAX_BLOB_BYTES, |_, _| Ok(())).is_ok());
        let d = [1u8, 2, 3];
        let err = chunk_stream(
            Fragmented {
                data: &d,
                max: 1,
                interrupt: false,
            },
            ChunkPolicy::GearV1,
            2,
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        struct FailOnce(bool);
        impl Read for FailOnce {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                if self.0 {
                    Ok(0)
                } else {
                    self.0 = true;
                    Err(ErrorKind::PermissionDenied.into())
                }
            }
        }
        assert_eq!(
            chunk_stream(FailOnce(false), ChunkPolicy::FixedV1, 1, |_, _| Ok(()))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(gear_step(MIN_CHUNK - 1, 7, 3), None);
        assert_eq!(
            gear_step(MIN_CHUNK, 7, 3),
            Some(14u64.wrapping_add(GEAR[3]))
        );
        assert_eq!(gear_mask(AVG_CHUNK - 1), MASK_EARLY);
        assert_eq!(gear_mask(AVG_CHUNK), MASK_LATE);
    }

    #[test]
    fn invalid_limits_and_output_failures_never_acknowledge_stream() {
        assert!(chunk_stream(
            &b"x"[..],
            ChunkPolicy::FixedV1,
            MAX_BLOB_BYTES + 1,
            |_, _| Ok(())
        )
        .is_err());
        assert!(chunk_stream(&b"abc"[..], ChunkPolicy::GearV1, 2, |_, _| Ok(())).is_err());
        let data = vec![7; AVG_CHUNK + 1];
        let err = chunk_stream(
            &data[..],
            ChunkPolicy::FixedV1,
            data.len() as u64,
            |_, _| Err(ErrorKind::PermissionDenied.into()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        struct BadReader;
        impl Read for BadReader {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                Ok(b.len() + 1)
            }
        }
        assert!(chunk_stream(BadReader, ChunkPolicy::GearV1, 100, |_, _| Ok(())).is_err());
    }
}

#[cfg(windows)]
mod chunk_store {
    use super::*;
    use crate::qlfs::stream_cas::StreamingCas;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ChunkedObject {
        summary: StreamSummary,
        index: Vec<ChunkInfo>,
    }
    impl ChunkedObject {
        pub(crate) fn from_parts(
            summary: StreamSummary,
            index: Vec<ChunkInfo>,
        ) -> io::Result<Self> {
            validate_chunk_layout(&summary, &index)?;
            Ok(Self { summary, index })
        }
        pub fn summary(&self) -> &StreamSummary {
            &self.summary
        }
        pub fn chunks(&self) -> &[ChunkInfo] {
            &self.index
        }
    }

    fn validate_index(object: &ChunkedObject) -> io::Result<()> {
        validate_chunk_layout(&object.summary, &object.index)
    }
    /// Store explicitly public bytes as checked immutable chunks. If any chunk
    /// fails, no object index is returned. Previously published immutable chunks
    /// remain unreferenced until a future verified garbage collection operation.
    pub fn put_chunked_public(
        store: &StreamingCas,
        source: impl Read,
        policy: ChunkPolicy,
        limit: u64,
    ) -> io::Result<ChunkedObject> {
        let mut index = Vec::new();
        let summary = chunk_stream(source, policy, limit, |info, bytes| {
            store.put_verified_public(bytes, &info.blob)?;
            index.push(info.clone());
            Ok(())
        })?;
        let object = ChunkedObject { summary, index };
        validate_index(&object)?;
        Ok(object)
    }

    struct HashWriter<W> {
        destination: W,
        hasher: Sha256,
        size: u64,
    }
    impl<W: Write> HashWriter<W> {
        fn new(destination: W) -> Self {
            Self {
                destination,
                hasher: Sha256::new(),
                size: 0,
            }
        }
        fn finish(self) -> io::Result<StreamBlob> {
            StreamBlob::from_parts(&format!("{:x}", self.hasher.finalize()), self.size)
        }
    }
    impl<W: Write> Write for HashWriter<W> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let n = self.destination.write(data)?;
            if n > data.len() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid destination write count",
                ));
            }
            self.size = self
                .size
                .checked_add(n as u64)
                .filter(|n| *n <= MAX_BLOB_BYTES)
                .ok_or_else(|| Error::from(ErrorKind::InvalidData))?;
            self.hasher.update(&data[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.destination.flush()
        }
    }
    fn copy_pass(store: &StreamingCas, object: &ChunkedObject, dest: impl Write) -> io::Result<()> {
        let mut writer = HashWriter::new(dest);
        for info in &object.index {
            store.copy_verified(&info.blob, &mut writer)?;
        }
        if writer.finish()? != object.summary.whole {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "whole chunked object digest mismatch",
            ));
        }
        Ok(())
    }

    /// First verify every chunk and the full reassembled digest into a sink.
    /// Then copy, independently checking each chunk and full digest again.
    /// A later failure may leave a partial caller output; publish only via an
    /// independent private staging transaction after success.
    pub fn copy_chunked_verified(
        store: &StreamingCas,
        object: &ChunkedObject,
        destination: impl Write,
    ) -> io::Result<u64> {
        validate_index(object)?;
        copy_pass(store, object, io::sink())?;
        copy_pass(store, object, destination)?;
        Ok(object.summary.whole.size())
    }

    #[cfg(test)]
    mod tests {
        use super::super::tests::random_bytes;
        use super::*;
        use std::{collections::BTreeSet, fs};

        #[test]
        #[ignore = "explicit isolated chunk-boundary VM fault fixture"]
        fn chunk_powercut_fixture() {
            use std::io::Write as _;
            use std::time::Duration;
            let root = std::path::PathBuf::from(std::env::var("QLFS_CHUNK_ROOT").unwrap());
            assert!(root
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("qlfs-chunk-powercut-"));
            let phase = std::env::var("QLFS_CHUNK_PHASE").unwrap();
            assert!(["FirstChunk", "LastChunk"].contains(&phase.as_str()));
            let data: Vec<u8> = (0..(AVG_CHUNK * 2 + 17)).map(|i| (i % 251) as u8).collect();
            let at = if phase == "FirstChunk" {
                0
            } else {
                AVG_CHUNK * 2
            };
            let n = (data.len() - at).min(AVG_CHUNK);
            let expected =
                StreamBlob::from_parts(&super::super::super::sha256(&data[at..at + n]), n as u64)
                    .unwrap();
            let store = StreamingCas::open(&root).unwrap();
            match std::env::var("QLFS_CHUNK_MODE").unwrap().as_str() {
                "write" => {
                    chunk_stream(
                        &data[..],
                        ChunkPolicy::FixedV1,
                        data.len() as u64,
                        |info, bytes| {
                            store.put_verified_public(bytes, &info.blob)?;
                            if info.offset == at as u64 {
                                assert_eq!(info.blob, expected);
                                println!(
                                    "QLFS_CHUNK_READY {phase} {} {}",
                                    info.blob.digest(),
                                    info.blob.size()
                                );
                                io::stdout().flush().unwrap();
                                std::thread::sleep(Duration::from_secs(180));
                                panic!("fixture should be interrupted");
                            }
                            Ok(())
                        },
                    )
                    .unwrap();
                    panic!("fixture did not reach checkpoint");
                }
                "verify" => {
                    assert_eq!(std::env::var("QLFS_CHUNK_SHA").unwrap(), expected.digest());
                    assert_eq!(
                        std::env::var("QLFS_CHUNK_LEN").unwrap(),
                        expected.size().to_string()
                    );
                    store.verify(&expected).unwrap();
                    let object = put_chunked_public(
                        &store,
                        &data[..],
                        ChunkPolicy::FixedV1,
                        data.len() as u64,
                    )
                    .unwrap();
                    let mut out = Vec::new();
                    assert_eq!(
                        copy_chunked_verified(&store, &object, &mut out).unwrap(),
                        data.len() as u64
                    );
                    assert_eq!(out, data);
                    println!("QLFS_CHUNK_VERIFIED {phase}");
                }
                _ => panic!("invalid fixture mode"),
            }
        }

        #[test]
        fn chunk_index_and_destination_bounds_are_independent() {
            assert!(valid_count(MAX_CHUNKS, MAX_CHUNKS));
            assert!(!valid_count(MAX_CHUNKS + 1, MAX_CHUNKS + 1));
            assert!(!valid_count(2, 1));
            assert!(valid_size(ChunkPolicy::FixedV1, AVG_CHUNK as u64, false));
            assert!(!valid_size(
                ChunkPolicy::FixedV1,
                AVG_CHUNK as u64 - 1,
                false
            ));
            assert!(!valid_size(
                ChunkPolicy::FixedV1,
                AVG_CHUNK as u64 + 1,
                true
            ));
            assert!(valid_size(ChunkPolicy::FixedV1, 1, true));
            assert!(valid_size(ChunkPolicy::GearV1, MIN_CHUNK as u64, false));
            assert!(!valid_size(
                ChunkPolicy::GearV1,
                MIN_CHUNK as u64 - 1,
                false
            ));
            assert!(!valid_size(ChunkPolicy::GearV1, MAX_CHUNK as u64 + 1, true));
            assert!(valid_size(ChunkPolicy::GearV1, MAX_CHUNK as u64, false));
            assert!(valid_size(ChunkPolicy::GearV1, 1, true));
            let mk = |policy, sizes: &[u64], declared: u64, whole: u64| {
                let mut offset = 0;
                let index = sizes
                    .iter()
                    .map(|&size| {
                        let c = ChunkInfo {
                            offset,
                            blob: StreamBlob::from_parts(&"0".repeat(64), size).unwrap(),
                        };
                        offset += size;
                        c
                    })
                    .collect();
                ChunkedObject {
                    summary: StreamSummary {
                        policy,
                        whole: StreamBlob::from_parts(&"0".repeat(64), whole).unwrap(),
                        chunks: declared,
                    },
                    index,
                }
            };
            assert!(validate_index(&mk(
                ChunkPolicy::GearV1,
                &[MIN_CHUNK as u64, 1],
                2,
                MIN_CHUNK as u64 + 1
            ))
            .is_ok());
            assert!(validate_index(&mk(
                ChunkPolicy::FixedV1,
                &[AVG_CHUNK as u64, 1],
                2,
                AVG_CHUNK as u64 + 1
            ))
            .is_ok());
            assert!(validate_index(&mk(ChunkPolicy::FixedV1, &[], 0, 0)).is_ok());
            assert!(validate_index(&mk(ChunkPolicy::GearV1, &[0], 1, 0)).is_err());
            assert!(validate_index(&mk(
                ChunkPolicy::GearV1,
                &[MIN_CHUNK as u64 - 1, 1],
                2,
                MIN_CHUNK as u64
            ))
            .is_err());
            assert!(validate_index(&mk(
                ChunkPolicy::FixedV1,
                &[AVG_CHUNK as u64 + 1],
                1,
                AVG_CHUNK as u64 + 1
            ))
            .is_err());
            assert!(validate_index(&mk(ChunkPolicy::FixedV1, &[1], 2, 1)).is_err());
            assert!(validate_index(&mk(ChunkPolicy::FixedV1, &[1], 1, 2)).is_err());
            struct InvalidWriter;
            impl Write for InvalidWriter {
                fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                    Ok(b.len() + 1)
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
            assert_eq!(
                HashWriter::new(InvalidWriter)
                    .write(b"abc")
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
            let mut exact = HashWriter::new(io::sink());
            exact.size = MAX_BLOB_BYTES - 1;
            assert_eq!(exact.write(b"x").unwrap(), 1);
            assert!(exact.write(b"x").is_err());
        }

        #[test]
        fn cas_chunked_roundtrip_dedup_and_preflight_corruption() {
            let root = std::env::temp_dir().join(format!(
                "qlfs-chunk-engine-{}",
                super::super::super::uuid().unwrap()
            ));
            fs::create_dir(&root).unwrap();
            let store = StreamingCas::open(&root).unwrap();
            let data = random_bytes(3 * MAX_CHUNK);
            let mut modified = data[..8192].to_vec();
            modified.extend_from_slice(&[0x39; 4096]);
            modified.extend_from_slice(&data[8192..]);
            let one = put_chunked_public(&store, &data[..], ChunkPolicy::GearV1, data.len() as u64)
                .unwrap();
            let two = put_chunked_public(
                &store,
                &modified[..],
                ChunkPolicy::GearV1,
                modified.len() as u64,
            )
            .unwrap();
            let first_hashes: BTreeSet<_> = one.chunks().iter().map(|x| x.blob.digest()).collect();
            let reused = two
                .chunks()
                .iter()
                .filter(|x| first_hashes.contains(x.blob.digest()))
                .map(|x| x.blob.size())
                .sum::<u64>();
            assert!(reused >= data.len() as u64 * 60 / 100);
            let mut restored = Vec::new();
            assert_eq!(
                copy_chunked_verified(&store, &two, &mut restored).unwrap(),
                modified.len() as u64
            );
            assert_eq!(restored, modified);
            let mut invalid = two.clone();
            invalid.index[0].offset = 1;
            let mut out = Vec::new();
            assert!(copy_chunked_verified(&store, &invalid, &mut out).is_err());
            assert!(out.is_empty());
            let mut wrong = two.clone();
            wrong.summary.whole =
                StreamBlob::from_parts(&"0".repeat(64), modified.len() as u64).unwrap();
            assert!(copy_chunked_verified(&store, &wrong, &mut out).is_err());
            assert!(out.is_empty());
            let last = two.chunks().last().unwrap().blob.digest();
            let path = root
                .join(".qlcas-v1")
                .join(&last[..2])
                .join(format!("{last}.blob"));
            let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
            let first = fs::read(&path).unwrap()[0];
            f.write_all(&[first ^ 0xff]).unwrap();
            drop(f);
            assert!(copy_chunked_verified(&store, &two, &mut out).is_err());
            assert!(out.is_empty());
            drop(store);
            fs::remove_dir_all(root).unwrap();
        }
    }
}
#[cfg(windows)]
pub use chunk_store::{copy_chunked_verified, put_chunked_public, ChunkedObject};
