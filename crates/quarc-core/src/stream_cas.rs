//! Streaming public-blob CAS foundation. Distinct namespace from profile and vault data.
use super::{digest, BlobId};
use std::io::{self, Error, ErrorKind};
#[cfg(any(windows, test))]
use std::io::{Read, Write};

pub const MAX_BLOB_BYTES: u64 = 20 * 1024 * 1024 * 1024;
#[cfg(any(windows, test))]
const BUFFER_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamBlob {
    id: BlobId,
    size: u64,
}
impl StreamBlob {
    pub fn from_parts(hash: &str, size: u64) -> io::Result<Self> {
        if !digest(hash) || size > MAX_BLOB_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid streaming blob descriptor",
            ));
        }
        Ok(Self {
            id: BlobId(hash.to_owned()),
            size,
        })
    }
    pub fn digest(&self) -> &str {
        self.id.as_str()
    }
    pub fn size(&self) -> u64 {
        self.size
    }
}

#[cfg(any(windows, test))]
pub(crate) fn pump(
    mut source: impl Read,
    mut destination: impl Write,
    limit: u64,
) -> io::Result<StreamBlob> {
    use sha2::{Digest, Sha256};
    if limit > MAX_BLOB_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "invalid streaming limit",
        ));
    }
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; BUFFER_BYTES];
    loop {
        // Read at most one extra byte to prove EOF at the exact size limit.
        let remaining = limit - total;
        let request = (remaining + 1).min(BUFFER_BYTES as u64) as usize;
        let n = match source.read(&mut buf[..request]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n > request || n as u64 > remaining {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "stream exceeds allowed bytes",
            ));
        }
        destination.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    StreamBlob::from_parts(&format!("{:x}", hasher.finalize()), total)
}

#[cfg(windows)]
mod native_store {
    use super::*;
    use crate::safe_io;
    use std::{
        fs::File,
        io::{Seek, SeekFrom},
        path::Path,
    };

    /// The public-byte namespace is distinct from the original small-object CAS
    /// and from identity/vault storage. The caller supplies a trusted NTFS root.
    /// No authenticated credentials, private keys, or undeclared external data.
    pub struct StreamingCas {
        pub(super) _pins: Vec<File>,
        pub(super) namespace: File,
        _gate: File,
    }
    mod maintenance {
        //! Lifetime gate for cooperating Windows public CAS clients.
        use super::{mismatch, safe_io, Path, StreamingCas};
        use crate::qlfs::{
            fsck::{Limits, Root},
            gc_plan::{self, Plan},
            storage, OperationId,
        };
        use sha2::{Digest, Sha256};
        use std::io::{self, ErrorKind, Read};

        const NAME: &str = ".qlcas-maint-v1";
        const NAMESPACE: &str = ".qlcas-v1";

        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(super) enum Access {
            Initialize,
            Shared,
            Exclusive,
        }

        pub(super) fn marker(root: [u32; 3], namespace: [u32; 3]) -> [u8; 64] {
            let mut bytes = [0; 64];
            bytes[..5].copy_from_slice(b"QLMG\x01");
            for (word, key) in bytes[8..32]
                .chunks_exact_mut(4)
                .zip(root.into_iter().chain(namespace))
            {
                word.copy_from_slice(&key.to_be_bytes());
            }
            let digest = Sha256::digest(&bytes[..32]);
            bytes[32..].copy_from_slice(&digest);
            bytes
        }

        pub(super) fn acquire(root: &Path, access: Access) -> io::Result<StreamingCas> {
            open(root, access).map_err(storage::journal_contention)
        }

        fn open(root: &Path, access: Access) -> io::Result<StreamingCas> {
            let pins = safe_io::pin(root)?;
            crate::qlfs::private_world::reject_private_ancestry(&pins)?;
            let dir = pins.last().ok_or_else(mismatch)?;
            let first = match access {
                Access::Exclusive => safe_io::exclusive_reader_at(dir, NAME),
                _ => safe_io::reader_at(dir, NAME),
            };
            let existing = match first {
                Ok(file) => Some(file),
                Err(e) if e.kind() == ErrorKind::NotFound && access == Access::Initialize => None,
                Err(e) => return Err(e),
            };
            let namespace = safe_io::child_dir_at(dir, NAMESPACE, existing.is_none())?;
            let expected = marker(
                safe_io::directory_key(dir)?,
                safe_io::directory_key(&namespace)?,
            );
            let mut gate = if let Some(file) = existing {
                file
            } else {
                let op = OperationId(crate::platform::uuid()?);
                // A competing initializer may win. Both paths must reopen
                // and verify the published marker. Propagate all other errors.
                super::publication_collision(storage::install(root, NAME, &expected, &op, |_| {
                    Ok(())
                }))?;
                safe_io::reader_at(dir, NAME)?
            };
            safe_io::check_capture_streams(&gate, false)?;
            let mut bytes = Vec::new();
            (&mut gate).take(65).read_to_end(&mut bytes)?;
            if bytes != expected {
                return Err(mismatch());
            }
            Ok(StreamingCas {
                _pins: pins,
                namespace,
                _gate: gate,
            })
        }

        /// Exclusive across cooperating processes. No public writer is exposed.
        pub struct MaintenanceSession {
            pub(in crate::qlfs::stream_cas) store: StreamingCas,
        }
        impl MaintenanceSession {
            pub fn open(root: &Path) -> io::Result<Self> {
                Ok(Self {
                    store: acquire(root, Access::Exclusive)?,
                })
            }
            pub fn preview(
                &self,
                live: &[Root<'_>],
                protected: &[Root<'_>],
                limits: Limits,
            ) -> io::Result<Plan> {
                gc_plan::preview(&self.store, live, protected, limits)
            }
            pub fn revalidate(
                &self,
                plan: &Plan,
                live: &[Root<'_>],
                protected: &[Root<'_>],
                limits: Limits,
            ) -> io::Result<()> {
                plan.revalidate(&self.store, live, protected, limits)
            }
        }
    }
    pub use maintenance::MaintenanceSession;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Phase {
        Prepared,
        Verified,
        Published,
        Durable,
    }
    struct Staged {
        file: File,
        published: bool,
    }
    impl Drop for Staged {
        fn drop(&mut self) {
            if !self.published {
                safe_io::discard(&self.file);
            }
        }
    }
    fn mismatch() -> Error {
        Error::new(ErrorKind::InvalidData, "streaming blob integrity mismatch")
    }
    fn publication_collision(result: io::Result<()>) -> io::Result<bool> {
        match result {
            Ok(()) => Ok(false),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(true),
            Err(e) => Err(super::super::storage::journal_contention(e)),
        }
    }
    pub(crate) fn verify_published_identity(
        observed_key: (u32, u32, u32),
        expected_key: (u32, u32, u32),
        observed_size: u64,
        expected_size: u64,
    ) -> io::Result<()> {
        if observed_key != expected_key || observed_size != expected_size {
            return Err(mismatch());
        }
        Ok(())
    }
    pub(super) fn verify_file(file: &mut File, expected: &StreamBlob) -> io::Result<()> {
        safe_io::check_capture_streams(file, false)?;
        if file.metadata()?.len() != expected.size() {
            return Err(mismatch());
        }
        file.seek(SeekFrom::Start(0))?;
        let actual = pump(&mut *file, io::sink(), expected.size())?;
        if &actual != expected {
            return Err(mismatch());
        }
        Ok(())
    }
    impl StreamingCas {
        pub(crate) fn root_key(&self) -> io::Result<[u32; 3]> {
            safe_io::directory_key(self._pins.last().ok_or_else(mismatch)?)
        }

        pub(crate) fn ensure_disjoint(&self, source_pins: &[File]) -> io::Result<()> {
            crate::qlfs::worldgit::disjoint(&self._pins, source_pins)
        }

        /// Initialize or reopen. Stop legacy users before adopting an ungated store.
        pub fn open(root: &Path) -> io::Result<Self> {
            maintenance::acquire(root, maintenance::Access::Initialize)
        }
        /// Open an existing namespace without creating or repairing anything.
        pub fn open_existing(root: &Path) -> io::Result<Self> {
            maintenance::acquire(root, maintenance::Access::Shared)
        }

        /// Quiescent, read-only inventory. All stored objects must match their
        /// canonical shard, name and complete byte digest. A valid-looking
        /// stage is reported separately and never opened by this diagnostic.
        pub(crate) fn audit_inventory(
            &self,
            max_objects: usize,
            max_bytes: u64,
        ) -> io::Result<(std::collections::BTreeMap<String, StreamBlob>, usize, u64)> {
            // A fresh directory handle gives this audit its own enumeration cursor.
            let ns =
                safe_io::child_dir_at(self._pins.last().ok_or_else(mismatch)?, ".qlcas-v1", false)?;
            if safe_io::directory_key(&ns)? != safe_io::directory_key(&self.namespace)? {
                return Err(mismatch());
            }
            safe_io::check_capture_streams(&ns, true)?;
            use super::super::fsck_layout::{namespace_name, object_digest, NamespaceName};

            let mut shards = std::collections::BTreeSet::new();
            let mut stages = 0usize;
            safe_io::query_names_at(&ns, |name| {
                let name = name.to_str().ok_or_else(mismatch)?;
                match namespace_name(name).ok_or_else(mismatch)? {
                    NamespaceName::Stage(id) => {
                        crate::profile::validate_id(id)?;
                        stages = stages
                            .checked_add(1)
                            .filter(|n| *n <= 1024)
                            .ok_or_else(mismatch)?;
                    }
                    NamespaceName::Shard(shard) => {
                        if !shards.insert(shard.to_owned()) {
                            return Err(mismatch());
                        }
                    }
                }
                Ok(true)
            })?;
            let mut objects = std::collections::BTreeMap::new();
            let mut total = 0u64;
            for shard in shards {
                let dir = safe_io::child_dir_at(&ns, &shard, false)?;
                safe_io::check_capture_streams(&dir, true)?;
                safe_io::query_names_at(&dir, |name| {
                    let leaf = name.to_str().ok_or_else(mismatch)?;
                    let digest = object_digest(&shard, leaf).ok_or_else(mismatch)?;
                    if objects.len() >= max_objects || objects.contains_key(digest) {
                        return Err(mismatch());
                    }
                    let mut file = safe_io::reader_at(&dir, leaf)?;
                    safe_io::check_capture_streams(&file, false)?;
                    let len = file.metadata()?.len();
                    total = total
                        .checked_add(len)
                        .filter(|n| *n <= max_bytes)
                        .ok_or_else(mismatch)?;
                    let expected = StreamBlob::from_parts(digest, len)?;
                    verify_file(&mut file, &expected).map_err(|e| {
                        Error::new(e.kind(), format!("public CAS object {digest}: {e}"))
                    })?;
                    objects.insert(digest.to_owned(), expected);
                    Ok(true)
                })?;
            }
            Ok((objects, stages, total))
        }

        pub(super) fn shard(&self, blob: &StreamBlob, create: bool) -> io::Result<File> {
            safe_io::check_capture_streams(&self.namespace, true)?;
            let shard = safe_io::child_dir_at(&self.namespace, &blob.digest()[..2], create)?;
            safe_io::check_capture_streams(&shard, true)?;
            Ok(shard)
        }
        pub(super) fn object_name(blob: &StreamBlob) -> String {
            format!("{}.blob", blob.digest())
        }
        fn open_blob(&self, blob: &StreamBlob) -> io::Result<File> {
            let shard = self.shard(blob, false)?;
            safe_io::reader_at(&shard, &Self::object_name(blob))
        }
        /// Stream and identify public content; a successful result is verified
        /// against re-read staged bytes before atomic publication. Buffer <=256 KiB.
        pub fn put_public(&self, source: impl Read) -> io::Result<StreamBlob> {
            self.put(source, None)
                .map_err(super::super::storage::journal_contention)
        }
        /// Import against a separately trusted digest AND byte size.
        pub fn put_verified_public(
            &self,
            source: impl Read,
            expected: &StreamBlob,
        ) -> io::Result<StreamBlob> {
            self.put(source, Some(expected))
                .map_err(super::super::storage::journal_contention)
        }
        fn put(&self, source: impl Read, expected: Option<&StreamBlob>) -> io::Result<StreamBlob> {
            self.put_with(source, expected, |_| Ok(()))
        }
        fn put_with(
            &self,
            source: impl Read,
            expected: Option<&StreamBlob>,
            mut checkpoint: impl FnMut(Phase) -> io::Result<()>,
        ) -> io::Result<StreamBlob> {
            safe_io::check_capture_streams(&self.namespace, true)?;
            let name = format!(".stream-{}.stage", super::super::uuid()?);
            let file = safe_io::stage_at(&self.namespace, &name)?;
            let mut stage = Staged {
                file,
                published: false,
            };
            checkpoint(Phase::Prepared)?;
            let actual = pump(
                source,
                &mut stage.file,
                expected.map_or(MAX_BLOB_BYTES, StreamBlob::size),
            )?;
            if expected.is_some_and(|want| want != &actual) {
                return Err(mismatch());
            }
            stage.file.sync_all()?;
            verify_file(&mut stage.file, &actual)?;
            checkpoint(Phase::Verified)?;
            let key = safe_io::regular_file_key(&stage.file)?;
            let shard = self.shard(&actual, true)?;
            let destination = Self::object_name(&actual);
            match publication_collision(safe_io::publish_at(&stage.file, &shard, &destination))? {
                false => {
                    // Publication already occurred; failures after this point must
                    // never discard the committed object via its live handle.
                    stage.published = true;
                    checkpoint(Phase::Published)?;
                    stage.file.sync_all()?;
                    drop(stage);
                    let published = safe_io::reader_at(&shard, &destination)
                        .map_err(super::super::storage::journal_contention)?;
                    safe_io::check_capture_streams(&published, false)?;
                    verify_published_identity(
                        safe_io::regular_file_key(&published)?,
                        key,
                        published.metadata()?.len(),
                        actual.size(),
                    )?;
                    checkpoint(Phase::Durable)?;
                }
                true => {
                    // Only an exact checked duplicate is acknowledged. Preserve
                    // corrupted contents for forensics; do not overwrite them.
                    let mut existing = safe_io::reader_at(&shard, &destination)
                        .map_err(super::super::storage::journal_contention)?;
                    verify_file(&mut existing, &actual)?;
                }
            }
            Ok(actual)
        }
        /// Verify the exact trusted descriptor against the immutable object.
        pub fn verify(&self, blob: &StreamBlob) -> io::Result<()> {
            verify_file(&mut self.open_blob(blob)?, blob)
        }
        /// Verify before emitting any bytes. The second pass uses the same
        /// read-only, non-share-write/delete handle. The caller's output can
        /// be partial on write/read failure: use private staging for atomic export.
        pub fn copy_verified(&self, blob: &StreamBlob, destination: impl Write) -> io::Result<u64> {
            let mut file = self.open_blob(blob)?;
            verify_file(&mut file, blob)?;
            file.seek(SeekFrom::Start(0))?;
            let copied = pump(&mut file, destination, blob.size())?;
            if &copied != blob {
                return Err(mismatch());
            }
            Ok(copied.size())
        }
    }

    #[cfg(test)]
    #[path = "maintenance_tests.rs"]
    mod maintenance_tests;

    #[cfg(test)]
    mod recovery_tests {
        use super::*;
        use std::{
            fs,
            io::{BufRead, BufReader},
            process::{Command, Stdio},
            time::Duration,
        };
        const DATA: &[u8] = b"QLFS streaming CAS synthetic fixture";
        fn expected() -> StreamBlob {
            StreamBlob::from_parts(&super::super::super::sha256(DATA), DATA.len() as u64).unwrap()
        }
        fn root() -> std::path::PathBuf {
            let p = std::env::temp_dir().join(format!(
                "qlfs-stream-powercut-{}",
                super::super::super::uuid().unwrap()
            ));
            fs::create_dir(&p).unwrap();
            p
        }
        #[test]
        fn publication_requires_both_identity_and_size_and_only_collision_allows_dedup() {
            let key = (1, 2, 3);
            assert!(verify_published_identity(key, key, 17, 17).is_ok());
            assert!(verify_published_identity((1, 2, 4), key, 17, 17).is_err());
            assert!(verify_published_identity(key, key, 16, 17).is_err());
            assert!(verify_published_identity(key, key, 18, 17).is_err());
            assert!(!publication_collision(Ok(())).unwrap());
            assert!(publication_collision(Err(ErrorKind::AlreadyExists.into())).unwrap());
            for kind in [
                ErrorKind::PermissionDenied,
                ErrorKind::Other,
                ErrorKind::NotFound,
            ] {
                assert_eq!(
                    publication_collision(Err(kind.into())).unwrap_err().kind(),
                    kind
                );
            }
        }
        #[test]
        fn error_boundaries_never_delete_published_stream_object() {
            for phase in [
                Phase::Prepared,
                Phase::Verified,
                Phase::Published,
                Phase::Durable,
            ] {
                let root = root();
                let store = StreamingCas::open(&root).unwrap();
                let result = store.put_with(DATA, None, |p| {
                    if p == phase {
                        Err(Error::other("injected boundary"))
                    } else {
                        Ok(())
                    }
                });
                assert!(result.is_err());
                let committed = matches!(phase, Phase::Published | Phase::Durable);
                assert_eq!(store.verify(&expected()).is_ok(), committed);
                assert_eq!(store.put_public(DATA).unwrap(), expected());
                let mut got = Vec::new();
                store.copy_verified(&expected(), &mut got).unwrap();
                assert_eq!(got, DATA);
                drop(store);
                fs::remove_dir_all(root).unwrap();
            }
        }
        #[test]
        #[ignore = "explicit isolated fault lab"]
        fn stream_powercut_fixture() {
            let root = std::path::PathBuf::from(std::env::var("QLFS_STREAM_ROOT").unwrap());
            assert!(root
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("qlfs-stream-powercut-"));
            let phase = std::env::var("QLFS_STREAM_PHASE").unwrap();
            assert!(["Prepared", "Verified", "Published", "Durable"].contains(&phase.as_str()));
            let store = StreamingCas::open(&root).unwrap();
            match std::env::var("QLFS_STREAM_MODE").unwrap().as_str() {
                "write" => {
                    store
                        .put_with(DATA, None, |p| {
                            if format!("{p:?}") == phase {
                                println!(
                                    "QLFS_STREAM_READY {phase} {} {}",
                                    expected().digest(),
                                    expected().size()
                                );
                                std::io::stdout().flush().unwrap();
                                std::thread::sleep(Duration::from_secs(180));
                                return Err(Error::other("fixture was not interrupted"));
                            }
                            Ok(())
                        })
                        .unwrap();
                    panic!("fixture did not stop at marker");
                }
                "verify" => {
                    let want = expected();
                    assert_eq!(std::env::var("QLFS_STREAM_SHA").unwrap(), want.digest());
                    assert_eq!(
                        std::env::var("QLFS_STREAM_LEN").unwrap(),
                        want.size().to_string()
                    );
                    let visible = store.verify(&want).is_ok();
                    assert_eq!(visible, ["Published", "Durable"].contains(&phase.as_str()));
                    assert_eq!(store.put_public(DATA).unwrap(), want);
                    let mut got = Vec::new();
                    store.copy_verified(&want, &mut got).unwrap();
                    assert_eq!(got, DATA);
                    println!("QLFS_STREAM_VERIFIED {phase}");
                }
                _ => panic!("Invalid fixture mode"),
            }
        }
        #[test]
        fn actual_process_kill_at_stream_boundaries() {
            for phase in ["Prepared", "Verified", "Published", "Durable"] {
                let root = root();
                let mut child = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "qlfs::stream_cas::native_store::recovery_tests::stream_powercut_fixture",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("QLFS_STREAM_ROOT", &root)
                    .env("QLFS_STREAM_PHASE", phase)
                    .env("QLFS_STREAM_MODE", "write")
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let stdout = child.stdout.take().unwrap();
                let marker = BufReader::new(stdout)
                    .lines()
                    .find_map(|line| {
                        let line = line.unwrap();
                        if line.starts_with("QLFS_STREAM_READY ") {
                            Some(line)
                        } else {
                            None
                        }
                    })
                    .expect("child marker");
                let want = expected();
                assert_eq!(
                    marker,
                    format!(
                        "QLFS_STREAM_READY {phase} {} {}",
                        want.digest(),
                        want.size()
                    )
                );
                child.kill().unwrap();
                assert!(!child.wait().unwrap().success());
                let store = StreamingCas::open(&root).unwrap();
                assert_eq!(
                    store.verify(&want).is_ok(),
                    ["Published", "Durable"].contains(&phase)
                );
                assert_eq!(store.put_public(DATA).unwrap(), want);
                let mut got = Vec::new();
                store.copy_verified(&want, &mut got).unwrap();
                assert_eq!(got, DATA);
                drop(store);
                fs::remove_dir_all(root).unwrap();
            }
        }
    }
}
#[cfg(windows)]
pub(crate) use native_store::verify_published_identity;
#[cfg(windows)]
pub use native_store::{MaintenanceSession, StreamingCas};
#[cfg(test)]
mod tests {
    use super::*;
    struct BrokenReads {
        cursor: usize,
        interrupted: bool,
    }
    impl Read for BrokenReads {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            assert!(b.len() <= BUFFER_BYTES);
            if !self.interrupted {
                self.interrupted = true;
                return Err(ErrorKind::Interrupted.into());
            }
            if self.cursor == 3 {
                return Ok(0);
            }
            b[0] = b"abc"[self.cursor];
            self.cursor += 1;
            Ok(1)
        }
    }
    #[test]
    fn incremental_digest_exact_limit_and_interruption() {
        let mut out = Vec::new();
        let got = pump(
            BrokenReads {
                cursor: 0,
                interrupted: false,
            },
            &mut out,
            3,
        )
        .unwrap();
        assert_eq!(
            got,
            StreamBlob::from_parts(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                3
            )
            .unwrap()
        );
        assert_eq!(out, b"abc");
        assert_eq!(
            pump(&b""[..], io::sink(), 0).unwrap().digest(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut capped = Vec::new();
        assert!(pump(&b"too large"[..], &mut capped, 3).is_err());
        assert!(capped.len() <= 3);
        let mut fragmented_overflow = Vec::new();
        assert_eq!(
            pump(
                BrokenReads {
                    cursor: 0,
                    interrupted: true
                },
                &mut fragmented_overflow,
                2
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(fragmented_overflow, b"ab");
        assert!(StreamBlob::from_parts(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            MAX_BLOB_BYTES
        )
        .is_ok());
        assert!(StreamBlob::from_parts(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            MAX_BLOB_BYTES + 1
        )
        .is_err());
    }

    #[cfg(windows)]
    fn scratch() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("qlfs-stream-{}", super::super::uuid().unwrap()));
        std::fs::create_dir(&p).unwrap();
        p
    }
    #[cfg(windows)]
    struct ProbeReader {
        left: u64,
    }
    #[cfg(windows)]
    impl Read for ProbeReader {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            assert!(b.len() <= BUFFER_BYTES, "unbounded read request");
            let n = self.left.min(b.len() as u64) as usize;
            b[..n].fill(0xab);
            self.left -= n as u64;
            Ok(n)
        }
    }
    #[cfg(windows)]
    #[test]
    fn streaming_cas_large_object_deduplicates_and_rejects_corruption() {
        use std::fs;
        let root = scratch();
        let store = StreamingCas::open(&root).unwrap();
        let size = 5 * 1024 * 1024 + 17;
        let expected =
            StreamBlob::from_parts(&super::super::sha256(&vec![0xab; size as usize]), size)
                .unwrap();
        let first = store.put_public(ProbeReader { left: size }).unwrap();
        assert_eq!(first, expected);
        assert_eq!(
            store
                .put_verified_public(ProbeReader { left: size }, &expected)
                .unwrap(),
            expected
        );
        let namespace = root.join(".qlcas-v1");
        let object = namespace
            .join(&expected.digest()[..2])
            .join(format!("{}.blob", expected.digest()));
        assert_eq!(fs::metadata(&object).unwrap().len(), size);
        assert_eq!(fs::read_dir(object.parent().unwrap()).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&namespace).unwrap().count(), 1);
        store.verify(&expected).unwrap();
        let mut copied = Vec::new();
        assert_eq!(store.copy_verified(&expected, &mut copied).unwrap(), size);
        assert_eq!(copied.len(), size as usize);
        assert!(copied.iter().all(|b| *b == 0xab));
        // Alter the existing object's first byte; dedup must not replace it.
        let mut h = fs::OpenOptions::new().write(true).open(&object).unwrap();
        h.write_all(&[0]).unwrap();
        drop(h);
        let mut out = Vec::new();
        assert!(store.copy_verified(&expected, &mut out).is_err());
        assert!(out.is_empty());
        assert!(store.put_public(ProbeReader { left: size }).is_err());
        assert_eq!(fs::read(&object).unwrap()[0], 0);
        assert_eq!(fs::read_dir(&namespace).unwrap().count(), 1);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn failed_stream_and_wrong_descriptor_leave_no_published_object() {
        use std::fs;
        let root = scratch();
        let store = StreamingCas::open(&root).unwrap();
        let expected = StreamBlob::from_parts(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            3,
        )
        .unwrap();
        assert!(store.put_verified_public(&b"bad"[..], &expected).is_err());
        let faulty = (&b"partial"[..])
            .chain(io::repeat(0).take(0))
            .chain(ErrorReader);
        assert!(store.put_public(faulty).is_err());
        assert_eq!(fs::read_dir(root.join(".qlcas-v1")).unwrap().count(), 0);
        assert!(store.verify(&expected).is_err());
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(windows)]
    struct ErrorReader;
    #[cfg(windows)]
    impl Read for ErrorReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(Error::other("injected read failure"))
        }
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_public_streams_one_immutable_destination() {
        let root = scratch();
        let store = StreamingCas::open(&root).unwrap();
        let size = 2 * 1024 * 1024 + 9;
        let results = std::thread::scope(|s| {
            let a = s.spawn(|| store.put_public(ProbeReader { left: size }));
            let b = s.spawn(|| store.put_public(ProbeReader { left: size }));
            [a.join().unwrap(), b.join().unwrap()]
        });
        assert!(results.iter().any(|r| r.is_ok()), "{results:?}");
        for r in &results {
            if let Err(e) = r {
                assert!(
                    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::AlreadyExists),
                    "{e:?}"
                );
            }
        }
        let got = store.put_public(ProbeReader { left: size }).unwrap();
        for obj in results.into_iter().flatten() {
            assert_eq!(obj, got);
        }
        let shard = root.join(".qlcas-v1").join(&got.digest()[..2]);
        assert_eq!(std::fs::read_dir(shard).unwrap().count(), 1);
        assert_eq!(
            std::fs::read_dir(root.join(".qlcas-v1")).unwrap().count(),
            1
        );
        store.verify(&got).unwrap();
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[allow(unsafe_code)]
    #[test]
    fn shard_junction_cannot_receive_a_stream() {
        use std::{
            fs,
            os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
        };
        use windows_sys::Win32::{
            Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT},
            System::IO::DeviceIoControl,
        };
        let root = scratch();
        let store = StreamingCas::open(&root).unwrap();
        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        let hash = super::super::sha256(b"abc");
        let link = root.join(".qlcas-v1").join(&hash[..2]);
        fs::create_dir(&link).unwrap();
        let h = fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&link)
            .unwrap();
        let path: Vec<u16> = r"\??\"
            .encode_utf16()
            .chain(outside.as_os_str().encode_wide())
            .collect();
        let n = (path.len() * 2) as u16;
        let mut data = vec![3u16, 0xa000, 12 + n, 0, 0, n, n + 2, 0];
        data.extend(path);
        data.extend([0, 0]);
        let mut count = 0;
        // SAFETY: only a synthetic empty shard and sibling synthetic destination.
        assert_ne!(
            unsafe {
                DeviceIoControl(
                    h.as_raw_handle(),
                    0x900a4,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut count,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        drop(h);
        assert!(store.put_public(&b"abc"[..]).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        assert_eq!(fs::read_dir(root.join(".qlcas-v1")).unwrap().count(), 1);
        fs::remove_dir(&link).unwrap();
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "explicit dedicated synthetic large-volume benchmark"]
    fn large_stream_fixture() {
        use std::{fs, time::Instant};
        let root = std::path::PathBuf::from(std::env::var("QLFS_STREAM_LARGE_ROOT").unwrap());
        assert!(root
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("qlfs-stream-large-"));
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            0,
            "fixture must begin empty"
        );
        let size: u64 = std::env::var("QLFS_STREAM_LARGE_BYTES")
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=MAX_BLOB_BYTES).contains(&size));
        let store = StreamingCas::open(&root).unwrap();
        let start = Instant::now();
        let blob = store.put_public(ProbeReader { left: size }).unwrap();
        let ingest = start.elapsed();
        assert_eq!(blob.size(), size);
        struct Sink {
            count: u64,
        }
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                assert!(b.len() <= BUFFER_BYTES);
                assert!(b.iter().all(|x| *x == 0xab));
                self.count += b.len() as u64;
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let start = Instant::now();
        let mut sink = Sink { count: 0 };
        assert_eq!(store.copy_verified(&blob, &mut sink).unwrap(), size);
        assert_eq!(sink.count, size);
        println!("QLFS_STREAM_LARGE_OK bytes={size} digest={} ingest_ms={} verified_copy_ms={} buffer_bytes={BUFFER_BYTES}",blob.digest(),ingest.as_millis(),start.elapsed().as_millis());
        drop(store);
        // Only the known fixture object, shard and namespace; no recursive removal.
        let ns = root.join(".qlcas-v1");
        let shard = ns.join(&blob.digest()[..2]);
        fs::remove_file(shard.join(format!("{}.blob", blob.digest()))).unwrap();
        fs::remove_dir(shard).unwrap();
        fs::remove_dir(ns).unwrap();
    }
}
#[cfg(windows)]
#[path = "quarantine.rs"]
pub mod quarantine;
