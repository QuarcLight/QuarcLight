//! QLRI internal restore intent and QLRA acknowledgment receipt.
//! External authority is the caller-retained exact descriptor, not a checksum.
use super::{
    manifest::{digest_raw, eof, exact_read, exact_write, raw_blob},
    stream_cas::StreamBlob,
    tree::{TreeKind, MAX_PATH_BYTES, MAX_TREE_BYTES},
};
use sha2::{Digest, Sha256};
use std::io::{self, ErrorKind, Read, Write};

const INTENT_HEADER: usize = 134;
const CHECKSUM: usize = 32;
pub const MIN_INTENT_BYTES: u64 = (INTENT_HEADER + 1 + CHECKSUM) as u64;
pub const MAX_INTENT_BYTES: u64 = (INTENT_HEADER + MAX_PATH_BYTES + CHECKSUM) as u64;
pub const RECEIPT_BYTES: u64 = 116;
fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid QLRI/QLRA v1 record")
}
fn utf(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| invalid())
}
fn uuid(id: &str) -> io::Result<()> {
    crate::profile::validate_id(id).map_err(|_| invalid())
}
fn blob_size(blob: &StreamBlob, min: u64, max: u64) -> io::Result<()> {
    if !(min..=max).contains(&blob.size()) {
        return Err(invalid());
    }
    Ok(())
}
fn describe(bytes: &[u8]) -> io::Result<StreamBlob> {
    StreamBlob::from_parts(&format!("{:x}", Sha256::digest(bytes)), bytes.len() as u64)
}
fn finish(mut body: Vec<u8>, mut out: impl Write) -> io::Result<StreamBlob> {
    let hash = Sha256::digest(&body);
    body.extend_from_slice(&hash);
    let anchor = describe(&body)?;
    exact_write(&mut out, &body)?;
    Ok(anchor)
}
fn check_record(
    mut body: Vec<u8>,
    mut source: impl Read,
    expected: Option<&StreamBlob>,
) -> io::Result<()> {
    let mut checksum = [0u8; CHECKSUM];
    exact_read(&mut source, &mut checksum)?;
    let hash: [u8; 32] = Sha256::digest(&body).into();
    if checksum != hash {
        return Err(invalid());
    }
    eof(&mut source)?;
    body.extend_from_slice(&checksum);
    if let Some(expected) = expected {
        if describe(&body)? != *expected {
            return Err(invalid());
        }
    }
    Ok(())
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootBinding {
    id: String,
    key: [u32; 3],
}
impl RootBinding {
    /// A logical UUID and Windows volume/file identity; not an authenticated token.
    pub fn new(id: &str, key: [u32; 3]) -> io::Result<Self> {
        uuid(id)?;
        Ok(Self {
            id: id.to_owned(),
            key,
        })
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn key(&self) -> [u32; 3] {
        self.key
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    operation: String,
    root: RootBinding,
    leaf: String,
    kind: TreeKind,
    tree: StreamBlob,
}
impl Intent {
    pub fn new(
        operation: &str,
        root: RootBinding,
        leaf: &str,
        kind: TreeKind,
        tree: StreamBlob,
    ) -> io::Result<Self> {
        uuid(operation)?;
        crate::safe_io::storage_leaf(leaf).map_err(|_| invalid())?;
        if leaf.len() > MAX_PATH_BYTES || leaf.to_ascii_lowercase().starts_with(".ql") {
            return Err(invalid());
        }
        blob_size(&tree, 52, MAX_TREE_BYTES)?;
        Ok(Self {
            operation: operation.to_owned(),
            root,
            leaf: leaf.to_owned(),
            kind,
            tree,
        })
    }
    pub fn operation(&self) -> &str {
        &self.operation
    }
    pub fn root(&self) -> &RootBinding {
        &self.root
    }
    pub fn leaf(&self) -> &str {
        &self.leaf
    }
    pub fn kind(&self) -> TreeKind {
        self.kind
    }
    pub fn tree(&self) -> &StreamBlob {
        &self.tree
    }
    pub fn encode(&self, out: impl Write) -> io::Result<StreamBlob> {
        let kind = match self.kind {
            TreeKind::World => 1,
            TreeKind::Pack => 2,
        };
        let mut body = Vec::with_capacity(INTENT_HEADER + self.leaf.len() + CHECKSUM);
        body.extend_from_slice(&[b'Q', b'L', b'R', b'I', 1, kind, 0, 0]);
        body.extend_from_slice(self.operation.as_bytes());
        body.extend_from_slice(self.root.id.as_bytes());
        for word in self.root.key {
            body.extend_from_slice(&word.to_be_bytes());
        }
        body.extend_from_slice(&digest_raw(&self.tree)?);
        body.extend_from_slice(&self.tree.size().to_be_bytes());
        body.extend_from_slice(&(self.leaf.len() as u16).to_be_bytes());
        body.extend_from_slice(self.leaf.as_bytes());
        finish(body, out)
    }
    pub fn decode_checked(source: impl Read) -> io::Result<Self> {
        Self::decode(source, None)
    }
    pub fn decode_trusted(source: impl Read, expected: &StreamBlob) -> io::Result<Self> {
        blob_size(expected, MIN_INTENT_BYTES, MAX_INTENT_BYTES)?;
        Self::decode(source, Some(expected))
    }
    fn decode(mut source: impl Read, expected: Option<&StreamBlob>) -> io::Result<Self> {
        let mut header = [0u8; INTENT_HEADER];
        exact_read(&mut source, &mut header)?;
        if &header[..5] != b"QLRI\x01" || header[6] != 0 || header[7] != 0 {
            return Err(invalid());
        }
        let kind = match header[5] {
            1 => TreeKind::World,
            2 => TreeKind::Pack,
            _ => return Err(invalid()),
        };
        let operation = utf(&header[8..44])?;
        let root_id = utf(&header[44..80])?;
        let mut key = [0u32; 3];
        for (word, raw) in key.iter_mut().zip(header[80..92].chunks_exact(4)) {
            *word = u32::from_be_bytes(raw.try_into().map_err(|_| invalid())?);
        }
        let tree = raw_blob(
            header[92..124].try_into().map_err(|_| invalid())?,
            u64::from_be_bytes(header[124..132].try_into().map_err(|_| invalid())?),
        )?;
        let count = u16::from_be_bytes([header[132], header[133]]) as usize;
        if count == 0 || count > MAX_PATH_BYTES {
            return Err(invalid());
        }
        if expected.is_some_and(|e| e.size() != (INTENT_HEADER + count + CHECKSUM) as u64) {
            return Err(invalid());
        }
        let mut body = header.to_vec();
        body.resize(INTENT_HEADER + count, 0);
        exact_read(&mut source, &mut body[INTENT_HEADER..])?;
        let result = Self::new(
            operation,
            RootBinding::new(root_id, key)?,
            utf(&body[INTENT_HEADER..])?,
            kind,
            tree,
        )?;
        check_record(body, source, expected)?;
        Ok(result)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    operation: String,
    intent: StreamBlob,
}
impl Receipt {
    fn from_intent(intent: &Intent, expected: &StreamBlob) -> io::Result<Self> {
        if intent.encode(io::sink())? != *expected {
            return Err(invalid());
        }
        Ok(Self {
            operation: intent.operation.clone(),
            intent: expected.clone(),
        })
    }
    pub fn encode(&self, out: impl Write) -> io::Result<StreamBlob> {
        let mut body = b"QLRA\x01\x00\x00\x00".to_vec();
        body.extend_from_slice(self.operation.as_bytes());
        body.extend_from_slice(&digest_raw(&self.intent)?);
        body.extend_from_slice(&self.intent.size().to_be_bytes());
        finish(body, out)
    }
    /// Both anchors are independently supplied, and the receipt is bound to the exact pending intent.
    pub fn decode_trusted(
        mut source: impl Read,
        expected: &StreamBlob,
        intent: &Intent,
        pending: &StreamBlob,
    ) -> io::Result<Self> {
        if expected.size() != RECEIPT_BYTES {
            return Err(invalid());
        }
        let mut h = [0u8; 84];
        exact_read(&mut source, &mut h)?;
        if &h[..8] != b"QLRA\x01\x00\x00\x00" {
            return Err(invalid());
        }
        let canonical = Self::from_intent(intent, pending)?;
        if utf(&h[8..44])? != canonical.operation
            || raw_blob(
                h[44..76].try_into().map_err(|_| invalid())?,
                u64::from_be_bytes(h[76..84].try_into().map_err(|_| invalid())?),
            )? != canonical.intent
        {
            return Err(invalid());
        }
        check_record(h.to_vec(), source, Some(expected))?;
        Ok(canonical)
    }
}

#[cfg(windows)]
mod lifecycle {
    use super::*;
    use crate::{
        qlfs::{
            storage,
            stream_cas::StreamingCas,
            tree::{recover_tree, RecoveryOutcome},
            OperationId,
        },
        safe_io,
    };
    use std::{fs::File, path::Path};
    impl RootBinding {
        /// The caller chooses a trusted local NTFS directory. The physical key
        /// detects substitution; it is not a hardware-backed trust anchor.
        pub fn selected(root: &Path, id: &str) -> io::Result<Self> {
            let pins = safe_io::pin(root)?;
            crate::qlfs::private_world::reject_private_ancestry(&pins)?;
            Self::new(
                id,
                safe_io::directory_key(pins.last().ok_or_else(invalid)?)?,
            )
        }
    }
    /// Fresh explicitly protected journal directory, not a caller's world.
    /// Subsequent access requires a trusted selection of this journal root.
    pub fn create_journal(path: &Path) -> io::Result<()> {
        let _parent_pins = crate::qlfs::private_world::pin_public_parent(path)?;
        safe_io::private_dir(path)?;
        Ok(())
    }
    fn name(operation: &str, suffix: &str) -> io::Result<String> {
        uuid(operation)?;
        Ok(format!("{operation}.{suffix}"))
    }
    fn read_optional(parent: &File, name: &str, cap: u64) -> io::Result<Option<Vec<u8>>> {
        match safe_io::reader_at(parent, name) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(cap + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > cap {
                    return Err(invalid());
                }
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn install_exact(
        root: &Path,
        parent: &File,
        leaf: &str,
        bytes: &[u8],
        cap: u64,
    ) -> io::Result<()> {
        install_with(parent, leaf, bytes, cap, || {
            let op = OperationId(crate::platform::uuid()?);
            storage::install(root, leaf, bytes, &op, |_| Ok(()))
        })
    }
    fn install_with(
        parent: &File,
        leaf: &str,
        bytes: &[u8],
        cap: u64,
        publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(existing) = read_optional(parent, leaf, cap)? {
            if existing != bytes {
                return Err(invalid());
            }
            return Ok(());
        }
        match publish() {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if read_optional(parent, leaf, cap)?.as_deref() != Some(bytes) {
            return Err(invalid());
        }
        Ok(())
    }
    /// Persist exactly the independently retained pending intent, never replace
    /// a conflicting operation record. Caller retains full intent and anchor
    /// outside rollback domain before invoking this operation.
    pub fn persist_pending(
        journal: &Path,
        intent: &Intent,
        expected: &StreamBlob,
    ) -> io::Result<()> {
        let mut bytes = Vec::new();
        if intent.encode(&mut bytes)? != *expected {
            return Err(invalid());
        }
        let pins = safe_io::pin(journal)?;
        crate::qlfs::private_world::reject_private_ancestry(&pins)?;
        let parent = pins.last().ok_or_else(invalid)?;
        install_exact(
            journal,
            parent,
            &name(intent.operation(), "qlri")?,
            &bytes,
            MAX_INTENT_BYTES,
        )
    }
    /// The caller's external authoritative state, not inferred from local names.
    /// Retain acknowledged state before treating a verified result as a live world.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum TrustedState {
        Pending(StreamBlob),
        Acknowledged {
            pending: StreamBlob,
            receipt: StreamBlob,
        },
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SessionOutcome {
        /// Verified visible result. Retain the exact receipt independently before ack.
        Verified {
            receipt: StreamBlob,
            recovery: RecoveryOutcome,
        },
        /// Local matching receipt exists but is NOT externally acknowledged.
        /// Stop and reconcile intent with the caller; never replay automatically.
        ReceiptNeedsIndependentAck(StreamBlob),
        Acknowledged,
    }
    #[derive(Clone, Copy)]
    pub struct RestoreSession<'a> {
        pub journal: &'a Path,
        pub destination: &'a Path,
        pub root_id: &'a str,
        pub operation: &'a str,
        pub state: &'a TrustedState,
    }
    fn disjoint(left: &[File], right: &[File]) -> io::Result<()> {
        let l = safe_io::directory_key(left.last().ok_or_else(invalid)?)?;
        let r = safe_io::directory_key(right.last().ok_or_else(invalid)?)?;
        for h in left {
            if safe_io::directory_key(h)? == r {
                return Err(invalid());
            }
        }
        for h in right {
            if safe_io::directory_key(h)? == l {
                return Err(invalid());
            }
        }
        Ok(())
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ResumePhase {
        TreeVerified,
        ReceiptSaved,
    }
    impl RestoreSession<'_> {
        /// Caller serializes authoritative state transitions. An old external
        /// pending anchor is not authority once it has been acknowledged.
        pub fn resume(
            &self,
            store: &StreamingCas,
            source: impl Read,
        ) -> io::Result<SessionOutcome> {
            self.resume_with(store, source, |_| Ok(()))
        }
        fn resume_with(
            &self,
            store: &StreamingCas,
            source: impl Read,
            mut hook: impl FnMut(ResumePhase) -> io::Result<()>,
        ) -> io::Result<SessionOutcome> {
            uuid(self.operation)?;
            uuid(self.root_id)?;
            let journal = safe_io::pin(self.journal)?;
            let dest = safe_io::pin(self.destination)?;
            crate::qlfs::private_world::reject_private_ancestry(&journal)?;
            crate::qlfs::private_world::reject_private_ancestry(&dest)?;
            disjoint(&journal, &dest)?;
            let parent = journal.last().ok_or_else(invalid)?;
            let target = dest.last().ok_or_else(invalid)?;
            let pending = match self.state {
                TrustedState::Pending(p) | TrustedState::Acknowledged { pending: p, .. } => p,
            };
            let bytes = read_optional(parent, &name(self.operation, "qlri")?, MAX_INTENT_BYTES)?
                .ok_or_else(invalid)?;
            let intent = Intent::decode_trusted(&bytes[..], pending)?;
            if intent.operation() != self.operation
                || intent.root()
                    != &RootBinding::new(self.root_id, safe_io::directory_key(target)?)?
            {
                return Err(invalid());
            }
            let ack_leaf = name(self.operation, "qlra")?;
            let existing = read_optional(parent, &ack_leaf, RECEIPT_BYTES)?;
            match self.state {
                TrustedState::Acknowledged { receipt, .. } => {
                    let bytes = existing.ok_or_else(invalid)?;
                    Receipt::decode_trusted(&bytes[..], receipt, &intent, pending)?;
                    Ok(SessionOutcome::Acknowledged)
                }
                TrustedState::Pending(_) => {
                    let rec = Receipt::from_intent(&intent, pending)?;
                    let mut bytes = Vec::new();
                    let receipt = rec.encode(&mut bytes)?;
                    if let Some(local) = existing {
                        if local != bytes {
                            return Err(invalid());
                        }
                        return Ok(SessionOutcome::ReceiptNeedsIndependentAck(receipt));
                    }
                    let recovery = recover_tree(
                        store,
                        source,
                        intent.tree(),
                        intent.kind(),
                        self.destination,
                        intent.leaf(),
                    )
                    .map_err(io::Error::other)?;
                    hook(ResumePhase::TreeVerified)?;
                    install_exact(self.journal, parent, &ack_leaf, &bytes, RECEIPT_BYTES)?;
                    hook(ResumePhase::ReceiptSaved)?;
                    Ok(SessionOutcome::Verified { receipt, recovery })
                }
            }
        }
    }
    #[test]
    fn immutable_records_and_errors_do_not_authorize_replay() {
        use std::fs;
        let base =
            std::env::temp_dir().join(format!("qlri-record-{}", crate::platform::uuid().unwrap()));
        fs::create_dir(&base).unwrap();
        let journal = base.join("journal");
        create_journal(&journal).unwrap();
        assert!(create_journal(&journal).is_err());
        let pins = safe_io::pin(&journal).unwrap();
        let parent = pins.last().unwrap();
        assert!(read_optional(parent, "missing", 3).unwrap().is_none());
        fs::write(journal.join("exact"), b"abc").unwrap();
        assert_eq!(read_optional(parent, "exact", 3).unwrap().unwrap(), b"abc");
        assert!(read_optional(parent, "exact", 2).is_err());
        fs::create_dir(journal.join("directory")).unwrap();
        assert!(read_optional(parent, "directory", 3).is_err());
        install_exact(&journal, parent, "new", b"abc", 3).unwrap();
        assert_eq!(fs::read(journal.join("new")).unwrap(), b"abc");
        install_exact(&journal, parent, "new", b"abc", 3).unwrap();
        assert!(install_exact(&journal, parent, "new", b"bad", 3).is_err());
        assert_eq!(fs::read(journal.join("new")).unwrap(), b"abc");
        // Deterministic competing publisher. Only AlreadyExists plus exact
        // readback may be reconciled; a permission/I/O error is not success.
        install_with(parent, "race-ok", b"abc", 3, || {
            fs::write(journal.join("race-ok"), b"abc")?;
            Err(ErrorKind::AlreadyExists.into())
        })
        .unwrap();
        assert!(install_with(parent, "race-bad", b"abc", 3, || {
            fs::write(journal.join("race-bad"), b"bad")?;
            Err(ErrorKind::AlreadyExists.into())
        })
        .is_err());
        assert_eq!(fs::read(journal.join("race-bad")).unwrap(), b"bad");
        let denied = install_with(parent, "ambiguous", b"abc", 3, || {
            fs::write(journal.join("ambiguous"), b"abc")?;
            Err(ErrorKind::PermissionDenied.into())
        })
        .unwrap_err();
        assert_eq!(denied.kind(), ErrorKind::PermissionDenied);
        assert!(install_with(parent, "missing-success", b"abc", 3, || Ok(())).is_err());
        assert!(disjoint(&pins, &pins).is_err());
        let child = safe_io::pin(&journal.join("directory")).unwrap();
        assert!(disjoint(&pins, &child).is_err());
        assert!(disjoint(&child, &pins).is_err());
        drop(child);
        drop(pins);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    #[ignore = "isolated synthetic Windows guest only"]
    fn intent_powercut_fixture() {
        use crate::qlfs::{
            chunk_engine::{put_chunked_public, ChunkPolicy},
            manifest::ChunkManifest,
            tree::{TreeDescriptor, TreeEntry},
        };
        use std::{env, fs, path::PathBuf};
        let lab = PathBuf::from(env::var("QLRI_LAB_ROOT").unwrap());
        let phase = env::var("QLRI_PHASE").unwrap();
        let mode = env::var("QLRI_MODE").unwrap();
        assert!(matches!(phase.as_str(), "Pending" | "Tree" | "Receipt"));
        assert_eq!(
            lab.file_name().unwrap().to_str().unwrap(),
            format!("qlri-powercut-{phase}")
        );
        let journal = lab.join("journal");
        let dest = lab.join("destination");
        let cas = lab.join("cas");
        if mode == "write" {
            create_journal(&journal).unwrap();
            fs::create_dir(&dest).unwrap();
            fs::create_dir(&cas).unwrap();
        }
        let store = StreamingCas::open(&cas).unwrap();
        let files = [
            ("level.dat", &b"QLTR fixture level"[..]),
            ("region/r.0.0.mca", &b"QLTR fixture region"[..]),
        ];
        let mut entries = Vec::new();
        for (path, data) in files {
            // Canonical descriptors reconstructed independently of guest storage on verification.
            let mut chunks = Vec::new();
            let summary = super::super::chunk_engine::chunk_stream(
                data,
                ChunkPolicy::FixedV1,
                data.len() as u64,
                |chunk, _| {
                    chunks.push(chunk.clone());
                    Ok(())
                },
            )
            .unwrap();
            let manifest = ChunkManifest::new(summary.clone(), chunks).unwrap();
            let mut serialized = Vec::new();
            let manifest_anchor = manifest.encode(&mut serialized).unwrap();
            if mode == "write" {
                let object =
                    put_chunked_public(&store, data, ChunkPolicy::FixedV1, data.len() as u64)
                        .unwrap();
                assert_eq!(object.summary(), &summary);
                store
                    .put_verified_public(&serialized[..], &manifest_anchor)
                    .unwrap();
            }
            entries.push(TreeEntry {
                path: path.to_owned(),
                file: summary.whole,
                manifest: manifest_anchor,
            });
        }
        let mut raw = Vec::new();
        let tree = TreeDescriptor::new(TreeKind::World, entries).unwrap();
        let tree_anchor = tree.encode(&mut raw).unwrap();
        assert_eq!(
            tree_anchor.digest(),
            "1abab7ec5580db4968253218eacbd67d8a378b68c784e64fecd6cfee4ff49509"
        );
        assert_eq!(tree_anchor.size(), 233);
        let op = "11111111-1111-4111-8111-111111111111";
        let root_id = "22222222-2222-4222-8222-222222222222";
        let binding = RootBinding::selected(&dest, root_id).unwrap();
        let [a, b, c] = binding.key();
        let intent = Intent::new(op, binding, "restored", TreeKind::World, tree_anchor).unwrap();
        let pending = intent.encode(io::sink()).unwrap();
        let receipt = Receipt::from_intent(&intent, &pending)
            .unwrap()
            .encode(io::sink())
            .unwrap();
        let state = TrustedState::Pending(pending.clone());
        let session = RestoreSession {
            journal: &journal,
            destination: &dest,
            root_id,
            operation: op,
            state: &state,
        };
        let at_marker = || {
            println!(
                "QLRI_READY {phase} {a} {b} {c} {} {} {} {}",
                pending.digest(),
                pending.size(),
                receipt.digest(),
                receipt.size()
            );
            io::stdout().flush().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(180));
            panic!("expected VM reset")
        };
        if mode == "write" {
            persist_pending(&journal, &intent, &pending).unwrap();
            if phase == "Pending" {
                at_marker();
            }
            session
                .resume_with(&store, &raw[..], |point| {
                    if (phase == "Tree" && point == ResumePhase::TreeVerified)
                        || (phase == "Receipt" && point == ResumePhase::ReceiptSaved)
                    {
                        at_marker();
                    }
                    Ok(())
                })
                .unwrap();
            panic!("missed reset boundary");
        }
        assert_eq!(mode, "verify");
        assert_eq!(env::var("QLRI_KEY").unwrap(), format!("{a},{b},{c}"));
        assert_eq!(env::var("QLRI_PENDING").unwrap(), pending.digest());
        assert_eq!(env::var("QLRI_RECEIPT").unwrap(), receipt.digest());
        // The harness retained the complete independent pending intent, and may restore ONLY that exact record if the local namespace lost it.
        persist_pending(&journal, &intent, &pending).unwrap();
        let restored = dest.join("restored");
        let was_visible = restored.try_exists().unwrap();
        if phase == "Receipt" {
            // The observer retained the exact acknowledged receipt anchor. Missing local receipt -> fail closed. No replay even if target vanished.
            let ack_path = journal.join(format!("{op}.qlra"));
            let ack_visible = ack_path.try_exists().unwrap();
            let acked = TrustedState::Acknowledged { pending, receipt };
            let ack_session = RestoreSession {
                state: &acked,
                ..session
            };
            let outcome = ack_session.resume(&store, &raw[..]);
            if ack_visible {
                assert_eq!(outcome.unwrap(), SessionOutcome::Acknowledged);
            } else {
                assert!(outcome.is_err());
            }
            assert_eq!(restored.try_exists().unwrap(), was_visible);
            println!(
                "QLRI_RECOVERED {phase} ack_visible={ack_visible} target_visible={was_visible}"
            );
        } else {
            let outcome = session.resume(&store, &raw[..]).unwrap();
            assert!(matches!(outcome, SessionOutcome::Verified { .. }));
            for (path, bytes) in files {
                assert_eq!(fs::read(restored.join(path)).unwrap(), bytes);
            }
            println!("QLRI_RECOVERED {phase} {outcome:?}");
        }
    }
}
#[cfg(windows)]
pub use lifecycle::{
    create_journal, persist_pending, RestoreSession, SessionOutcome, TrustedState,
};
#[cfg(test)]
mod tests {
    use super::*;
    use crate::qlfs::{stream_cas::StreamBlob, tree::TreeKind};
    const OP: &str = "11111111-1111-4111-8111-111111111111";
    const ROOT: &str = "22222222-2222-4222-8222-222222222222";
    fn sample() -> Intent {
        Intent::new(
            OP,
            RootBinding::new(ROOT, [1, 2, 3]).unwrap(),
            "World_1",
            TreeKind::World,
            StreamBlob::from_parts(&"ab".repeat(32), 52).unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn canonical_records_are_strict_and_bound_to_external_anchor() {
        let pending = sample();
        assert_eq!(pending.root().key(), [1, 2, 3]);
        let mut bytes = Vec::new();
        let expected = pending.encode(&mut bytes).unwrap();
        assert_eq!(&bytes[..8], b"QLRI\x01\x01\x00\x00");
        assert_eq!(
            expected.digest(),
            "da68ef151fd1ba0ad2155c56abfabc869f11e6ebcd0f28c7e7e3a7bb23bf4a4b"
        );
        assert_eq!(expected.size(), 173);
        assert_eq!(
            Intent::decode_trusted(&bytes[..], &expected).unwrap(),
            pending
        );
        for end in 0..bytes.len() {
            assert!(Intent::decode_checked(&bytes[..end]).is_err());
        }
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(Intent::decode_checked(&extended[..]).is_err());
        let mut altered = bytes.clone();
        altered[8] ^= 1;
        assert!(Intent::decode_trusted(&altered[..], &expected).is_err());
        let ack = Receipt::from_intent(&pending, &expected).unwrap();
        let mut receipt = Vec::new();
        let anchor = ack.encode(&mut receipt).unwrap();
        assert_eq!(&receipt[..8], b"QLRA\x01\x00\x00\x00");
        assert_eq!(
            anchor.digest(),
            "98bb8a92afe9989bc960e6a0987ebee736afe42fe18740fd7c8b2b5f86ab6053"
        );
        assert_eq!(anchor.size(), 116);
        assert_eq!(
            Receipt::decode_trusted(&receipt[..], &anchor, &pending, &expected).unwrap(),
            ack
        );
        assert!(Receipt::decode_trusted(&receipt[..], &expected, &pending, &expected).is_err());
        let wrong = StreamBlob::from_parts(&"ff".repeat(32), expected.size()).unwrap();
        assert!(Receipt::decode_trusted(&receipt[..], &anchor, &pending, &wrong).is_err());
    }
}

#[cfg(all(test, windows))]
mod lifecycle_tests {
    use super::*;
    use crate::qlfs::{
        stream_cas::StreamingCas,
        tree::{TreeDescriptor, TreeKind},
    };
    use std::fs;
    #[test]
    fn trusted_lifecycle_never_replays_acknowledged_or_conflicting_output() {
        let lab =
            std::env::temp_dir().join(format!("qlri-test-{}", crate::platform::uuid().unwrap()));
        fs::create_dir(&lab).unwrap();
        let journal = lab.join("journal");
        let target = lab.join("target");
        let cas = lab.join("cas");
        fs::create_dir(&target).unwrap();
        fs::create_dir(&cas).unwrap();
        create_journal(&journal).unwrap();
        let store = StreamingCas::open(&cas).unwrap();
        let mut raw = Vec::new();
        let anchor = TreeDescriptor::new(TreeKind::World, vec![])
            .unwrap()
            .encode(&mut raw)
            .unwrap();
        let root = RootBinding::selected(&target, "22222222-2222-4222-8222-222222222222").unwrap();
        let op = "11111111-1111-4111-8111-111111111111";
        let intent = Intent::new(op, root.clone(), "world", TreeKind::World, anchor).unwrap();
        let pending = intent.encode(io::sink()).unwrap();
        let state = TrustedState::Pending(pending.clone());
        let session = RestoreSession {
            journal: &journal,
            destination: &target,
            root_id: root.id(),
            operation: op,
            state: &state,
        };
        assert!(session.resume(&store, &raw[..]).is_err());
        assert!(!target.join("world").exists());
        persist_pending(&journal, &intent, &pending).unwrap();
        persist_pending(&journal, &intent, &pending).unwrap();
        let wrong = RestoreSession {
            root_id: "33333333-3333-4333-8333-333333333333",
            ..session
        };
        assert!(wrong.resume(&store, &raw[..]).is_err());
        assert!(!target.join("world").exists());
        let foreign = lab.join("foreign");
        fs::create_dir(&foreign).unwrap();
        let wrong_physical = RestoreSession {
            destination: &foreign,
            ..session
        };
        assert!(wrong_physical.resume(&store, &raw[..]).is_err());
        assert!(!foreign.join("world").exists());
        let other_intent = Intent::new(
            op,
            root.clone(),
            "different",
            TreeKind::World,
            intent.tree().clone(),
        )
        .unwrap();
        let other = other_intent.encode(io::sink()).unwrap();
        assert!(persist_pending(&journal, &other_intent, &other).is_err());
        assert!(persist_pending(&journal, &intent, &other).is_err());
        let other_state = TrustedState::Pending(other);
        assert!(RestoreSession {
            state: &other_state,
            ..session
        }
        .resume(&store, &raw[..])
        .is_err());
        fs::create_dir(target.join("world")).unwrap();
        fs::write(target.join("world").join("user"), b"preserve").unwrap();
        assert!(session.resume(&store, &raw[..]).is_err());
        assert_eq!(
            fs::read(target.join("world").join("user")).unwrap(),
            b"preserve"
        );
        fs::remove_file(target.join("world").join("user")).unwrap();
        fs::remove_dir(target.join("world")).unwrap();
        let outcome = session.resume(&store, &raw[..]).unwrap();
        let receipt = match outcome {
            SessionOutcome::Verified { receipt, .. } => receipt,
            _ => panic!("not verified"),
        };
        assert!(target.join("world").is_dir());
        fs::remove_dir(target.join("world")).unwrap();
        assert!(matches!(
            session.resume(&store, &raw[..]).unwrap(),
            SessionOutcome::ReceiptNeedsIndependentAck(_)
        ));
        assert!(!target.join("world").exists());
        let acked = TrustedState::Acknowledged { pending, receipt };
        let session = RestoreSession {
            state: &acked,
            ..session
        };
        assert_eq!(
            session.resume(&store, &raw[..]).unwrap(),
            SessionOutcome::Acknowledged
        );
        assert!(!target.join("world").exists());
        fs::remove_file(journal.join(format!("{op}.qlra"))).unwrap();
        assert!(session.resume(&store, &raw[..]).is_err());
        assert!(!target.join("world").exists());
        drop(store);
        fs::remove_dir_all(lab).unwrap();
    }
}
#[cfg(test)]
mod record_boundary_tests {
    use super::*;
    const OP: &str = "11111111-1111-4111-8111-111111111111";
    const ROOT: &str = "22222222-2222-4222-8222-222222222222";
    fn make(leaf: &str, size: u64, kind: TreeKind) -> io::Result<Intent> {
        Intent::new(
            OP,
            RootBinding::new(ROOT, [1, 2, 3])?,
            leaf,
            kind,
            StreamBlob::from_parts(&"ab".repeat(32), size)?,
        )
    }
    fn reseal(raw: &mut [u8]) -> StreamBlob {
        let n = raw.len() - 32;
        let h = Sha256::digest(&raw[..n]);
        raw[n..].copy_from_slice(&h);
        describe(raw).unwrap()
    }
    #[test]
    fn strict_ranges_and_resealed_invalid_fields() {
        for name in [
            "",
            "..",
            ".qlcas-v1",
            ".QLTREE-stage",
            "a/b",
            "x:ads",
            "NUL.txt",
            "tail.",
            "я",
        ] {
            assert!(make(name, 52, TreeKind::World).is_err(), "{name}");
        }
        assert!(make(&"x".repeat(MAX_PATH_BYTES + 1), 52, TreeKind::World).is_err());
        assert!(make("x", 51, TreeKind::World).is_err());
        assert!(make("x", MAX_TREE_BYTES + 1, TreeKind::World).is_err());
        assert!(RootBinding::new("bad", [1, 2, 3]).is_err());
        let max = make(&"x".repeat(MAX_PATH_BYTES), MAX_TREE_BYTES, TreeKind::Pack).unwrap();
        let mut all = Vec::new();
        let max_anchor = max.encode(&mut all).unwrap();
        assert_eq!(max_anchor.size(), MAX_INTENT_BYTES);
        assert_eq!(Intent::decode_checked(&all[..]).unwrap(), max);
        let min = make("x", 52, TreeKind::World).unwrap();
        let mut bytes = Vec::new();
        let anchor = min.encode(&mut bytes).unwrap();
        assert_eq!(anchor.size(), MIN_INTENT_BYTES);
        for at in [0, 4, 5, 6, 7, 8, 44, 132, 133, 134] {
            let mut bad = bytes.clone();
            bad[at] = 255;
            reseal(&mut bad);
            assert!(Intent::decode_checked(&bad[..]).is_err(), "index {at}");
        }
        // Oversize/zero length must be rejected before reading payload bytes.
        for declared in [0u16, (MAX_PATH_BYTES + 1) as u16] {
            let mut h = bytes[..INTENT_HEADER].to_vec();
            h[132..134].copy_from_slice(&declared.to_be_bytes());
            let mut cursor = io::Cursor::new(&h);
            let err = Intent::decode_checked(&mut cursor).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert_eq!(cursor.position(), INTENT_HEADER as u64);
        }
        let mut different = bytes.clone();
        different[83] ^= 1;
        reseal(&mut different);
        assert!(Intent::decode_checked(&different[..]).is_ok());
        assert!(Intent::decode_trusted(&different[..], &anchor).is_err());
        for n in [
            MIN_INTENT_BYTES - 1,
            MAX_INTENT_BYTES + 1,
            anchor.size() + 1,
        ] {
            let wrong = StreamBlob::from_parts(anchor.digest(), n).unwrap();
            assert!(Intent::decode_trusted(&bytes[..], &wrong).is_err());
        }
        let rec = Receipt::from_intent(&min, &anchor).unwrap();
        let mut ack = Vec::new();
        let ack_anchor = rec.encode(&mut ack).unwrap();
        for end in 0..ack.len() {
            assert!(Receipt::decode_trusted(&ack[..end], &ack_anchor, &min, &anchor).is_err());
        }
        for at in [0, 4, 5, 6, 7, 8, 44, 83] {
            let mut bad = ack.clone();
            bad[at] ^= 1;
            let changed = reseal(&mut bad);
            assert!(
                Receipt::decode_trusted(&bad[..], &changed, &min, &anchor).is_err(),
                "receipt {at}"
            );
        }
        let mut extra = ack.clone();
        extra.push(0);
        assert!(Receipt::decode_trusted(&extra[..], &ack_anchor, &min, &anchor).is_err());
    }
}
