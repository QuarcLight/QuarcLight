//! Canonical QLSP v1 public-world snapshot metadata. Not an archive.
use super::{
    manifest::{digest_raw, eof, exact_read, exact_write, raw_blob},
    stream_cas::StreamBlob,
    tree::MAX_TREE_BYTES,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::{self, ErrorKind, Read, Write},
};
pub const SNAPSHOT_BYTES: usize = 200;
const BODY: usize = 168;
pub const MAX_GENERATIONS: u64 = 100_000;
fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid QLSP v1 snapshot")
}
fn uuid(s: &str) -> io::Result<()> {
    crate::profile::validate_id(s).map_err(|_| invalid())
}
fn utf(b: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(b).map_err(|_| invalid())
}
fn record_size(d: &StreamBlob) -> io::Result<()> {
    if d.size() != SNAPSHOT_BYTES as u64 {
        return Err(invalid());
    }
    Ok(())
}
fn describe(bytes: &[u8; SNAPSHOT_BYTES]) -> io::Result<StreamBlob> {
    StreamBlob::from_parts(
        &format!("{:x}", Sha256::digest(bytes)),
        SNAPSHOT_BYTES as u64,
    )
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    world: String,
    id: String,
    generation: u64,
    tree: StreamBlob,
    parent: Option<StreamBlob>,
}
impl Snapshot {
    fn new(
        world: &str,
        id: &str,
        generation: u64,
        tree: StreamBlob,
        parent: Option<StreamBlob>,
    ) -> io::Result<Self> {
        uuid(world)?;
        uuid(id)?;
        if !(1..=MAX_GENERATIONS).contains(&generation)
            || !(52..=MAX_TREE_BYTES).contains(&tree.size())
            || (generation == 1) != parent.is_none()
        {
            return Err(invalid());
        }
        if let Some(ref p) = parent {
            record_size(p)?;
        }
        Ok(Self {
            world: world.to_owned(),
            id: id.to_owned(),
            generation,
            tree,
            parent,
        })
    }
    pub fn genesis(world: &str, id: &str, tree: StreamBlob) -> io::Result<Self> {
        Self::new(world, id, 1, tree, None)
    }
    /// The parent descriptor must match the supplied parent record. Historical
    /// uniqueness and ancestry are checked separately with verify_chain.
    pub fn child(
        parent: &Self,
        expected_parent: &StreamBlob,
        id: &str,
        tree: StreamBlob,
    ) -> io::Result<Self> {
        if id == parent.id || parent.encode(io::sink())? != *expected_parent {
            return Err(invalid());
        }
        let generation = parent.generation.checked_add(1).ok_or_else(invalid)?;
        Self::new(
            &parent.world,
            id,
            generation,
            tree,
            Some(expected_parent.clone()),
        )
    }
    pub fn world(&self) -> &str {
        &self.world
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn tree(&self) -> &StreamBlob {
        &self.tree
    }
    pub fn parent(&self) -> Option<&StreamBlob> {
        self.parent.as_ref()
    }
    fn canonical(&self) -> io::Result<[u8; SNAPSHOT_BYTES]> {
        let mut bytes = [0u8; SNAPSHOT_BYTES];
        bytes[..4].copy_from_slice(b"QLSP");
        bytes[4] = 1;
        bytes[5] = u8::from(self.parent.is_some());
        bytes[8..44].copy_from_slice(self.world.as_bytes());
        bytes[44..80].copy_from_slice(self.id.as_bytes());
        bytes[80..88].copy_from_slice(&self.generation.to_be_bytes());
        bytes[88..120].copy_from_slice(&digest_raw(&self.tree)?);
        bytes[120..128].copy_from_slice(&self.tree.size().to_be_bytes());
        if let Some(p) = &self.parent {
            bytes[128..160].copy_from_slice(&digest_raw(p)?);
            bytes[160..168].copy_from_slice(&p.size().to_be_bytes());
        }
        let hash = Sha256::digest(&bytes[..BODY]);
        bytes[BODY..].copy_from_slice(&hash);
        Ok(bytes)
    }
    pub fn encode(&self, mut output: impl Write) -> io::Result<StreamBlob> {
        let raw = self.canonical()?;
        let anchor = describe(&raw)?;
        exact_write(&mut output, &raw)?;
        Ok(anchor)
    }
    /// Self-checksum and strict structure only; NOT a trusted history head.
    pub fn decode_checked(source: impl Read) -> io::Result<Self> {
        Self::decode(source, None)
    }
    pub fn decode_trusted(source: impl Read, expected: &StreamBlob) -> io::Result<Self> {
        record_size(expected)?;
        Self::decode(source, Some(expected))
    }
    fn decode(mut source: impl Read, expected: Option<&StreamBlob>) -> io::Result<Self> {
        let mut b = [0u8; SNAPSHOT_BYTES];
        exact_read(&mut source, &mut b)?;
        eof(&mut source)?;
        if &b[..5] != b"QLSP\x01" || b[6] != 0 || b[7] != 0 {
            return Err(invalid());
        }
        let hash: [u8; 32] = Sha256::digest(&b[..BODY]).into();
        if b[BODY..] != hash {
            return Err(invalid());
        }
        if let Some(e) = expected {
            if describe(&b)? != *e {
                return Err(invalid());
            }
        }
        let tree = raw_blob(
            b[88..120].try_into().map_err(|_| invalid())?,
            u64::from_be_bytes(b[120..128].try_into().map_err(|_| invalid())?),
        )?;
        let parent = match b[5] {
            0 => {
                if b[128..168].iter().any(|&x| x != 0) {
                    return Err(invalid());
                }
                None
            }
            1 => Some(raw_blob(
                b[128..160].try_into().map_err(|_| invalid())?,
                u64::from_be_bytes(b[160..168].try_into().map_err(|_| invalid())?),
            )?),
            _ => return Err(invalid()),
        };
        Self::new(
            utf(&b[8..44])?,
            utf(&b[44..80])?,
            u64::from_be_bytes(b[80..88].try_into().map_err(|_| invalid())?),
            tree,
            parent,
        )
    }
}
/// Proof of metadata ancestry only. The historical trees have NOT been read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHistory {
    head: Snapshot,
    count: u64,
}
impl VerifiedHistory {
    pub fn head(&self) -> &Snapshot {
        &self.head
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}
/// Walk a bounded linear ancestry from a separately retained trusted head.
/// Fixed record buffer prevents unbounded fetch allocations within this API.
/// World and generation are checked at each hop; no local mutable head is trusted.
pub fn verify_chain(
    world: &str,
    expected_head: &StreamBlob,
    fetch: impl FnMut(&StreamBlob) -> io::Result<[u8; SNAPSHOT_BYTES]>,
) -> io::Result<VerifiedHistory> {
    visit_chain(world, expected_head, fetch, |_| {})
}

/// Visit newest first. Keep any collected records private until the entire
/// walk succeeds, since a later ancestor may invalidate the history.
pub(super) fn visit_chain(
    world: &str,
    expected_head: &StreamBlob,
    mut fetch: impl FnMut(&StreamBlob) -> io::Result<[u8; SNAPSHOT_BYTES]>,
    mut visit: impl FnMut(&Snapshot),
) -> io::Result<VerifiedHistory> {
    uuid(world)?;
    record_size(expected_head)?;
    let head = Snapshot::decode_trusted(&fetch(expected_head)?[..], expected_head)?;
    let count = head.generation;
    let mut remaining = count;
    let mut current = head.clone();
    let mut seen = HashSet::new();
    loop {
        if current.world != world
            || current.generation != remaining
            || !seen.insert(current.id.clone())
        {
            return Err(invalid());
        }
        visit(&current);
        if let Some(parent) = current.parent.as_ref() {
            remaining = remaining.checked_sub(1).ok_or_else(invalid)?;
            if remaining == 0 {
                return Err(invalid());
            }
            current = Snapshot::decode_trusted(&fetch(parent)?[..], parent)?;
        } else {
            if remaining != 1 {
                return Err(invalid());
            }
            return Ok(VerifiedHistory { head, count });
        }
    }
}
#[cfg(windows)]
mod public_cas {
    use super::*;
    use crate::qlfs::{
        stream_cas::StreamingCas,
        tree::{TreeDescriptor, TreeKind},
    };
    fn fetch_snapshot(
        store: &StreamingCas,
        expected: &StreamBlob,
    ) -> io::Result<[u8; SNAPSHOT_BYTES]> {
        record_size(expected)?;
        let mut bytes = [0u8; SNAPSHOT_BYTES];
        let cursor = io::Cursor::new(&mut bytes[..]);
        if store.copy_verified(expected, cursor)? != SNAPSHOT_BYTES as u64 {
            return Err(invalid());
        }
        Ok(bytes)
    }
    pub fn verify_public_history(
        store: &StreamingCas,
        world: &str,
        expected_head: &StreamBlob,
    ) -> io::Result<VerifiedHistory> {
        verify_chain(world, expected_head, |anchor| fetch_snapshot(store, anchor))
    }
    impl Snapshot {
        /// Verify only this snapshot's World QLTR and all referenced QLMF/chunks.
        pub fn verify_public_world(&self, store: &StreamingCas) -> io::Result<TreeDescriptor> {
            let mut bytes = Vec::new();
            store.copy_verified(&self.tree, &mut bytes)?;
            let tree = TreeDescriptor::decode_trusted(&bytes[..], &self.tree, TreeKind::World)?;
            tree.verify_public_cas(store)?;
            Ok(tree)
        }
    }
    /// Content-addressed immutable publication. The caller explicitly supplies
    /// independently retained expected metadata; no local ref is advanced.
    /// Historical metadata is checked, current world data is checked, older data
    /// availability is a separate gate. Only public/synthetic content belongs here.
    pub fn publish_public_snapshot(
        store: &StreamingCas,
        snapshot: &Snapshot,
        expected: &StreamBlob,
    ) -> io::Result<StreamBlob> {
        record_size(expected)?;
        let raw = snapshot.canonical()?;
        if describe(&raw)? != *expected {
            return Err(invalid());
        }
        verify_chain(snapshot.world(), expected, |anchor| {
            if anchor == expected {
                Ok(raw)
            } else {
                fetch_snapshot(store, anchor)
            }
        })?;
        snapshot.verify_public_world(store)?;
        store.put_verified_public(&raw[..], expected)
    }
}
#[cfg(windows)]
pub use public_cas::{publish_public_snapshot, verify_public_history};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qlfs::stream_cas::StreamBlob;
    const WORLD: &str = "11111111-1111-4111-8111-111111111111";
    const ONE: &str = "22222222-2222-4222-8222-222222222222";
    const TWO: &str = "33333333-3333-4333-8333-333333333333";
    fn tree() -> StreamBlob {
        StreamBlob::from_parts(&"ab".repeat(32), 52).unwrap()
    }
    #[test]
    fn canonical_snapshot_and_trusted_chain() {
        let genesis = Snapshot::genesis(WORLD, ONE, tree()).unwrap();
        let mut one = Vec::new();
        let d1 = genesis.encode(&mut one).unwrap();
        assert_eq!(one.len(), 200);
        assert_eq!(
            d1.digest(),
            "35dcefd7135d51b28331f989adfbaed74caa49a90acdd3911dda62884da2c523"
        );
        assert_eq!(&one[..8], b"QLSP\x01\x00\x00\x00");
        assert_eq!(Snapshot::decode_trusted(&one[..], &d1).unwrap(), genesis);
        let second = Snapshot::child(&genesis, &d1, TWO, tree()).unwrap();
        let mut two = Vec::new();
        let d2 = second.encode(&mut two).unwrap();
        assert_eq!(
            d2.digest(),
            "a12893c006195fc0b91e798950274cc8e99c6aad28d39eebee68aff558ab2f2d"
        );
        let fetch = |w: &StreamBlob| {
            if w == &d1 {
                Ok(one.clone().try_into().unwrap())
            } else if w == &d2 {
                Ok(two.clone().try_into().unwrap())
            } else {
                Err(std::io::ErrorKind::NotFound.into())
            }
        };
        let v = verify_chain(WORLD, &d2, fetch).unwrap();
        assert_eq!(v.count(), 2);
        assert_eq!(v.head(), &second);
        assert!(verify_chain(ONE, &d2, fetch).is_err());
        assert!(Snapshot::child(&genesis, &d1, ONE, tree()).is_err());
        assert!(Snapshot::child(&genesis, &d2, TWO, tree()).is_err());
        for end in 0..one.len() {
            assert!(Snapshot::decode_checked(&one[..end]).is_err());
        }
        one.push(0);
        assert!(Snapshot::decode_checked(&one[..]).is_err());
    }
}
#[cfg(test)]
mod boundary_tests {
    use super::*;
    use std::collections::HashMap;
    const W: &str = "11111111-1111-4111-8111-111111111111";
    const A: &str = "22222222-2222-4222-8222-222222222222";
    const B: &str = "33333333-3333-4333-8333-333333333333";
    const C: &str = "44444444-4444-4444-8444-444444444444";
    fn tree(size: u64) -> StreamBlob {
        StreamBlob::from_parts(&"ab".repeat(32), size).unwrap()
    }
    fn seal(b: &mut [u8; SNAPSHOT_BYTES]) -> StreamBlob {
        let h = Sha256::digest(&b[..BODY]);
        b[BODY..].copy_from_slice(&h);
        describe(b).unwrap()
    }
    fn store(map: &mut HashMap<String, [u8; SNAPSHOT_BYTES]>, snap: &Snapshot) -> StreamBlob {
        let raw = snap.canonical().unwrap();
        let a = describe(&raw).unwrap();
        map.insert(a.digest().to_owned(), raw);
        a
    }
    #[test]
    fn strict_fields_and_checksum_not_authority() {
        let g = Snapshot::genesis(W, A, tree(52)).unwrap();
        let mut raw = g.canonical().unwrap();
        let expected = describe(&raw).unwrap();
        for at in [0, 4, 5, 6, 7, 8, 44, 80, 120, 128, 167] {
            let mut bad = raw;
            bad[at] = 255;
            seal(&mut bad);
            assert!(
                Snapshot::decode_checked(&bad[..]).is_err(),
                "invalid byte {at}"
            );
        }
        let mut bad = raw;
        bad[87] = 0;
        seal(&mut bad);
        assert!(Snapshot::decode_checked(&bad[..]).is_err());
        let mut bad = raw;
        bad[127] = 51;
        seal(&mut bad);
        assert!(Snapshot::decode_checked(&bad[..]).is_err());
        let mut bad = raw;
        bad[5] = 1;
        bad[167] = 200;
        seal(&mut bad);
        assert!(Snapshot::decode_checked(&bad[..]).is_err());
        raw[88] ^= 1;
        seal(&mut raw);
        assert!(Snapshot::decode_checked(&raw[..]).is_ok());
        assert!(Snapshot::decode_trusted(&raw[..], &expected).is_err());
        let mut wrong_hash = raw;
        wrong_hash[BODY] ^= 1;
        assert!(Snapshot::decode_checked(&wrong_hash[..]).is_err());
        let wrong = StreamBlob::from_parts(expected.digest(), 199).unwrap();
        assert!(Snapshot::decode_trusted(&raw[..], &wrong).is_err());
        assert!(Snapshot::genesis(W, A, tree(51)).is_err());
        assert!(Snapshot::genesis(W, A, tree(MAX_TREE_BYTES + 1)).is_err());
        assert!(Snapshot::genesis("bad", A, tree(52)).is_err());
        assert!(Snapshot::genesis(W, "bad", tree(52)).is_err());
        let max = Snapshot::new(
            W,
            A,
            MAX_GENERATIONS,
            tree(MAX_TREE_BYTES),
            Some(expected.clone()),
        )
        .unwrap();
        let encoded = max.canonical().unwrap();
        assert_eq!(Snapshot::decode_checked(&encoded[..]).unwrap(), max);
        assert!(Snapshot::child(&max, &describe(&encoded).unwrap(), B, tree(52)).is_err());
        assert_eq!(max.world(), W);
        assert_eq!(max.id(), A);
        assert_eq!(max.generation(), MAX_GENERATIONS);
        assert_eq!(max.tree().size(), MAX_TREE_BYTES);
        assert_eq!(max.parent(), Some(&expected));
        assert!(Snapshot::new(W, A, 0, tree(52), None).is_err());
        assert!(Snapshot::new(W, A, 2, tree(52), None).is_err());
        assert!(Snapshot::new(W, A, 1, tree(52), Some(expected.clone())).is_err());
        assert!(
            Snapshot::new(W, A, MAX_GENERATIONS + 1, tree(52), Some(expected.clone())).is_err()
        );
        assert!(Snapshot::new(W, A, 2, tree(52), Some(wrong)).is_err());
    }
    #[test]
    fn chain_rejects_gap_foreign_id_reuse_missing_and_wrong_anchor() {
        let mut map = HashMap::new();
        let g = Snapshot::genesis(W, A, tree(52)).unwrap();
        let d1 = store(&mut map, &g);
        let second = Snapshot::child(&g, &d1, B, tree(52)).unwrap();
        let d2 = store(&mut map, &second);
        let duplicate = Snapshot::child(&second, &d2, A, tree(52)).unwrap();
        let dd = store(&mut map, &duplicate);
        let gap = Snapshot::new(W, C, 3, tree(52), Some(d1.clone())).unwrap();
        let dg = store(&mut map, &gap);
        let other = Snapshot::genesis(C, A, tree(52)).unwrap();
        let od = store(&mut map, &other);
        let foreign = Snapshot::new(W, B, 2, tree(52), Some(od)).unwrap();
        let fd = store(&mut map, &foreign);
        let fetch = |a: &StreamBlob| map.get(a.digest()).copied().ok_or_else(invalid);
        for d in [&dd, &dg, &fd] {
            assert!(verify_chain(W, d, fetch).is_err());
        }
        assert!(verify_chain(W, &d2, |_| Ok(map[&d1.digest().to_owned()])).is_err());
        assert!(verify_chain(W, &d2, |a| if a == &d1 {
            Err(ErrorKind::NotFound.into())
        } else {
            fetch(a)
        })
        .is_err());
        let wrong = StreamBlob::from_parts(d2.digest(), 199).unwrap();
        assert!(verify_chain(W, &wrong, |_| panic!("invalid anchor fetched")).is_err());
        assert!(verify_chain("bad", &d2, |_| panic!("invalid world fetched")).is_err());
        assert_eq!(verify_chain(W, &d2, fetch).unwrap().count(), 2);
    }
    fn scale(count: u64) {
        use std::time::Instant;
        let started = Instant::now();
        let mut map = HashMap::new();
        let mut current = Snapshot::genesis(W, A, tree(52)).unwrap();
        let mut head = store(&mut map, &current);
        for i in 2..=count {
            let id = format!("55555555-5555-4555-8555-{i:012x}");
            current = Snapshot::child(&current, &head, &id, tree(52)).unwrap();
            head = store(&mut map, &current);
        }
        let built = started.elapsed();
        let fetch = |a: &StreamBlob| map.get(a.digest()).copied().ok_or_else(invalid);
        let start = Instant::now();
        let result = verify_chain(W, &head, fetch).unwrap();
        assert_eq!(result.count(), count);
        assert_eq!(result.head(), &current);
        println!(
            "QLSP_SCALE records={count} canonical_bytes={} build_ms={} verify_ms={}",
            count * 200,
            built.as_millis(),
            start.elapsed().as_millis()
        );
    }
    #[test]
    fn five_hundred_snapshot_chain() {
        scale(500)
    }
    #[test]
    #[ignore = "maximum synthetic QLSP metadata index only"]
    fn hundred_thousand_snapshot_chain() {
        scale(MAX_GENERATIONS)
    }
}
#[cfg(all(test, windows))]
mod cas_tests {
    use super::*;
    use crate::qlfs::{
        chunk_engine::{put_chunked_public, ChunkPolicy},
        manifest::ChunkManifest,
        stream_cas::StreamingCas,
        tree::{TreeDescriptor, TreeEntry, TreeKind},
    };
    use std::fs;
    const W: &str = "11111111-1111-4111-8111-111111111111";
    const A: &str = "22222222-2222-4222-8222-222222222222";
    const B: &str = "33333333-3333-4333-8333-333333333333";
    fn object(store: &StreamingCas, data: &[u8], kind: TreeKind) -> (StreamBlob, StreamBlob) {
        let obj = put_chunked_public(store, data, ChunkPolicy::FixedV1, data.len() as u64).unwrap();
        let chunk = obj.chunks()[0].blob.clone();
        let m = ChunkManifest::new(obj.summary().clone(), obj.chunks().to_vec()).unwrap();
        let mut bytes = Vec::new();
        let mdesc = m.encode(&mut bytes).unwrap();
        store.put_verified_public(&bytes[..], &mdesc).unwrap();
        let t = TreeDescriptor::new(
            kind,
            vec![TreeEntry {
                path: "level.dat".into(),
                file: obj.summary().whole.clone(),
                manifest: mdesc,
            }],
        )
        .unwrap();
        let mut bytes = Vec::new();
        let d = t.encode(&mut bytes).unwrap();
        store.put_verified_public(&bytes[..], &d).unwrap();
        (d, chunk)
    }
    #[test]
    fn public_snapshot_proves_metadata_and_world_data_separately() {
        let root =
            std::env::temp_dir().join(format!("qlsp-cas-{}", crate::platform::uuid().unwrap()));
        fs::create_dir(&root).unwrap();
        let store = StreamingCas::open(&root).unwrap();
        let (tree, chunk) = object(&store, b"synthetic level", TreeKind::World);
        let genesis = Snapshot::genesis(W, A, tree.clone()).unwrap();
        let d1 = genesis.encode(io::sink()).unwrap();
        let child = Snapshot::child(&genesis, &d1, B, tree.clone()).unwrap();
        let d2 = child.encode(io::sink()).unwrap();
        assert!(publish_public_snapshot(&store, &child, &d2).is_err());
        assert!(store.verify(&d2).is_err());
        assert!(publish_public_snapshot(&store, &genesis, &d2).is_err());
        assert!(store.verify(&d1).is_err());
        assert_eq!(publish_public_snapshot(&store, &genesis, &d1).unwrap(), d1);
        assert_eq!(publish_public_snapshot(&store, &child, &d2).unwrap(), d2);
        assert_eq!(publish_public_snapshot(&store, &child, &d2).unwrap(), d2);
        let h = verify_public_history(&store, W, &d2).unwrap();
        assert_eq!(h.count(), 2);
        assert_eq!(
            h.head().verify_public_world(&store).unwrap().total_bytes(),
            15
        );
        let wrong = Snapshot::child(&child, &d2, A, tree.clone()).unwrap();
        let wd = wrong.encode(io::sink()).unwrap();
        assert!(publish_public_snapshot(&store, &wrong, &wd).is_err());
        assert!(store.verify(&wd).is_err());
        let (p, _) = object(&store, b"public pack", TreeKind::Pack);
        let pack = Snapshot::genesis(W, B, p).unwrap();
        let pd = pack.encode(io::sink()).unwrap();
        assert!(publish_public_snapshot(&store, &pack, &pd).is_err());
        assert!(store.verify(&pd).is_err());
        let digest = chunk.digest();
        fs::remove_file(
            root.join(".qlcas-v1")
                .join(&digest[..2])
                .join(format!("{digest}.blob")),
        )
        .unwrap();
        assert_eq!(verify_public_history(&store, W, &d2).unwrap().count(), 2);
        assert!(child.verify_public_world(&store).is_err());
        assert!(publish_public_snapshot(&store, &child, &d2).is_err());
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    #[ignore = "isolated synthetic snapshot guest only"]
    fn snapshot_powercut_fixture() {
        use std::{env, path::PathBuf, time::Duration};
        let root = PathBuf::from(env::var("QLSP_ROOT").unwrap());
        let phase = env::var("QLSP_PHASE").unwrap();
        let mode = env::var("QLSP_MODE").unwrap();
        assert!(matches!(phase.as_str(), "Prepared" | "Published"));
        assert_eq!(
            root.file_name().unwrap().to_str().unwrap(),
            format!("qlsp-powercut-{phase}")
        );
        let store = StreamingCas::open(&root).unwrap();
        let (tree, g, child, d1, d2) = if mode == "write" {
            let (tree, _) = object(&store, b"synthetic level", TreeKind::World);
            let g = Snapshot::genesis(W, A, tree.clone()).unwrap();
            let d1 = g.encode(io::sink()).unwrap();
            let child = Snapshot::child(&g, &d1, B, tree.clone()).unwrap();
            let d2 = child.encode(io::sink()).unwrap();
            (tree, g, child, d1, d2)
        } else {
            let tree = StreamBlob::from_parts(
                &env::var("QLSP_TREE_SHA").unwrap(),
                env::var("QLSP_TREE_LEN").unwrap().parse().unwrap(),
            )
            .unwrap();
            let g = Snapshot::genesis(W, A, tree.clone()).unwrap();
            let d1 = g.encode(io::sink()).unwrap();
            let child = Snapshot::child(&g, &d1, B, tree.clone()).unwrap();
            let d2 = child.encode(io::sink()).unwrap();
            (tree, g, child, d1, d2)
        };
        if mode == "write" {
            publish_public_snapshot(&store, &g, &d1).unwrap();
            if phase == "Published" {
                publish_public_snapshot(&store, &child, &d2).unwrap();
            }
            println!(
                "QLSP_READY {phase} {} {} {} {}",
                tree.digest(),
                tree.size(),
                d1.digest(),
                d2.digest()
            );
            io::stdout().flush().unwrap();
            std::thread::sleep(Duration::from_secs(180));
            panic!("expected reset");
        }
        assert_eq!(mode, "verify");
        assert_eq!(env::var("QLSP_GENESIS_SHA").unwrap(), d1.digest());
        assert_eq!(env::var("QLSP_HEAD_SHA").unwrap(), d2.digest());
        assert_eq!(verify_public_history(&store, W, &d1).unwrap().count(), 1);
        g.verify_public_world(&store).unwrap();
        let visible = store.verify(&d2).is_ok();
        if phase == "Prepared" {
            assert!(!visible);
        }
        // Re-publishing exact independently retained metadata is idempotent and
        // may recreate a missing CAS object; a corrupt extant object still fails.
        assert_eq!(publish_public_snapshot(&store, &child, &d2).unwrap(), d2);
        let history = verify_public_history(&store, W, &d2).unwrap();
        assert_eq!(history.head(), &child);
        assert_eq!(history.count(), 2);
        assert_eq!(
            history
                .head()
                .verify_public_world(&store)
                .unwrap()
                .total_bytes(),
            15
        );
        println!("QLSP_RECOVERED {phase} initially_visible={visible}");
    }
}
