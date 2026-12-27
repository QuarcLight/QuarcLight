//! QLGC v1: immutable, read-only GC candidate preview. Never deletion authority.
use super::{
    manifest::{digest_raw, raw_blob},
    stream_cas::{StreamBlob, MAX_BLOB_BYTES},
};
use sha2::{Digest, Sha256};
use std::io;

pub const MAX_CANDIDATES: usize = 100_000;
const HEADER: usize = 116;
const TRAILER: usize = 32;
const ENTRY: usize = 40;
pub const MAX_PLAN_BYTES: usize = HEADER + MAX_CANDIDATES * ENTRY + TRAILER;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    roots: [u8; 32],
    inventory: [u8; 32],
    reachable: [u8; 32],
    candidates: Vec<StreamBlob>,
    bytes: u64,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or stale read-only GC plan",
    )
}
fn anchor_size(len: usize, expected: u64) -> io::Result<()> {
    if len > MAX_PLAN_BYTES || len as u64 != expected {
        return Err(invalid());
    }
    Ok(())
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn candidate_bytes(values: &[StreamBlob]) -> io::Result<u64> {
    if values.len() > MAX_CANDIDATES
        || values
            .windows(2)
            .any(|pair| pair[0].digest() >= pair[1].digest())
    {
        return Err(invalid());
    }
    values.iter().try_fold(0u64, |sum, b| {
        sum.checked_add(b.size())
            .filter(|n| *n <= MAX_BLOB_BYTES * MAX_CANDIDATES as u64)
            .ok_or_else(invalid)
    })
}
impl Plan {
    /// The verified reachable graph and the exhaustive ordered remainder
    /// together determine the post-move inventory.
    #[cfg(windows)]
    pub(crate) fn without(&self, removed: &StreamBlob, actual: &Plan) -> io::Result<()> {
        let i = self
            .candidates
            .binary_search_by_key(&removed.digest(), |c| c.digest())
            .map_err(|_| invalid())?;
        if self.candidates[i] != *removed
            || self.roots != actual.roots
            || self.reachable != actual.reachable
            || !self.candidates[..i]
                .iter()
                .chain(&self.candidates[i + 1..])
                .eq(&actual.candidates)
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn new(
        roots: [u8; 32],
        inventory: [u8; 32],
        reachable: [u8; 32],
        candidates: Vec<StreamBlob>,
    ) -> io::Result<Self> {
        let bytes = candidate_bytes(&candidates)?;
        Ok(Self {
            roots,
            inventory,
            reachable,
            candidates,
            bytes,
        })
    }
    pub fn candidates(&self) -> &[StreamBlob] {
        &self.candidates
    }
    pub fn candidate_bytes(&self) -> u64 {
        self.bytes
    }
    /// Canonical plan bytes, with an accidental-corruption checksum. The
    /// external descriptor of all bytes must be retained independently.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if candidate_bytes(&self.candidates)? != self.bytes {
            return Err(invalid());
        }
        let mut output = Vec::with_capacity(HEADER + self.candidates.len() * ENTRY + TRAILER);
        output.extend_from_slice(b"QLGC\x01\0\0\0");
        output.extend_from_slice(&self.roots);
        output.extend_from_slice(&self.inventory);
        output.extend_from_slice(&self.reachable);
        output.extend_from_slice(&(self.candidates.len() as u32).to_be_bytes());
        output.extend_from_slice(&self.bytes.to_be_bytes());
        for b in &self.candidates {
            output.extend_from_slice(&digest_raw(b)?);
            output.extend_from_slice(&b.size().to_be_bytes());
        }
        output.extend_from_slice(&hash(&output));
        Ok(output)
    }
    pub fn descriptor(&self) -> io::Result<StreamBlob> {
        let bytes = self.encode()?;
        raw_blob(&hash(&bytes), bytes.len() as u64)
    }
    /// Validate syntax only. No proof that the roots are complete, current or trusted.
    pub fn decode_checked(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < HEADER + TRAILER
            || bytes.len() > MAX_PLAN_BYTES
            || &bytes[..8] != b"QLGC\x01\0\0\0"
        {
            return Err(invalid());
        }
        let count = u32::from_be_bytes(bytes[104..108].try_into().map_err(|_| invalid())?) as usize;
        if count > MAX_CANDIDATES || bytes.len() != HEADER + count * ENTRY + TRAILER {
            return Err(invalid());
        }
        let end = bytes.len() - TRAILER;
        if hash(&bytes[..end]) != bytes[end..] {
            return Err(invalid());
        }
        let sum = u64::from_be_bytes(bytes[108..116].try_into().map_err(|_| invalid())?);
        let mut candidates = Vec::with_capacity(count);
        for row in bytes[HEADER..end].chunks_exact(ENTRY) {
            let raw: [u8; 32] = row[..32].try_into().map_err(|_| invalid())?;
            let size = u64::from_be_bytes(row[32..40].try_into().map_err(|_| invalid())?);
            candidates.push(raw_blob(&raw, size)?);
        }
        let value = Self::new(
            bytes[8..40].try_into().map_err(|_| invalid())?,
            bytes[40..72].try_into().map_err(|_| invalid())?,
            bytes[72..104].try_into().map_err(|_| invalid())?,
            candidates,
        )?;
        if value.bytes != sum {
            return Err(invalid());
        }
        Ok(value)
    }
    pub fn decode_trusted(bytes: &[u8], expected: &StreamBlob) -> io::Result<Self> {
        anchor_size(bytes.len(), expected.size())?;
        if raw_blob(&hash(bytes), bytes.len() as u64)? != *expected {
            return Err(invalid());
        }
        Self::decode_checked(bytes)
    }
}

#[cfg(windows)]
use super::{
    fsck::{audit, Limits, Root, MAX_ROOTS},
    stream_cas::StreamingCas,
};

#[cfg(windows)]
fn root_fingerprint(live: &[Root<'_>], protected: &[Root<'_>]) -> io::Result<[u8; 32]> {
    use super::tree::TreeKind;
    fn encoded(root: &Root<'_>) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut blob = |kind: u8, b: &StreamBlob| -> io::Result<()> {
            bytes.push(kind);
            bytes.extend_from_slice(&digest_raw(b)?);
            bytes.extend_from_slice(&b.size().to_be_bytes());
            Ok(())
        };
        match root {
            Root::Leaf { descriptor } => blob(1, descriptor)?,
            Root::Manifest { descriptor } => blob(2, descriptor)?,
            Root::Tree { descriptor, kind } => {
                blob(if *kind == TreeKind::World { 3 } else { 4 }, descriptor)?
            }
            // The independently retained logical checkpoint is authoritative;
            // its exact local journal is revalidated but paths are not serialized.
            Root::World { checkpoint, .. } => {
                bytes.push(5);
                bytes.extend_from_slice(checkpoint.encode().as_bytes());
            }
        }
        Ok(bytes)
    }
    let mut h = Sha256::new();
    h.update(b"QLFS:GC:roots:v1\0");
    for (role, roots) in [(1u8, live), (2, protected)] {
        let mut enc = roots.iter().map(encoded).collect::<io::Result<Vec<_>>>()?;
        enc.sort_unstable();
        h.update([role]);
        h.update((enc.len() as u32).to_be_bytes());
        for root in enc {
            h.update((root.len() as u32).to_be_bytes());
            h.update(root);
        }
    }
    Ok(h.finalize().into())
}

/// Caller provides trusted live roots and all protected pins/leases while
/// writers are quiescent. Any visible stage or nonempty inventory without
/// a reachable root fails closed. The output is **not** deletion authority.
#[cfg(windows)]
pub fn preview(
    store: &StreamingCas,
    live: &[Root<'_>],
    protected: &[Root<'_>],
    limits: Limits,
) -> io::Result<Plan> {
    if live.is_empty()
        || live
            .len()
            .checked_add(protected.len())
            .filter(|n| *n <= MAX_ROOTS)
            .is_none()
    {
        return Err(invalid());
    }
    let mut roots = Vec::with_capacity(live.len() + protected.len());
    roots.extend_from_slice(live);
    roots.extend_from_slice(protected);
    let report = audit(store, &roots, limits)?;
    if report.stages != 0 || (report.objects != 0 && report.referenced == 0) {
        return Err(invalid());
    }
    Plan::new(
        root_fingerprint(live, protected)?,
        report.inventory_digest,
        report.reachable_digest,
        report.unreferenced,
    )
}

#[cfg(windows)]
impl Plan {
    /// Recompute a fresh read-only plan and compare all bytes. A matching
    /// plan still cannot be used to delete without an exclusive protocol.
    pub fn revalidate(
        &self,
        store: &StreamingCas,
        live: &[Root<'_>],
        protected: &[Root<'_>],
        limits: Limits,
    ) -> io::Result<()> {
        if preview(store, live, protected, limits)? != *self {
            return Err(invalid());
        }
        Ok(())
    }
}
#[cfg(all(windows, test))]
#[path = "gc_plan_tests.rs"]
mod tests;

#[cfg(test)]
mod codec_tests {
    use super::*;
    fn blob(byte: u8, size: u64) -> StreamBlob {
        raw_blob(&[byte; 32], size).unwrap()
    }
    fn golden() -> Plan {
        Plan::new(
            [1; 32],
            [2; 32],
            [3; 32],
            vec![blob(0x11, 3), blob(0x22, 5)],
        )
        .unwrap()
    }
    fn reseal(bytes: &mut [u8]) {
        let end = bytes.len() - TRAILER;
        let checksum = hash(&bytes[..end]);
        bytes[end..].copy_from_slice(&checksum);
    }
    #[test]
    fn independent_wire_golden_and_full_anchor() {
        assert!(anchor_size(MAX_PLAN_BYTES, MAX_PLAN_BYTES as u64).is_ok());
        assert!(anchor_size(MAX_PLAN_BYTES + 1, (MAX_PLAN_BYTES + 1) as u64).is_err());
        assert!(anchor_size(228, 227).is_err());
        let p = golden();
        let raw = p.encode().unwrap();
        let anchor = p.descriptor().unwrap();
        assert_eq!(anchor.size(), 228);
        assert_eq!(
            anchor.digest(),
            "01195e30ef93665f2b6bbcdfb3de59e83fff430c2495fe51108bbec18efb5d5e"
        );
        assert_eq!(Plan::decode_trusted(&raw, &anchor).unwrap(), p);
        assert_eq!(Plan::decode_checked(&raw).unwrap().encode().unwrap(), raw);
        assert!(Plan::decode_trusted(&raw, &blob(0x11, 228)).is_err());
        assert!(
            Plan::decode_trusted(&raw, &StreamBlob::from_parts(anchor.digest(), 227).unwrap())
                .is_err()
        );
        let mut changed = raw.clone();
        changed[40] ^= 1;
        reseal(&mut changed);
        assert!(Plan::decode_checked(&changed).is_ok());
        assert!(Plan::decode_trusted(&changed, &anchor).is_err());
    }
    #[test]
    fn strict_malleability_and_bounds() {
        let raw = golden().encode().unwrap();
        for n in 0..raw.len() {
            assert!(Plan::decode_checked(&raw[..n]).is_err());
        }
        let mut extra = raw.clone();
        extra.push(0);
        assert!(Plan::decode_checked(&extra).is_err());
        for (offset, value) in [(0, 0), (4, 2), (5, 1), (107, 3), (115, 9)] {
            let mut bad = raw.clone();
            bad[offset] = value;
            reseal(&mut bad);
            assert!(Plan::decode_checked(&bad).is_err(), "offset={offset}");
        }
        let mut bad = raw.clone();
        bad[148..156].copy_from_slice(&(MAX_BLOB_BYTES + 1).to_be_bytes());
        reseal(&mut bad);
        assert!(Plan::decode_checked(&bad).is_err());
        let mut unordered = raw.clone();
        unordered[116..156].copy_from_slice(&raw[156..196]);
        unordered[156..196].copy_from_slice(&raw[116..156]);
        reseal(&mut unordered);
        assert!(Plan::decode_checked(&unordered).is_err());
        let mut duplicate = raw.clone();
        duplicate[156..188].copy_from_slice(&raw[116..148]);
        reseal(&mut duplicate);
        assert!(Plan::decode_checked(&duplicate).is_err());
        let mut corrupt = raw;
        corrupt[130] ^= 1;
        assert!(Plan::decode_checked(&corrupt).is_err());
        let empty = Plan::new([0; 32], [0; 32], [0; 32], vec![]).unwrap();
        assert_eq!(empty.encode().unwrap().len(), HEADER + TRAILER);
        assert_eq!(
            Plan::decode_checked(&empty.encode().unwrap()).unwrap(),
            empty
        );
        assert!(Plan::new(
            [0; 32],
            [0; 32],
            [0; 32],
            vec![blob(1, 0); MAX_CANDIDATES + 1]
        )
        .is_err());
    }
    #[test]
    fn exactly_one_hundred_thousand_candidates_round_trip() {
        let candidates = (0..MAX_CANDIDATES)
            .map(|i| StreamBlob::from_parts(&format!("{i:064x}"), MAX_BLOB_BYTES).unwrap())
            .collect();
        let plan = Plan::new([1; 32], [2; 32], [3; 32], candidates).unwrap();
        let raw = plan.encode().unwrap();
        assert_eq!(raw.len(), MAX_PLAN_BYTES);
        assert_eq!(
            plan.candidate_bytes(),
            MAX_CANDIDATES as u64 * MAX_BLOB_BYTES
        );
        assert_eq!(
            Plan::decode_trusted(&raw, &plan.descriptor().unwrap()).unwrap(),
            plan
        );
    }
}
