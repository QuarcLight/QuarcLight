//! Reversible, single-object public CAS quarantine. See ADR 0024.
//! Only explicitly pending, independently retained requests may be resumed.
//! An error can follow a visible move. Never delete or infer intent from disk.
use super::{native_store::verify_file, MaintenanceSession, StreamBlob, StreamingCas};
use crate::{
    qlfs::{
        bad,
        fsck::{Limits, Root},
        gc_plan::Plan,
        manifest::{digest_raw, raw_blob},
        require, storage, OperationId,
    },
    safe_io,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

/// Create one fresh private directory per operation outside the store.
pub fn create(path: &Path) -> io::Result<()> {
    safe_io::private_dir(path).map(drop)
}

#[derive(Clone, Copy)]
pub struct Roots<'a> {
    live: &'a [Root<'a>],
    protected: &'a [Root<'a>],
    limits: Limits,
}
impl<'a> Roots<'a> {
    pub fn new(live: &'a [Root<'a>], protected: &'a [Root<'a>], limits: Limits) -> Self {
        Self {
            live,
            protected,
            limits,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restore {
    Restored,
    AlreadyRestored,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Prepared,
    Moved,
    Observed,
}

const FILES: [&str; 4] = ["pending", "receipt", "returning", "returned"];
const MAGIC: [&[u8; 4]; 4] = [b"QLQI", b"QLQR", b"QLUI", b"QLUR"];
const OBJECT: &str = "object";

fn optional(parent: &File, name: &str) -> io::Result<Option<File>> {
    match safe_io::reader_at(parent, name) {
        Ok(file) => {
            safe_io::check_capture_streams(&file, false)?;
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn identity(file: &File) -> io::Result<[u32; 3]> {
    let (volume, high, low) = safe_io::regular_file_key(file)?;
    Ok([volume, high, low])
}
fn location(shard: &File, leaf: &str, dir: &File) -> io::Result<(bool, File)> {
    match (optional(shard, leaf)?, optional(dir, OBJECT)?) {
        (Some(f), None) => Ok((false, f)),
        (None, Some(f)) => Ok((true, f)),
        _ => Err(bad()),
    }
}

/// Exclusive borrow serializes moves even within one process.
pub struct Transfer<'a> {
    session: &'a mut MaintenanceSession,
    plan: &'a Plan,
    item: &'a StreamBlob,
    path: PathBuf,
    pins: Vec<File>,
    proof: safe_io::StageProof,
    shard: File,
    leaf: String,
    key: [u32; 3],
    records: [Vec<u8>; 4],
}
impl<'a> Transfer<'a> {
    /// Reconstruct from retained operation ID, plan and selected candidate.
    /// Binding does not authorize a move. Persist the exact intent externally.
    pub fn bind(
        session: &'a mut MaintenanceSession,
        path: &Path,
        operation: &str,
        plan: &'a Plan,
        item: &'a StreamBlob,
    ) -> io::Result<Self> {
        crate::profile::validate_id(operation)?;
        require(plan.candidates().contains(item))?;
        let pins = safe_io::pin(path)?;
        let store = &session.store;
        store.ensure_disjoint(&pins)?;
        let proof = safe_io::pin_private_dir(path)?.proof();
        let dir = proof.pin(path)?;
        let shard = store.shard(item, false)?;
        let leaf = StreamingCas::object_name(item);
        let (_, file) = location(&shard, &leaf, &dir)?;
        let key = identity(&file)?;
        let mut body = vec![1, 0, 0, 0];
        body.extend_from_slice(operation.as_bytes());
        for handle in [
            store._pins.last().ok_or_else(bad)?,
            &store.namespace,
            &shard,
            &dir,
        ] {
            let id = safe_io::directory_key(handle)?;
            require(id[0] == key[0])?;
            for v in id {
                body.extend_from_slice(&v.to_be_bytes());
            }
        }
        for v in key {
            body.extend_from_slice(&v.to_be_bytes());
        }
        for b in [&plan.descriptor()?, item] {
            body.extend_from_slice(&digest_raw(b)?);
            body.extend_from_slice(&b.size().to_be_bytes());
        }
        let records = MAGIC.map(|magic| [magic.as_slice(), &body].concat());
        Ok(Self {
            session,
            plan,
            item,
            path: path.into(),
            pins,
            proof,
            shard,
            leaf,
            key,
            records,
        })
    }
    fn descriptor(&self, index: usize) -> StreamBlob {
        let bytes = &self.records[index];
        raw_blob(&Sha256::digest(bytes).into(), bytes.len() as u64).expect("fixed-size descriptor")
    }
    pub fn intent(&self) -> StreamBlob {
        self.descriptor(0)
    }

    fn verify(&self, file: &mut File) -> io::Result<()> {
        require(identity(file)? == self.key)?;
        safe_io::check_capture_streams(file, false)?;
        verify_file(file, self.item)
    }

    // Only an exact prefix is meaningful. Stages, aliases and unknown files
    // prevent both replay and new work.
    fn inspect(&self) -> io::Result<(usize, bool)> {
        let dir = self.proof.pin(&self.path)?;
        safe_io::check_capture_streams(&dir, true)?;
        let mut names = std::collections::BTreeSet::new();
        safe_io::query_names_at(&dir, |raw| {
            let name = raw.to_str().ok_or_else(bad)?;
            require((FILES.contains(&name) || name == OBJECT) && names.insert(name.to_owned()))?;
            Ok(true)
        })?;
        let (inside, mut object) = location(&self.shard, &self.leaf, &dir)?;
        self.verify(&mut object)?;
        require(inside == names.remove(OBJECT))?;
        for (i, name) in FILES.iter().enumerate().take(names.len()) {
            require(names.contains(*name))?;
            let file = optional(&dir, name)?.ok_or_else(bad)?;
            let mut actual = vec![];
            file.take(185).read_to_end(&mut actual)?;
            require(actual == self.records[i])?;
        }
        Ok((names.len(), inside))
    }
    fn validate(&self, inside: bool, roots: Roots<'_>) -> io::Result<()> {
        let current = self
            .session
            .preview(roots.live, roots.protected, roots.limits)?;
        // A generation-zero journal can look exactly like a fresh private
        // operation directory. Check both directions, including leased roots.
        for root in roots.live.iter().chain(roots.protected) {
            if let Root::World { journal, .. } = root {
                crate::qlfs::worldgit::disjoint(&self.pins, &safe_io::pin(journal)?)?;
            }
        }
        if inside {
            self.plan.without(self.item, &current)
        } else {
            require(self.plan == &current)
        }
    }
    fn publish(&self, index: usize) -> io::Result<()> {
        self.proof.pin(&self.path)?;
        storage::install(
            &self.path,
            FILES[index],
            &self.records[index],
            &OperationId(crate::platform::uuid()?),
            |_| Ok(()),
        )
    }

    /// Returns an observation descriptor. Keep it independently for restore.
    pub fn quarantine(&mut self, pending: &StreamBlob, roots: Roots<'_>) -> io::Result<StreamBlob> {
        self.execute(false, pending, roots, |_| Ok(()))?;
        Ok(self.descriptor(1))
    }
    /// Explicit reverse request, authorized by the retained quarantine receipt.
    pub fn restore(&mut self, receipt: &StreamBlob, roots: Roots<'_>) -> io::Result<Restore> {
        if self.execute(true, receipt, roots, |_| Ok(()))? {
            Ok(Restore::Restored)
        } else {
            Ok(Restore::AlreadyRestored)
        }
    }
    fn execute(
        &mut self,
        reverse: bool,
        anchor: &StreamBlob,
        roots: Roots<'_>,
        mut hook: impl FnMut(Phase) -> io::Result<()>,
    ) -> io::Result<bool> {
        let start = if reverse { 2 } else { 0 };
        require(self.descriptor(usize::from(reverse)) == *anchor)?;
        let (n, inside) = self.inspect()?;
        require((start..=start + 2).contains(&n))?;
        self.validate(inside, roots)?;
        if n == start + 2 {
            require(inside != reverse)?;
            return Ok(false);
        }
        if n == start {
            require(inside == reverse)?;
            self.publish(start)?;
        }
        hook(Phase::Prepared)?;
        require(self.inspect()? == (start + 1, inside))?;
        self.validate(inside, roots)?;
        let moved = inside == reverse;
        if moved {
            let dir = self.proof.pin(&self.path)?;
            let outside = (&self.shard, self.leaf.as_str());
            let held = (&dir, OBJECT);
            let ((from, source), (to, target)) = if reverse {
                (held, outside)
            } else {
                (outside, held)
            };
            let mut handle = safe_io::movable_at(from, source)?;
            self.verify(&mut handle)?;
            safe_io::rename_at(&handle, to, target)?;
            self.verify(&mut handle)?;
            hook(Phase::Moved)?;
        }
        require(self.inspect()? == (start + 1, !reverse))?;
        self.validate(!reverse, roots)?;
        self.publish(start + 1)?;
        hook(Phase::Observed)?;
        require(self.inspect()? == (start + 2, !reverse))?;
        self.validate(!reverse, roots)?;
        Ok(moved)
    }
}
#[cfg(test)]
#[path = "quarantine_tests.rs"]
mod tests;
