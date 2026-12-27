//! Reconstruct the expected REF2 records from the independently anchored
//! QLSP chain. No locally discovered record can choose a snapshot.
use super::{bad, capture_public, disjoint, history, ref2, require, WorldCheckpoint, WorldPin};
use crate::{
    platform::uuid,
    qlfs::{
        snapshot::{publish_public_snapshot, Snapshot},
        storage,
        stream_cas::StreamingCas,
        tree::{self, RestoreError, RestoreOutcome},
        OperationId,
    },
    safe_io,
};
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

/// Create a dedicated, empty, private journal for one public world.
pub fn create_journal(root: &Path) -> io::Result<()> {
    let _parent_pins = crate::qlfs::private_world::pin_public_parent(root)?;
    safe_io::private_dir(root).map(drop)
}

pub struct WorldJournal<'a> {
    store: &'a StreamingCas,
    root: PathBuf,
    pins: Vec<File>,
    proof: safe_io::StageProof,
}

fn filenames(g: u64) -> [String; 2] {
    [
        format!("{g}.world.ref2.commit"),
        format!("{g}.world.ref2.witness"),
    ]
}

fn step(base: &WorldCheckpoint, s: &Snapshot) -> io::Result<(WorldCheckpoint, String)> {
    let target = s.encode(io::sink())?;
    let (next, bytes) = ref2::Prepared::world_step(&base.0, s.id(), target.digest())?;
    Ok((WorldCheckpoint(next), bytes))
}

fn at(records: &[Snapshot], generation: u64) -> io::Result<&Snapshot> {
    let index = records
        .len()
        .checked_sub(usize::try_from(generation).map_err(|_| bad())?)
        .ok_or_else(bad)?;
    records.get(index).ok_or_else(bad)
}

fn check_plan(base: &WorldCheckpoint, records: &[Snapshot], operation: &str) -> io::Result<()> {
    require(
        base.generation() < crate::qlfs::snapshot::MAX_GENERATIONS
            && !records.iter().any(|s| s.id() == operation),
    )
}

fn check_transition(base: &WorldCheckpoint, intended: &WorldCheckpoint) -> io::Result<()> {
    require(base.world() == intended.world() && base.generation() + 1 == intended.generation())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Prepared,
    Commit,
    Witness,
}

impl<'a> WorldJournal<'a> {
    pub fn open(store: &'a StreamingCas, root: &Path) -> io::Result<Self> {
        let mut pins = safe_io::pin(root)?;
        crate::qlfs::private_world::reject_private_ancestry(&pins)?;
        store.ensure_disjoint(&pins)?;
        let proof = safe_io::pin_private_dir(root)?.proof();
        // Generic path pins lack READ_CONTROL. Keep an identity-checked
        // handle for owner and DACL verification on subsequent operations.
        *pins.last_mut().ok_or_else(bad)? = proof.pin(root)?;
        Ok(Self {
            store,
            root: root.into(),
            pins,
            proof,
        })
    }

    fn directory(&self) -> io::Result<&File> {
        let dir = self.pins.last().ok_or_else(bad)?;
        self.proof.verify_handle(dir)?;
        safe_io::check_capture_streams(dir, true)?;
        Ok(dir)
    }

    // Exact names matter even on a case-insensitive filesystem. Crash stages
    // carry unrelated UUIDs and have no authority over the prefix.
    fn inventory(&self, count: usize) -> io::Result<Vec<[bool; 2]>> {
        Ok(self.inventory_with_stages(count)?.0)
    }

    fn inventory_with_stages(&self, count: usize) -> io::Result<(Vec<[bool; 2]>, usize)> {
        let mut present = vec![[false; 2]; count];
        // Independent cursor per scan, including when callers share the journal.
        let scan = self.proof.pin(&self.root)?;
        safe_io::check_capture_streams(&scan, true)?;
        let mut stages = 0;
        safe_io::query_names_at(&scan, |name| {
            let name = name.to_str().ok_or_else(bad)?;
            if let Some(id) = name
                .strip_prefix('.')
                .and_then(|s| s.strip_suffix(".stage"))
            {
                stages += 1;
                require(stages <= 1024)?;
                crate::profile::validate_id(id)?;
                return Ok(true);
            }
            let (number, _) = name.split_once('.').ok_or_else(bad)?;
            let g = number.parse::<u64>().map_err(|_| bad())?;
            let i = usize::try_from(g.checked_sub(1).ok_or_else(bad)?).map_err(|_| bad())?;
            let slot = present.get_mut(i).ok_or_else(bad)?;
            let side = filenames(g)
                .iter()
                .position(|s| s == name)
                .ok_or_else(bad)?;
            require(!slot[side])?;
            slot[side] = true;
            Ok(true)
        })?;
        Ok((present, stages))
    }

    fn records(&self, expected: &WorldCheckpoint) -> io::Result<Vec<Snapshot>> {
        let Some(head) = expected.head()? else {
            return Ok(vec![]);
        };
        let records = history::history(expected.world(), &head, |id| {
            let mut bytes = vec![];
            self.store.copy_verified(id, &mut bytes)?;
            Ok(bytes)
        })?;
        require(records.len() as u64 == expected.generation())?;
        Ok(records)
    }

    fn check_pair(&self, g: u64, bytes: &str, present: [bool; 2]) -> io::Result<()> {
        for (name, exists) in filenames(g).into_iter().zip(present) {
            if exists {
                let file = safe_io::reader_at(self.directory()?, &name)?;
                safe_io::check_capture_streams(&file, false)?;
                let mut actual = vec![];
                file.take(bytes.len() as u64 + 1).read_to_end(&mut actual)?;
                require(actual == bytes.as_bytes())?;
            }
        }
        Ok(())
    }

    fn prefix(
        &self,
        expected: &WorldCheckpoint,
        records: &[Snapshot],
        slots: &[[bool; 2]],
    ) -> io::Result<()> {
        let mut current = WorldCheckpoint::genesis(expected.world())?;
        require(slots.len() == records.len())?;
        for (s, &present) in records.iter().rev().zip(slots) {
            require(present == [true, true])?;
            let (next, data) = step(&current, s)?;
            self.check_pair(next.generation(), &data, present)?;
            current = next;
        }
        require(current == *expected)
    }

    /// Verified newest-first metadata. Historical content availability is
    /// checked separately when comparing or restoring a generation.
    pub fn history(&self, expected: &WorldCheckpoint) -> io::Result<Vec<Snapshot>> {
        Ok(self.history_with_stages(expected)?.0)
    }

    // Readers can use a complete prefix while maintenance must account for
    // every unfinished publication observed in the same enumeration.
    pub(crate) fn history_with_stages(
        &self,
        expected: &WorldCheckpoint,
    ) -> io::Result<(Vec<Snapshot>, usize)> {
        let records = self.records(expected)?;
        let (slots, stages) = self.inventory_with_stages(records.len())?;
        self.prefix(expected, &records, &slots)?;
        Ok((records, stages))
    }

    /// Capture approved public files from an offline world. Uses the immutable
    /// snapshot UUID as the REF2 operation ID. Retain both checkpoints before
    /// commit. Failure may leave unreachable public objects, never a new ref.
    pub fn plan_public(
        &self,
        base: &WorldCheckpoint,
        operation: &str,
        source: &Path,
    ) -> io::Result<WorldCheckpoint> {
        crate::profile::validate_id(operation)?;
        let records = self.history(base)?;
        check_plan(base, &records, operation)?;
        require(source.components().count() <= super::capture::MAX_ROOT_COMPONENTS)?;
        let source_pins = safe_io::pin(source)?;
        disjoint(&self.pins, &source_pins)?;
        let tree = capture_public(self.store, source)?;
        let snapshot = match records.first() {
            None => Snapshot::genesis(base.world(), operation, tree)?,
            Some(parent) => {
                Snapshot::child(parent, &base.head()?.ok_or_else(bad)?, operation, tree)?
            }
        };
        let (next, _) = step(base, &snapshot)?;
        publish_public_snapshot(self.store, &snapshot, &next.head()?.ok_or_else(bad)?)?;
        Ok(next)
    }

    /// Commit or explicitly resume the exact retained plan. Any error after a
    /// write may leave a visible tail. Never infer intent from the journal.
    pub fn commit(&self, base: &WorldCheckpoint, intended: &WorldCheckpoint) -> io::Result<()> {
        self.commit_with(base, intended, |_| Ok(()))
    }

    fn commit_with(
        &self,
        base: &WorldCheckpoint,
        intended: &WorldCheckpoint,
        mut hook: impl FnMut(Phase) -> io::Result<()>,
    ) -> io::Result<()> {
        check_transition(base, intended)?;
        let records = self.records(intended)?;
        let (head, previous) = records.split_first().ok_or_else(bad)?;
        let (next, data) = step(base, head)?;
        require(&next == intended)?;
        let slots = self.inventory(records.len())?;
        let (last, prefix) = slots.split_last().ok_or_else(bad)?;
        self.prefix(base, previous, prefix)?;
        let g = intended.generation();
        self.check_pair(g, &data, *last)?;
        hook(Phase::Prepared)?;
        for ((name, exists), phase) in filenames(g)
            .into_iter()
            .zip(*last)
            .zip([Phase::Commit, Phase::Witness])
        {
            if !exists {
                // A prior successful plan or even a visible commit does not
                // prove that the payload is still recoverable.
                head.verify_public_world(self.store)?;
                self.directory()?;
                storage::install(
                    &self.root,
                    &name,
                    data.as_bytes(),
                    &OperationId(uuid()?),
                    |_| Ok(()),
                )?;
                hook(phase)?;
            }
        }
        self.history(intended)?;
        head.verify_public_world(self.store).map(drop)
    }

    pub fn pin(
        &self,
        expected: &WorldCheckpoint,
        generation: u64,
        label: &str,
    ) -> io::Result<WorldPin> {
        WorldPin::check_label(label)?;
        let target = at(&self.history(expected)?, generation)?.encode(io::sink())?;
        Ok(WorldPin {
            label: label.into(),
            world: expected.world().into(),
            generation,
            target,
        })
    }

    pub fn diff(
        &self,
        expected: &WorldCheckpoint,
        before: u64,
        after: u64,
    ) -> io::Result<Vec<history::Change>> {
        let records = self.history(expected)?;
        let left = at(&records, before)?.verify_public_world(self.store)?;
        let right = at(&records, after)?.verify_public_world(self.store)?;
        history::diff(&left, &right)
    }

    /// Choose a trusted destination outside the live world. No replacement.
    /// Require membership in the exact currently anchored history.
    pub fn restore(
        &self,
        expected: &WorldCheckpoint,
        pin: &WorldPin,
        parent: &Path,
        leaf: &str,
    ) -> Result<RestoreOutcome, RestoreError> {
        let prepare = || -> io::Result<_> {
            let dest = safe_io::pin(parent)?;
            self.store.ensure_disjoint(&dest)?;
            disjoint(&self.pins, &dest)?;
            let records = self.history(expected)?;
            let selected = at(&records, pin.generation)?;
            require(selected.world() == pin.world && selected.encode(io::sink())? == pin.target)?;
            let tree = selected.verify_public_world(self.store)?;
            Ok((dest, tree))
        };
        let (_dest, tree) = prepare().map_err(RestoreError::NotCommitted)?;
        tree::restore::restore_descriptor_with(self.store, &tree, parent, leaf, |_, _| Ok(()))
    }
}

#[cfg(test)]
#[path = "world_journal_tests.rs"]
mod tests;
