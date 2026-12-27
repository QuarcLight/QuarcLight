//! Offline public world history and verified file-level restore.
#[cfg(windows)]
#[path = "world_capture.rs"]
mod capture;
#[cfg(windows)]
pub use capture::capture_public;
#[path = "world_history.rs"]
pub mod history;

#[cfg(windows)]
pub(super) fn disjoint(left: &[std::fs::File], right: &[std::fs::File]) -> std::io::Result<()> {
    use crate::safe_io::directory_key;
    for (root, chain) in [(left, right), (right, left)] {
        let key = directory_key(root.last().ok_or_else(super::bad)?)?;
        for dir in chain {
            super::require(directory_key(dir)? != key)?;
        }
    }
    Ok(())
}
use super::{bad, ref2, require, snapshot::SNAPSHOT_BYTES, stream_cas::StreamBlob};
use std::io;

/// A caller-retained WorldGit anchor. Parsing checks syntax only.
/// Keep the trusted value outside both the journal and the public store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorldCheckpoint(ref2::Checkpoint);

impl WorldCheckpoint {
    pub fn genesis(world: &str) -> io::Result<Self> {
        ref2::Checkpoint::genesis(world).map(Self)
    }

    pub fn world(&self) -> &str {
        self.0.owner()
    }

    pub fn generation(&self) -> u64 {
        self.0.generation()
    }

    pub fn head(&self) -> io::Result<Option<StreamBlob>> {
        self.0
            .target()
            .map(|d| StreamBlob::from_parts(d, SNAPSHOT_BYTES as u64))
            .transpose()
    }

    pub fn encode(&self) -> String {
        format!("QLWG1 {} {}", self.world(), self.0.token())
    }

    pub fn parse(text: &str) -> io::Result<Self> {
        require(text.len() <= 179)?;
        let mut fields = text.split(' ');
        require(fields.next() == Some("QLWG1"))?;
        let mut field = || fields.next().ok_or_else(bad);
        let checkpoint = Self(ref2::Checkpoint::parse(
            field()?,
            field()?,
            field()?,
            field()?,
        )?);
        require(checkpoint.encode() == text)?;
        Ok(checkpoint)
    }
}

#[cfg(windows)]
#[path = "world_journal.rs"]
mod journal;
#[cfg(windows)]
pub use journal::{create_journal, WorldJournal};

/// A named, externally retained reference to a specific QLSP. The label
/// is display metadata. It is never interpreted as a file path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorldPin {
    label: String,
    world: String,
    generation: u64,
    target: StreamBlob,
}

impl WorldPin {
    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn world(&self) -> &str {
        &self.world
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn target(&self) -> &StreamBlob {
        &self.target
    }

    pub fn encode(&self) -> String {
        format!(
            "QLWP1 {} {} {} {}",
            self.label,
            self.world,
            self.generation,
            self.target.digest()
        )
    }

    pub fn parse(text: &str) -> io::Result<Self> {
        require(text.len() <= 179)?;
        let parts: Vec<_> = text.split(' ').collect();
        let ["QLWP1", label, world, generation, target] = parts.as_slice() else {
            return Err(bad());
        };
        Self::check_label(label)?;
        crate::profile::validate_id(world)?;
        let pin = Self {
            label: (*label).into(),
            world: (*world).into(),
            generation: generation.parse().map_err(|_| bad())?,
            target: StreamBlob::from_parts(target, SNAPSHOT_BYTES as u64)?,
        };
        require(
            (1..=super::snapshot::MAX_GENERATIONS).contains(&pin.generation)
                && pin.encode() == text,
        )?;
        Ok(pin)
    }

    fn check_label(label: &str) -> io::Result<()> {
        require(label.len() <= 64)?;
        crate::safe_io::storage_leaf(label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const W: &str = "11111111-1111-4111-8111-111111111111";
    #[test]
    fn closed_checkpoint_and_pin_grammar() {
        let g = WorldCheckpoint::genesis(W).unwrap();
        assert_eq!(
            g.encode(),
            format!(
                "QLWG1 {W} 0 - eb291b21282cbd6958c706bdb7f3219480f976198d39133c5e6bfb77d5bde244"
            )
        );
        assert_eq!(WorldCheckpoint::parse(&g.encode()).unwrap(), g);
        let hash = "a".repeat(64);
        let text = format!("QLWG1 {W} 100000 {hash} {hash}");
        assert_eq!(WorldCheckpoint::parse(&text).unwrap().encode(), text);
        let tag = format!("QLWP1 {} {W} 100000 {hash}", "a".repeat(64));
        let pin = WorldPin::parse(&tag).unwrap();
        assert_eq!(pin.encode(), tag);
        assert_eq!(pin.world(), W);
        assert_eq!(pin.label(), "a".repeat(64));
        assert_eq!(pin.generation(), 100000);
        assert_eq!(pin.target().size(), 200);
        for (a, b) in [
            ("100000", "01"),
            ("100000", "0"),
            ("100000", "100001"),
            ("1 ", "1  "),
            ("QL", "XX"),
            (W, "bad"),
        ] {
            assert!(WorldCheckpoint::parse(&text.replace(a, b)).is_err());
            assert!(WorldPin::parse(&tag.replace(a, b)).is_err());
        }
        for i in 0..tag.len() {
            assert!(WorldPin::parse(&tag[..i]).is_err());
        }
        for i in 0..text.len() {
            assert!(WorldCheckpoint::parse(&text[..i]).is_err());
        }
    }
}
