//! REF2: hash-linked immutable journal with caller-retained checkpoints.
//! No local untrusted head is an authority; actual anchor storage is a caller responsibility.
use super::*;
use std::collections::HashSet;

const MAX_GENERATIONS: u64 = 100_000;
const RECORD_DOMAIN: &str = "QLFS:REF2:record:v1\0";
const GENESIS_DOMAIN: &str = "QLFS:REF2:genesis:v1\0";

fn generation(text: &str) -> io::Result<u64> {
    let value = text.parse::<u64>().map_err(|_| bad())?;
    require(text == value.to_string() && value <= MAX_GENERATIONS)?;
    Ok(value)
}

fn stale() -> Error {
    Error::new(
        ErrorKind::AlreadyExists,
        "REF2 checkpoint does not match the journal",
    )
}

/// Retain this value independently of the directory being verified.
/// It identifies a particular owner, generation, revision and entire record prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    owner: String,
    generation: u64,
    target: Option<RevisionId>,
    link: String,
}
impl Checkpoint {
    pub fn genesis(owner: &str) -> io::Result<Self> {
        validate_id(owner)?;
        Ok(Self {
            owner: owner.to_owned(),
            generation: 0,
            target: None,
            link: sha256(format!("{GENESIS_DOMAIN}{owner}").as_bytes()),
        })
    }
    pub fn parse(owner: &str, number: &str, target: &str, link: &str) -> io::Result<Self> {
        validate_id(owner)?;
        let g = generation(number)?;
        if g == 0 {
            let expected = Self::genesis(owner)?;
            require(target == "-" && link == expected.link)?;
            return Ok(expected);
        }
        require(digest(target) && digest(link))?;
        Ok(Self {
            owner: owner.to_owned(),
            generation: g,
            target: Some(RevisionId(target.to_owned())),
            link: link.to_owned(),
        })
    }
    pub fn owner(&self) -> &str {
        &self.owner
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn target(&self) -> Option<&str> {
        self.target.as_ref().map(RevisionId::as_str)
    }
    pub fn record_hash(&self) -> &str {
        &self.link
    }
    /// CLI token; the caller must retain the owner alongside this token.
    pub fn token(&self) -> String {
        format!(
            "{} {} {}",
            self.generation,
            self.target().unwrap_or("-"),
            self.link
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    Native,
    LegacyBaseline(u64),
}
impl Origin {
    fn token(&self) -> String {
        match self {
            Self::Native => "native".into(),
            Self::LegacyBaseline(g) => format!("legacy-{g}"),
        }
    }
    fn parse(text: &str, g: u64) -> io::Result<Self> {
        if text == "native" {
            return Ok(Self::Native);
        }
        let legacy = text.strip_prefix("legacy-").ok_or_else(bad)?;
        let n = generation(legacy)?;
        require(g == 1 && (1..=4096).contains(&n))?;
        Ok(Self::LegacyBaseline(n))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    owner: String,
    generation: u64,
    operation: String,
    previous: String,
    target: RevisionId,
    origin: Origin,
}
impl Record {
    fn encode(&self) -> String {
        format!(
            "REF2 {} {} {} {} {} {}",
            self.owner,
            self.generation,
            self.operation,
            self.previous,
            self.target.as_str(),
            self.origin.token()
        )
    }
    fn decode(text: &str) -> io::Result<Self> {
        let parts: Vec<_> = text.split(' ').collect();
        let ["REF2", owner, number, operation, previous, target, origin] = parts.as_slice() else {
            return Err(bad());
        };
        validate_id(owner)?;
        validate_id(operation)?;
        let g = generation(number)?;
        require(g > 0 && digest(previous) && digest(target))?;
        let record = Self {
            owner: (*owner).to_owned(),
            generation: g,
            operation: (*operation).to_owned(),
            previous: (*previous).to_owned(),
            target: RevisionId((*target).to_owned()),
            origin: Origin::parse(origin, g)?,
        };
        require(record.encode() == text)?;
        Ok(record)
    }
    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            owner: self.owner.clone(),
            generation: self.generation,
            target: Some(self.target.clone()),
            link: sha256(format!("{RECORD_DOMAIN}{}", self.encode()).as_bytes()),
        }
    }
}

/// A deterministic proposal. Retain its checkpoint before publication, so a partial
/// publication can be reconciled using independently known intent.
#[derive(Debug, Clone)]
pub struct Prepared {
    base: Checkpoint,
    record: Record,
    next: Checkpoint,
}
impl Prepared {
    /// WorldGit uses native REF2 encoding in a dedicated directory. The
    /// snapshot UUID is the operation and its QLSP digest is the target.
    #[cfg(windows)]
    pub(super) fn world_step(
        base: &Checkpoint,
        operation: &str,
        snapshot: &str,
    ) -> io::Result<(Checkpoint, String)> {
        let p = Self::build(base, operation, snapshot, Origin::Native)?;
        Ok((p.next, p.record.encode()))
    }

    pub(super) fn initial(owner: &str, operation: &str, revision: &str) -> io::Result<Self> {
        Self::build(
            &Checkpoint::genesis(owner)?,
            operation,
            revision,
            Origin::Native,
        )
    }

    #[cfg(windows)]
    pub(super) fn journal_files(&self) -> ((String, String), String) {
        (
            names(self.next.owner(), self.next.generation()),
            self.record.encode(),
        )
    }

    fn build(
        base: &Checkpoint,
        operation: &str,
        revision: &str,
        origin: Origin,
    ) -> io::Result<Self> {
        validate_id(operation)?;
        require(digest(revision) && base.generation < MAX_GENERATIONS)?;
        let g = base.generation + 1;
        let record = Record {
            owner: base.owner.clone(),
            generation: g,
            operation: operation.into(),
            previous: base.link.clone(),
            target: RevisionId(revision.into()),
            origin,
        };
        require(Record::decode(&record.encode())? == record)?;
        let next = record.checkpoint();
        Ok(Self {
            base: base.clone(),
            record,
            next,
        })
    }
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.next
    }
}

fn names(owner: &str, g: u64) -> (String, String) {
    (
        format!("{owner}.{g}.ref2.commit"),
        format!("{owner}.{g}.ref2.witness"),
    )
}

fn read_optional(root: &Path, name: &str) -> io::Result<Option<String>> {
    match read(&root.join(name)) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage::journal_contention(error)),
    }
}

fn verify_target(root: &Path, owner: &str, target: &str) -> io::Result<()> {
    require(open(root, target)?.0.id.as_str() == owner)
}

#[derive(Debug)]
struct Scan {
    head: Checkpoint,
    missing: Option<(String, String)>,
    operations: HashSet<String>,
}

/// First implementation verifies the entire prefix; do not silently treat a cached
/// head as a historical-integrity proof. Segmented/proved checkpoints are future work.
fn scan(root: &Path, owner: &str, allow_incomplete_tail: bool) -> io::Result<Scan> {
    let _pins = crate::safe_io::pin(root)?;
    let mut head = Checkpoint::genesis(owner)?;
    let prefix = format!("{owner}.");
    let mut last = 0;
    crate::safe_io::visit_names(root, &_pins, |name| {
        let Some(rest) = name.to_str().and_then(|s| s.strip_prefix(&prefix)) else {
            return Ok(true);
        };
        if let Some(number) = rest
            .strip_suffix(".ref2.commit")
            .or_else(|| rest.strip_suffix(".ref2.witness"))
        {
            let g = generation(number)?;
            require(g > 0)?;
            last = last.max(g);
        } else if rest.ends_with(".commit") || rest.ends_with(".witness") {
            // The same identity may not mix REF1 and REF2 journals in a root.
            return Err(bad());
        }
        Ok(true)
    })?;
    let mut missing = None;
    let mut targets = HashSet::new();
    let mut operations = HashSet::new();
    for g in 1..=last {
        let (commit_name, witness_name) = names(owner, g);
        let a = read_optional(root, &commit_name)?;
        let b = read_optional(root, &witness_name)?;
        let value = match (a, b) {
            (Some(a), Some(b)) => {
                require(a == b)?;
                a
            }
            (Some(a), None) if allow_incomplete_tail && g == last => {
                missing = Some((witness_name, a.clone()));
                a
            }
            (None, Some(b)) if allow_incomplete_tail && g == last => {
                missing = Some((commit_name, b.clone()));
                b
            }
            (Some(_), None) | (None, Some(_)) if g == last => return Err(stale()),
            _ => return Err(bad()),
        };
        let record = Record::decode(&value)?;
        require(record.owner == owner && record.generation == g && record.previous == head.link)?;
        require(operations.insert(record.operation.clone()))?;
        if targets.insert(record.target.as_str().to_owned()) {
            verify_target(root, owner, record.target.as_str())?;
        }
        head = record.checkpoint();
    }
    Ok(Scan {
        head,
        missing,
        operations,
    })
}

/// Verify a complete journal against an externally retained checkpoint, not a head
/// supplied by the journal itself.
pub fn verify(root: &Path, expected: &Checkpoint) -> io::Result<Checkpoint> {
    let actual = scan(root, &expected.owner, false)?.head;
    require(&actual == expected)?;
    Ok(actual)
}

/// Plan only after verifying the last independently retained checkpoint.
pub fn prepare(
    root: &Path,
    base: &Checkpoint,
    operation: &str,
    revision: &str,
) -> io::Result<Prepared> {
    let _pins = crate::safe_io::pin(root)?;
    let scanned = scan(root, &base.owner, false)?;
    require(&scanned.head == base && !scanned.operations.contains(operation))?;
    verify_target(root, &base.owner, revision)?;
    Prepared::build(base, operation, revision, Origin::Native)
}

/// Commit exactly the caller-retained proposal. At most one different proposal
/// can publish the next immutable commit file. A retry of the same fully published
/// proposal succeeds; incomplete publication requires explicit reconciliation.
pub fn commit(root: &Path, prepared: &Prepared, intended: &Checkpoint) -> io::Result<Checkpoint> {
    require(prepared.record.origin == Origin::Native)?;
    commit_with(root, prepared, intended, |_| Ok(()))
}
fn commit_with(
    root: &Path,
    prepared: &Prepared,
    intended: &Checkpoint,
    mut phase: impl FnMut(storage::Phase) -> io::Result<()>,
) -> io::Result<Checkpoint> {
    let _pins = crate::safe_io::pin(root)?;
    require(&prepared.next == intended)?;
    let scanned = scan(root, &prepared.base.owner, false)?;
    let actual = scanned.head;
    if actual == prepared.next {
        return Ok(actual);
    }
    if actual != prepared.base {
        return Err(stale());
    }
    require(!scanned.operations.contains(&prepared.record.operation))?;
    verify_target(root, &prepared.base.owner, prepared.record.target.as_str())?;
    let (commit_name, witness_name) = names(&prepared.base.owner, prepared.next.generation);
    let data = prepared.record.encode();
    // Stage nonce is distinct from logical operation ID, allowing a harmless
    // abandoned private stage to remain without blocking an exact logical retry.
    storage::install(
        root,
        &commit_name,
        data.as_bytes(),
        &OperationId(uuid()?),
        |p| {
            if p == storage::Phase::Published {
                #[cfg(test)]
                phase(storage::Phase::CommitPublished)?;
                storage::install(
                    root,
                    &witness_name,
                    data.as_bytes(),
                    &OperationId(uuid()?),
                    |_| Ok(()),
                )?;
            }
            phase(p)
        },
    )
    .map_err(storage::journal_contention)?;
    verify(root, intended)
}

/// Repair only the final single absent copy, when the entire prospective chain
/// matches a previously retained intended checkpoint. Never guess missing data.
pub fn reconcile(root: &Path, intended: &Checkpoint) -> io::Result<Checkpoint> {
    reconcile_with(root, intended, |root, name, data| {
        storage::install(root, name, data.as_bytes(), &OperationId(uuid()?), |_| {
            Ok(())
        })
    })
}

fn reconcile_with(
    root: &Path,
    intended: &Checkpoint,
    publish: impl FnOnce(&Path, &str, &str) -> io::Result<()>,
) -> io::Result<Checkpoint> {
    let _pins = crate::safe_io::pin(root)?;
    require(intended.generation > 0)?;
    let scanned = scan(root, &intended.owner, true)?;
    require(&scanned.head == intended)?;
    if let Some((name, data)) = scanned.missing {
        match publish(root, &name, &data) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                require(read(&root.join(&name))? == data)?
            }
            other => other?,
        }
    }
    verify(root, intended)
}

/// Validate a legacy source and destination against a claimed baseline without
/// changing either root. Legacy history is not retrospectively authenticated.
fn migration_source(source: &Path, destination: &Path, prepared: &Prepared) -> io::Result<()> {
    let Origin::LegacyBaseline(g) = prepared.record.origin else {
        return Err(bad());
    };
    let a = source.canonicalize()?;
    let b = destination.canonicalize()?;
    require(a != b && !a.starts_with(&b) && !b.starts_with(&a))?;
    storage::legacy_for_migration(
        source,
        &prepared.base.owner,
        &g.to_string(),
        prepared.record.target.as_str(),
    )
}

/// Read-only proposal for a separate new REF2 root. The caller retains its
/// intended checkpoint before the verified profile copy and commit.
pub fn prepare_migration(
    source: &Path,
    destination: &Path,
    owner: &str,
    legacy_generation: &str,
    legacy_revision: &str,
    operation: &str,
) -> io::Result<Prepared> {
    let _source_pins = crate::safe_io::pin(source)?;
    let _destination_pins = crate::safe_io::pin(destination)?;
    let base = Checkpoint::genesis(owner)?;
    let g = generation(legacy_generation)?;
    let p = Prepared::build(&base, operation, legacy_revision, Origin::LegacyBaseline(g))?;
    migration_source(source, destination, &p)?;
    verify(destination, &base)?;
    Ok(p)
}

/// Copy only after the intended anchor and legacy source are checked. Never
/// overwrite the source or silently mix the two journal formats.
pub fn commit_migration(
    source: &Path,
    destination: &Path,
    prepared: &Prepared,
    intended: &Checkpoint,
) -> io::Result<Checkpoint> {
    let _source_pins = crate::safe_io::pin(source)?;
    let _destination_pins = crate::safe_io::pin(destination)?;
    require(&prepared.next == intended)?;
    migration_source(source, destination, prepared)?;
    let actual = scan(destination, &prepared.base.owner, false)?.head;
    if actual == prepared.next {
        return Ok(actual);
    }
    if actual != prepared.base {
        return Err(stale());
    }
    let revision = prepared.record.target.as_str();
    let copied = execute(&[
        "transfer",
        source.to_str().ok_or_else(bad)?,
        revision,
        destination.to_str().ok_or_else(bad)?,
    ])?;
    require(copied == revision)?;
    verify_target(destination, &prepared.base.owner, revision)?;
    commit_with(destination, prepared, intended, |_| Ok(()))
}

pub const HELP: &str = "identity ref2-genesis UUID\nidentity ref2-verify ROOT UUID GENERATION REV_OR_DASH HASH\nidentity ref2-plan ROOT UUID GENERATION PREV_OR_DASH HASH OP_UUID REV\nidentity ref2-commit ROOT UUID GENERATION PREV_OR_DASH HASH OP_UUID REV INTENDED_HASH\nidentity ref2-reconcile ROOT UUID GENERATION REV HASH\nidentity ref2-migrate-plan SOURCE DEST UUID LEGACY_GENERATION LEGACY_REV OP_UUID\nidentity ref2-migrate-commit SOURCE DEST UUID LEGACY_GENERATION LEGACY_REV OP_UUID INTENDED_HASH";

pub(super) fn cli(args: &[&str]) -> io::Result<String> {
    match args {
        ["ref2-genesis", owner] => Ok(Checkpoint::genesis(owner)?.token()),
        ["ref2-verify", root, owner, g, target, hash] => {
            Ok(verify(Path::new(root), &Checkpoint::parse(owner, g, target, hash)?)?.token())
        }
        ["ref2-plan", root, owner, g, target, hash, op, revision] => Ok(prepare(
            Path::new(root),
            &Checkpoint::parse(owner, g, target, hash)?,
            op,
            revision,
        )?
        .checkpoint()
        .token()),
        ["ref2-commit", root, owner, g, target, hash, op, revision, next_hash] => {
            let base = Checkpoint::parse(owner, g, target, hash)?;
            let p = Prepared::build(&base, op, revision, Origin::Native)?;
            let intended =
                Checkpoint::parse(owner, &p.next.generation.to_string(), revision, next_hash)?;
            Ok(commit(Path::new(root), &p, &intended)?.token())
        }
        ["ref2-reconcile", root, owner, g, revision, hash] => Ok(reconcile(
            Path::new(root),
            &Checkpoint::parse(owner, g, revision, hash)?,
        )?
        .token()),
        ["ref2-migrate-plan", src, dst, owner, old_g, revision, op] => {
            Ok(
                prepare_migration(Path::new(src), Path::new(dst), owner, old_g, revision, op)?
                    .checkpoint()
                    .token(),
            )
        }
        ["ref2-migrate-commit", src, dst, owner, old_g, revision, op, next_hash] => {
            let base = Checkpoint::genesis(owner)?;
            let p = Prepared::build(
                &base,
                op,
                revision,
                Origin::LegacyBaseline(generation(old_g)?),
            )?;
            let intended = Checkpoint::parse(owner, "1", revision, next_hash)?;
            Ok(commit_migration(Path::new(src), Path::new(dst), &p, &intended)?.token())
        }
        _ => Err(bad()),
    }
}

#[cfg(test)]
#[path = "ref2_tests.rs"]
mod tests;
