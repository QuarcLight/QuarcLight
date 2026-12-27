//! Single-directory QLFS primitives. Caller owns an exclusive trusted root.
//! The ordered committed files are the journal and the sole ref authority.
use super::*;
const LIMIT: usize = 1 << 20;
const MAX_COMMITS: u64 = 4096;

#[cfg(unix)]
fn barrier(root: &Path) -> io::Result<()> {
    std::fs::File::open(root)?.sync_all()
}
#[cfg(windows)]
fn barrier(_: &Path) -> io::Result<()> {
    // No portable directory flush. File write-through and post-rename sync are used;
    // the directory entry and physical-controller durability still need evidence.
    Ok(())
}

fn load_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    crate::safe_io::reader(path)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut buf)?;
    require(buf.len() <= LIMIT)?;
    Ok(buf)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Phase {
    Prepared,
    Staged,
    Verified,
    #[cfg(test)]
    CommitPublished,
    Published,
    Reconciled,
}

pub(super) fn install(
    root: &Path,
    name: &str,
    data: &[u8],
    op: &OperationId,
    mut checkpoint: impl FnMut(Phase) -> io::Result<()>,
) -> io::Result<()> {
    crate::safe_io::storage_leaf(name)?;
    let pins = crate::safe_io::pin(root)?;
    require(data.len() <= LIMIT)?;
    let tmp_name = format!(".{}.stage", op.as_str());
    #[cfg(not(windows))]
    let _pins = pins;
    #[cfg(not(windows))]
    let tmp = root.join(&tmp_name);
    #[cfg(not(windows))]
    let path = root.join(name);
    #[cfg(not(windows))]
    let mut file = std::fs::File::create_new(&tmp)?;
    #[cfg(windows)]
    let parent = pins.last().ok_or_else(bad)?;
    #[cfg(windows)]
    let mut file = crate::safe_io::stage_at(parent, &tmp_name)?;
    let result: io::Result<()> = (|| {
        checkpoint(Phase::Prepared)?;
        file.write_all(data)?;
        file.sync_all()?;

        checkpoint(Phase::Staged)?;
        use std::io::Seek;
        file.rewind()?;
        let mut actual = Vec::new();
        (&mut file)
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut actual)?;
        require(actual == data)?;
        checkpoint(Phase::Verified)?;
        #[cfg(windows)]
        crate::safe_io::publish_at(&file, parent, name)?;
        #[cfg(not(windows))]
        fs::hard_link(&tmp, &path)?;
        Ok(())
    })();
    #[cfg(windows)]
    if result.is_err() {
        crate::safe_io::discard(&file);
    }
    // After a successful handle-based rename, request another file flush before
    // reporting Published. On failure, preserve the newly named file: discard
    // is only for a failed pre-publication stage, not an ambiguous durable rename.
    #[cfg(windows)]
    if result.is_ok() {
        file.sync_all()?;
    }
    drop(file);
    #[cfg(not(windows))]
    let _ = fs::remove_file(tmp);
    result?;
    barrier(root)?;
    checkpoint(Phase::Published)?;
    #[cfg(not(windows))]
    require(load_bytes(&path)? == data)?;
    #[cfg(windows)]
    {
        let mut actual = Vec::new();
        crate::safe_io::reader_at(parent, name)?
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut actual)?;
        require(actual == data)?;
    }
    checkpoint(Phase::Reconciled)
}

#[cfg(windows)]
pub(crate) fn publish_legacy(
    root: &Path,
    name: &str,
    data: &[u8],
    before_publish: impl FnOnce(),
) -> io::Result<()> {
    let mut before = Some(before_publish);
    install(root, name, data, &OperationId(uuid()?), |phase| {
        if phase == Phase::Verified {
            before.take().expect("single verified callback")();
        }
        Ok(())
    })
}

/// Only explicit public bytes may enter this store. Digest is not provenance.
pub fn put_public(root: &Path, bytes: &[u8]) -> io::Result<BlobId> {
    require(bytes.len() <= LIMIT)?;
    let id = BlobId(sha256(bytes));
    let op = OperationId(uuid()?);
    match install(root, &format!("{}.blob", id.as_str()), bytes, &op, |_| {
        Ok(())
    }) {
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            require(public_copy(root, &id)? == bytes)?
        }
        other => other?,
    }
    Ok(id)
}

/// Caller receives an independent copy, never a writable file handle to CAS.
pub fn public_copy(root: &Path, id: &BlobId) -> io::Result<Vec<u8>> {
    let _pins = crate::safe_io::pin(root)?;
    require(digest(id.as_str()))?;
    let bytes = load_bytes(&root.join(format!("{}.blob", id.as_str())))?;
    require(sha256(&bytes) == id.as_str())?;
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub generation: u64,
    pub target: Option<RevisionId>,
}
impl Head {
    fn token(&self) -> String {
        format!(
            "{} {}",
            self.generation,
            self.target.as_ref().map_or("-", RevisionId::as_str)
        )
    }
}
// Every acknowledged generation has a duplicate immutable witness. Missing or
// unequal copies fail closed; total rollback still requires a trusted checkpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryMode {
    Strict,
    Tail,
    Legacy,
}
// A correctly pinned immutable journal may briefly be unavailable while an
// exclusive Windows writer holds the newly published handle. Preserve the
// original OS error as the source; never reclassify permission/corruption errors.
pub(super) fn journal_contention(error: io::Error) -> io::Error {
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(32 | 33)) {
        return Error::new(ErrorKind::WouldBlock, error);
    }
    error
}

type MissingRecords = Vec<(String, String)>;
fn read_chain(root: &Path, id: &str, mode: RecoveryMode) -> io::Result<(Head, MissingRecords)> {
    let _pins = crate::safe_io::pin(root)?;
    validate_id(id)?;
    let prefix = format!("{id}.");
    let mut last = 0;
    crate::safe_io::visit_names(root, &_pins, |name| {
        if let Some(n) = name
            .to_str()
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| {
                s.strip_suffix(".commit")
                    .or_else(|| s.strip_suffix(".witness"))
            })
        {
            let g = n.parse::<u64>().map_err(|_| bad())?;
            require((1..=MAX_COMMITS).contains(&g) && n == g.to_string())?;
            last = last.max(g);
        }
        Ok(true)
    })?;
    let mut head = Head {
        generation: 0,
        target: None,
    };
    let mut incomplete = Vec::new();
    for generation in 1..=last {
        let commit = format!("{id}.{generation}.commit");
        let witness = format!("{id}.{generation}.witness");
        let read_optional = |name: &str| -> io::Result<Option<String>> {
            match read(&root.join(name)) {
                Ok(value) => Ok(Some(value)),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(journal_contention(e)),
            }
        };
        let (a, b) = (read_optional(&commit)?, read_optional(&witness)?);
        let record = match (a, b) {
            (Some(a), Some(b)) => {
                require(a == b)?;
                a
            }
            (Some(record), None)
                if mode == RecoveryMode::Legacy
                    || (mode == RecoveryMode::Tail && generation == last) =>
            {
                incomplete.push((witness, record.clone()));
                record
            }
            (None, Some(record)) if mode == RecoveryMode::Tail && generation == last => {
                incomplete.push((commit, record.clone()));
                record
            }
            (Some(_), None) | (None, Some(_)) if generation == last => {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "incomplete ref publication: explicit reconciliation required",
                ));
            }
            _ => return Err(bad()),
        };
        let fields: Vec<_> = record.split(' ').collect();
        let ["REF1", owner, op, old, previous, next, target] = fields.as_slice() else {
            return Err(bad());
        };
        validate_id(op)?;
        require(
            *owner == id
                && *next == generation.to_string()
                && format!("{old} {previous}") == head.token()
                && digest(target),
        )?;
        if mode == RecoveryMode::Legacy {
            require(open(root, target)?.0.id.as_str() == id)?;
        }
        head = Head {
            generation,
            target: Some(RevisionId(target.to_string())),
        };
    }
    if let Some(rev) = &head.target {
        require(open(root, rev.as_str())?.0.id.as_str() == id)?;
    }
    Ok((head, incomplete))
}

/// Read-only migration gate: validate all old targets and complete witnesses.
pub(super) fn legacy_for_migration(
    root: &Path,
    id: &str,
    generation: &str,
    target: &str,
) -> io::Result<()> {
    let (head, missing) = read_chain(root, id, RecoveryMode::Legacy)?;
    require(
        missing.is_empty()
            && head.generation > 0
            && head.token() == format!("{generation} {target}"),
    )
}
fn recover(root: &Path, id: &str) -> io::Result<Head> {
    read_chain(root, id, RecoveryMode::Strict).map(|(head, _)| head)
}

/// Repair a single incomplete tail using a caller-retained trusted checkpoint.
/// Never repair gaps, mismatched copies, or overwrite an existing record.
pub(super) fn reconcile(
    root: &Path,
    id: &str,
    generation: &str,
    target: &str,
) -> io::Result<String> {
    let _pins = crate::safe_io::pin(root)?;
    let (head, incomplete) = read_chain(root, id, RecoveryMode::Tail)?;
    require(head.token() == format!("{generation} {target}") && head.generation > 0)?;
    require(incomplete.len() <= 1)?;
    for (name, record) in incomplete {
        match install(
            root,
            &name,
            record.as_bytes(),
            &OperationId(uuid()?),
            |_| Ok(()),
        ) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                require(read(&root.join(&name))? == record)?
            }
            other => other?,
        }
    }
    let repaired = recover(root, id)?;
    require(repaired == head)?;
    Ok(repaired.token())
}

/// Upgrade an existing pre-witness REF1 journal, only after the caller
/// independently supplies the known final generation and revision.
/// Preserve all old commits, refuse any gap or mismatched witness.
pub(super) fn witness_legacy(
    root: &Path,
    id: &str,
    generation: &str,
    target: &str,
) -> io::Result<String> {
    let _pins = crate::safe_io::pin(root)?;
    let (head, missing) = read_chain(root, id, RecoveryMode::Legacy)?;
    require(head.generation > 0 && head.token() == format!("{generation} {target}"))?;
    for (name, record) in missing {
        match install(
            root,
            &name,
            record.as_bytes(),
            &OperationId(uuid()?),
            |_| Ok(()),
        ) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                require(read(&root.join(&name))? == record)?
            }
            other => other?,
        }
    }
    let witnessed = recover(root, id)?;
    require(witnessed == head)?;
    Ok(witnessed.token())
}

pub(super) fn current_verified(
    root: &Path,
    id: &str,
    generation: &str,
    target: &str,
) -> io::Result<String> {
    let head = recover(root, id)?.token();
    require(head == format!("{generation} {target}"))?;
    Ok(head)
}

pub(super) fn current(root: &Path, id: &str) -> io::Result<String> {
    Ok(recover(root, id)?.token())
}
pub(super) fn advance(
    root: &Path,
    id: &str,
    g: &str,
    previous: &str,
    target: &str,
) -> io::Result<String> {
    advance_with(root, id, g, previous, target, |_| Ok(()))
}
fn advance_with(
    root: &Path,
    id: &str,
    g: &str,
    previous: &str,
    target: &str,
    mut checkpoint: impl FnMut(Phase) -> io::Result<()>,
) -> io::Result<String> {
    let _pins = crate::safe_io::pin(root)?;
    let head = recover(root, id)?;
    if head.token() != format!("{g} {previous}") {
        return Err(Error::new(ErrorKind::AlreadyExists, "stale ref"));
    }
    require(head.generation < MAX_COMMITS && open(root, target)?.0.id.as_str() == id)?;
    let op = OperationId(uuid()?);
    let next = head.generation + 1;
    let record = format!("REF1 {id} {} {} {next} {target}", op.as_str(), head.token());
    // Two concurrent claimants for the same next generation cannot both link.
    install(
        root,
        &format!("{id}.{next}.commit"),
        record.as_bytes(),
        &op,
        |phase| {
            if phase == Phase::Published {
                #[cfg(test)]
                checkpoint(Phase::CommitPublished)?;
                install(
                    root,
                    &format!("{id}.{next}.witness"),
                    record.as_bytes(),
                    &OperationId(uuid()?),
                    |_| Ok(()),
                )?;
            }
            checkpoint(phase)
        },
    )
    .map_err(journal_contention)?;
    Ok(format!("{next} {target}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dir() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(uuid().unwrap());
        fs::create_dir(&p).unwrap();
        p
    }
    #[test]
    fn storage_publication_rejects_unsafe_leaf_before_writing() {
        let parent = dir();
        let p = parent.join("root");
        fs::create_dir(&p).unwrap();
        let outside = parent.join("outside");
        let absolute = outside.to_str().unwrap();
        for name in [
            "../outside",
            "..\\outside",
            absolute,
            "nested/file",
            "nested\\file",
            "",
            ".",
            "..",
            "name:stream",
            "CON.txt",
            "AUX",
            "COM1.dat",
            "LPT9.txt",
            "name.",
            "name ",
            "foo\0bar",
            "foo\nbar",
            "a?b",
        ] {
            let op = OperationId(uuid().unwrap());
            let result = install(&p, name, b"test fixture", &op, |_| Ok(()));
            assert_eq!(
                result.unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{name:?}"
            );
            assert!(!outside.exists(), "outside root modified");
            assert_eq!(
                fs::read_dir(&p).unwrap().count(),
                0,
                "stage created for {name:?}"
            );
        }
        let op = OperationId(uuid().unwrap());
        install(&p, "ordinary-test.qlmanifest", b"known", &op, |_| Ok(())).unwrap();
        assert_eq!(
            fs::read(p.join("ordinary-test.qlmanifest")).unwrap(),
            b"known"
        );
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn cas_detects_corruption() {
        let p = dir();
        let id = put_public(&p, b"demo").unwrap();
        let mut independent = public_copy(&p, &id).unwrap();
        independent[0] = 0;
        assert_eq!(public_copy(&p, &id).unwrap(), b"demo");
        fs::write(p.join(format!("{}.blob", id.as_str())), b"evil").unwrap();
        assert!(public_copy(&p, &id).is_err());
        assert!(put_public(&p, b"demo").is_err());
        fs::remove_dir_all(p).unwrap();
    }
    #[test]
    fn injection() {
        let p = dir();
        let op = OperationId(uuid().unwrap());
        for phase in [
            Phase::Prepared,
            Phase::Staged,
            Phase::Verified,
            Phase::Published,
            Phase::Reconciled,
        ] {
            let name = format!("{phase:?}");
            let r = install(&p, &name, b"complete", &op, |s| {
                if s == phase {
                    Err(Error::other("injected"))
                } else {
                    Ok(())
                }
            });
            assert!(r.is_err());
            if matches!(phase, Phase::Published | Phase::Reconciled) {
                assert_eq!(fs::read(p.join(name)).unwrap(), b"complete");
            } else {
                assert!(!p.join(name).exists());
            }
        }
        fs::remove_dir_all(p).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn published_record_locked_by_writer_is_retryable_not_corruption() {
        let p = dir();
        let r = p.to_str().unwrap();
        let a = execute(&["create", r, "A", "en"]).unwrap();
        let id = open(&p, &a).unwrap().0.id;
        let owner = id.as_str();
        let b = execute(&["rename", r, &a, "B"]).unwrap();
        advance(&p, owner, "0", "-", &a).unwrap();
        let record = format!("REF1 {owner} {} 1 {a} 2 {b}", uuid().unwrap());
        let stage = p.join(".locked-stage");
        let mut file = crate::safe_io::stage(&stage).unwrap();
        file.write_all(record.as_bytes()).unwrap();
        file.sync_all().unwrap();
        let commit = p.join(format!("{owner}.2.commit"));
        crate::safe_io::publish(&file, &commit).unwrap();
        assert_eq!(
            journal_contention(Error::from_raw_os_error(5)).raw_os_error(),
            Some(5)
        );
        let raw = read(&commit).unwrap_err();
        assert_eq!(raw.raw_os_error(), Some(32));
        let denied = advance(&p, owner, "1", &a, &b).unwrap_err();
        assert_eq!(denied.kind(), ErrorKind::WouldBlock, "{denied:?}");
        drop(file);
        assert_eq!(
            current(&p, owner).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        fs::write(p.join(format!("{owner}.2.witness")), record).unwrap();
        assert_eq!(current(&p, owner).unwrap(), format!("2 {b}"));
        assert_eq!(
            advance(&p, owner, "1", &a, &b).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        fs::remove_dir_all(p).unwrap();
    }

    #[test]
    #[ignore = "repeat race in an isolated lab"]
    fn concurrent_and_aba_stress() {
        for _ in 0..64 {
            concurrent_and_aba();
        }
    }

    #[test]
    fn concurrent_and_aba() {
        let p = dir();
        let r = p.to_str().unwrap();
        let a = execute(&["create", r, "A", "en"]).unwrap();
        let id = open(&p, &a).unwrap().0.id;
        let b = execute(&["rename", r, &a, "B"]).unwrap();
        let owner = id.as_str();
        advance(&p, owner, "0", "-", &a).unwrap();
        std::thread::scope(|s| {
            let run = || advance(&p, owner, "1", &a, &b);
            let x = s.spawn(run);
            let y = s.spawn(run);
            let results = [x.join().unwrap(), y.join().unwrap()];
            assert_eq!(
                results.iter().filter(|v| v.is_ok()).count(),
                1,
                "{results:?}"
            );
            assert!(
                results.iter().any(|v| v.as_ref().is_err_and(|e| matches!(
                    e.kind(),
                    ErrorKind::AlreadyExists | ErrorKind::WouldBlock
                ))),
                "race outcomes: {results:?}"
            );
        });
        assert_eq!(current(&p, owner).unwrap(), format!("2 {b}"));
        advance(&p, owner, "2", &b, &a).unwrap();
        assert_eq!(current(&p, owner).unwrap(), format!("3 {a}"));
        assert!(advance(&p, owner, "1", &a, &b).is_err());
        fs::remove_file(p.join(format!("{owner}.2.commit"))).unwrap();
        assert!(current(&p, owner).is_err());
        fs::remove_dir_all(p).unwrap();
    }
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod recovery_tests;

/// Only opaque, already protected vault records. The caller owns a private root.
pub(crate) fn persist_record(root: &Path, record: &[u8]) -> io::Result<String> {
    require(!record.is_empty() && record.len() <= 4096)?;
    let id = sha256(record);
    install(
        root,
        &format!("{id}.qlkey"),
        record,
        &OperationId(uuid()?),
        |_| Ok(()),
    )?;
    Ok(id)
}
pub(crate) fn read_record(root: &Path, id: &str) -> io::Result<Vec<u8>> {
    require(digest(id))?;
    let _pins = crate::safe_io::pin(root)?;
    let mut bytes = Vec::new();
    crate::safe_io::reader(&root.join(format!("{id}.qlkey")))?
        .take(4097)
        .read_to_end(&mut bytes)?;
    require((1..=4096).contains(&bytes.len()) && sha256(&bytes) == id)?;
    Ok(bytes)
}

#[cfg(test)]
#[path = "regression_tests.rs"]
mod regression_tests;
