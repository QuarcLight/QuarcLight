use super::*;

struct Fixture(std::path::PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("qlfs-ref2-{}", uuid().unwrap()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn root(&self) -> &Path {
        &self.0
    }
    fn identity(&self, name: &str) -> (String, String) {
        let revision = execute(&["create", self.0.to_str().unwrap(), name, "ru"]).unwrap();
        let id = open(&self.0, &revision).unwrap().0.id.as_str().to_owned();
        (id, revision)
    }
    fn rename(&self, revision: &str, nickname: &str) -> String {
        execute(&["rename", self.0.to_str().unwrap(), revision, nickname]).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn append(f: &Fixture, anchor: &Checkpoint, revision: &str) -> Checkpoint {
    let p = prepare(f.root(), anchor, &uuid().unwrap(), revision).unwrap();
    let next = p.checkpoint().clone();
    assert_eq!(commit(f.root(), &p, &next).unwrap(), next);
    next
}

#[test]
fn hash_linked_history_rejects_rewritten_intermediate_even_if_tip_target_same() {
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let b = f.rename(&a, "B");
    let alt = f.rename(&a, "OtherB");
    let c = f.rename(&a, "C");
    let genesis = Checkpoint::genesis(&id).unwrap();
    let a_head = append(&f, &genesis, &a);
    let b_head = append(&f, &a_head, &b);
    let c_head = append(&f, &b_head, &c);
    let op_b = uuid().unwrap();
    let op_c = uuid().unwrap();
    let altered_b = Prepared::build(&a_head, &op_b, &alt, Origin::Native).unwrap();
    let altered_c = Prepared::build(altered_b.checkpoint(), &op_c, &c, Origin::Native).unwrap();
    for p in [&altered_b, &altered_c] {
        let (commit_name, witness_name) = names(&id, p.next.generation);
        fs::write(f.root().join(commit_name), p.record.encode()).unwrap();
        fs::write(f.root().join(witness_name), p.record.encode()).unwrap();
    }
    // Structural consistency and final profile are still valid but the independently
    // retained chain tip authenticates the originally acknowledged history.
    assert!(verify(f.root(), &c_head).is_err());
    assert!(verify(f.root(), altered_c.checkpoint()).is_ok());
}

#[test]
fn append_requires_exact_anchor_and_intended_digest() {
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let genesis = Checkpoint::genesis(&id).unwrap();
    let p = prepare(f.root(), &genesis, &uuid().unwrap(), &a).unwrap();
    let b = f.rename(&a, "B");
    let other = Prepared::build(&genesis, &uuid().unwrap(), &b, Origin::Native).unwrap();
    assert!(commit(f.root(), &p, other.checkpoint()).is_err());
    assert_eq!(verify(f.root(), &genesis).unwrap(), genesis);
    let next = p.checkpoint().clone();
    assert_eq!(commit(f.root(), &p, &next).unwrap(), next);
    assert_eq!(commit(f.root(), &p, &next).unwrap(), next);
    assert!(commit(f.root(), &other, other.checkpoint()).is_err());
    assert!(verify(f.root(), &genesis).is_err());
}

#[test]
fn refuses_total_rollback_and_old_format_fallback() {
    let f = Fixture::new();
    let (id, a) = f.identity("Before");
    let genesis = Checkpoint::genesis(&id).unwrap();
    let head = append(&f, &genesis, &a);
    assert!(storage::current(f.root(), &id).is_err());
    assert!(storage::advance(f.root(), &id, "0", "-", &a).is_err());
    let (commit_name, witness_name) = names(&id, 1);
    fs::remove_file(f.root().join(&commit_name)).unwrap();
    fs::remove_file(f.root().join(&witness_name)).unwrap();
    assert!(verify(f.root(), &head).is_err());
    assert!(reconcile(f.root(), &head).is_err());
}

#[test]
fn partial_tail_repairs_only_with_independent_intended_checkpoint() {
    for missing_commit in [false, true] {
        let f = Fixture::new();
        let (id, a) = f.identity("A");
        let genesis = Checkpoint::genesis(&id).unwrap();
        let p = prepare(f.root(), &genesis, &uuid().unwrap(), &a).unwrap();
        let next = p.checkpoint().clone();
        let (commit_name, witness_name) = names(&id, 1);
        let present = if missing_commit {
            witness_name
        } else {
            commit_name
        };
        fs::write(f.root().join(present), p.record.encode()).unwrap();
        assert!(verify(f.root(), &next).is_err());
        assert!(reconcile(f.root(), &genesis).is_err());
        let different = Prepared::build(&genesis, &uuid().unwrap(), &a, Origin::Native).unwrap();
        assert!(reconcile(f.root(), different.checkpoint()).is_err());
        assert_eq!(reconcile(f.root(), &next).unwrap(), next);
        assert_eq!(verify(f.root(), &next).unwrap(), next);
    }
}

#[test]
fn concurrent_distinct_claimants_only_one_acknowledged() {
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let genesis = Checkpoint::genesis(&id).unwrap();
    let b = f.rename(&a, "B");
    let p = prepare(f.root(), &genesis, &uuid().unwrap(), &a).unwrap();
    let q = prepare(f.root(), &genesis, &uuid().unwrap(), &b).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let outcomes = std::thread::scope(|s| {
        let t = s.spawn(|| {
            barrier.wait();
            commit(f.root(), &p, p.checkpoint())
        });
        barrier.wait();
        let q_result = commit(f.root(), &q, q.checkpoint());
        (t.join().unwrap(), q_result)
    });
    let (a, b) = outcomes;
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    let winner = a.or(b).unwrap();
    assert_eq!(verify(f.root(), &winner).unwrap(), winner);
}

#[test]
fn migration_copies_verified_head_into_separate_root_with_explicit_baseline() {
    let src = Fixture::new();
    let dest = Fixture::new();
    let (id, a) = src.identity("Old");
    storage::advance(src.root(), &id, "0", "-", &a).unwrap();
    let b = src.rename(&a, "Latest");
    storage::advance(src.root(), &id, "1", &a, &b).unwrap();
    let op = uuid().unwrap();
    let p = prepare_migration(src.root(), dest.root(), &id, "2", &b, &op).unwrap();
    assert_eq!(p.record.origin, Origin::LegacyBaseline(2));
    assert_eq!(p.checkpoint().generation, 1);
    assert_eq!(storage::current(src.root(), &id).unwrap(), format!("2 {b}"));
    let next = p.checkpoint().clone();
    assert_eq!(fs::read_dir(dest.root()).unwrap().count(), 0);
    assert!(commit(dest.root(), &p, &next).is_err());
    let wrong = Checkpoint::parse(&id, "1", &b, &"0".repeat(64)).unwrap();
    assert!(commit_migration(src.root(), dest.root(), &p, &wrong).is_err());
    assert_eq!(fs::read_dir(dest.root()).unwrap().count(), 0);
    assert_eq!(
        commit_migration(src.root(), dest.root(), &p, &next).unwrap(),
        next
    );
    assert_eq!(
        commit_migration(src.root(), dest.root(), &p, &next).unwrap(),
        next
    );
    assert_eq!(verify(dest.root(), &next).unwrap(), next);
    assert!(prepare_migration(src.root(), src.root(), &id, "2", &b, &op).is_err());
}

#[test]
fn invalid_tokens_malformed_records_and_missing_historical_target_fail_closed() {
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let genesis = Checkpoint::genesis(&id).unwrap();
    assert!(Checkpoint::parse(&id, "00", "-", &genesis.link).is_err());
    assert!(Checkpoint::parse(&id, "0", "-", &"0".repeat(64)).is_err());
    let a_head = append(&f, &genesis, &a);
    let b = f.rename(&a, "B");
    let b_head = append(&f, &a_head, &b);
    fs::remove_file(f.root().join(format!("{a}.qlprofile"))).unwrap();
    assert!(verify(f.root(), &b_head).is_err());
    assert!(Record::decode("REF2  invalid").is_err());
}

#[test]
fn canonical_hash_golden_vector() {
    let id = "12345678-1234-4234-8234-123456789abc";
    let op = "abcdefab-cdef-4abc-8def-abcdefabcdef";
    let genesis = Checkpoint::genesis(id).unwrap();
    assert_eq!(
        genesis.record_hash(),
        "22cfbe3850eba594f92badd1edbc47a1022af7a48c96466fde7ed3c0e6e4ee7d"
    );
    let p = Prepared::build(&genesis, op, &"a".repeat(64), Origin::Native).unwrap();
    assert_eq!(
        p.checkpoint().record_hash(),
        "92189865b1db91916314dfa6fd5e0dea914518d5d97663dd290cfe19b7215be7"
    );
    assert_eq!(Record::decode(&p.record.encode()).unwrap(), p.record);
}

#[test]
fn repeated_operation_id_cannot_be_used_for_a_different_generation() {
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let genesis = Checkpoint::genesis(&id).unwrap();
    let op = uuid().unwrap();
    let proposal = prepare(f.root(), &genesis, &op, &a).unwrap();
    let head = commit(f.root(), &proposal, proposal.checkpoint()).unwrap();
    let b = f.rename(&a, "B");
    assert!(prepare(f.root(), &head, &op, &b).is_err());
    let replay = Prepared::build(&head, &op, &b, Origin::Native).unwrap();
    assert!(commit(f.root(), &replay, replay.checkpoint()).is_err());
    assert_eq!(verify(f.root(), &head).unwrap(), head);
}

#[test]
fn returned_io_error_at_every_publication_boundary_preserves_recovery() {
    use storage::Phase::*;
    for boundary in [
        Prepared,
        Staged,
        Verified,
        CommitPublished,
        Published,
        Reconciled,
    ] {
        let f = Fixture::new();
        let (id, a) = f.identity("A");
        let old = Checkpoint::genesis(&id).unwrap();
        let p = prepare(f.root(), &old, &uuid().unwrap(), &a).unwrap();
        let next = p.checkpoint().clone();
        let result = commit_with(f.root(), &p, &next, |phase| {
            if phase == boundary {
                Err(Error::other("synthetic fault"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        match boundary {
            Prepared | Staged | Verified => {
                assert_eq!(verify(f.root(), &old).unwrap(), old);
                assert_eq!(commit(f.root(), &p, &next).unwrap(), next);
            }
            CommitPublished => {
                assert!(verify(f.root(), &old).is_err());
                assert!(verify(f.root(), &next).is_err());
                assert_eq!(reconcile(f.root(), &next).unwrap(), next);
            }
            Published | Reconciled => {
                assert_eq!(verify(f.root(), &next).unwrap(), next);
                assert_eq!(commit(f.root(), &p, &next).unwrap(), next);
            }
        }
    }
}

#[test]
#[ignore = "external REF2 crash lab; explicit isolated root and independently retained intent required"]
fn ref2_powercut_fixture() {
    use std::time::Duration;
    let get = |name| std::env::var(name).unwrap();
    let root = std::path::PathBuf::from(get("QLFS_REF2_ROOT"));
    assert!(root.is_absolute());
    assert!(root
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("qlfs-ref2-powercut-"));
    let phase = get("QLFS_REF2_PHASE");
    assert!(matches!(
        phase.as_str(),
        "Prepared" | "Staged" | "Verified" | "CommitPublished" | "Published" | "Reconciled"
    ));
    match get("QLFS_REF2_MODE").as_str() {
        "write" => {
            let _parent = crate::safe_io::pin(root.parent().unwrap()).unwrap();
            fs::create_dir(&root).unwrap();
            let r = root.to_str().unwrap();
            let a = execute(&["create", r, "Before", "ru"]).unwrap();
            let owner = open(&root, &a).unwrap().0.id.as_str().to_owned();
            let initial = Checkpoint::genesis(&owner).unwrap();
            let p = prepare(&root, &initial, &uuid().unwrap(), &a).unwrap();
            let old = commit(&root, &p, p.checkpoint()).unwrap();
            let b = execute(&["rename", r, &a, "After"]).unwrap();
            let op = uuid().unwrap();
            let p = prepare(&root, &old, &op, &b).unwrap();
            let next = p.checkpoint().clone();
            commit_with(&root, &p, &next, |point| {
                if format!("{point:?}") == phase {
                    println!(
                        "QLFS_REF2_READY {phase} {owner} {a} {} {op} {b} {}",
                        old.record_hash(),
                        next.record_hash()
                    );
                    std::io::stdout().flush()?;
                    std::thread::sleep(Duration::from_secs(180));
                    panic!("external interruption not observed");
                }
                Ok(())
            })
            .unwrap();
            panic!("requested checkpoint not reached");
        }
        "verify" => {
            let owner = get("QLFS_REF2_OWNER");
            let a = get("QLFS_REF2_OLD_REV");
            let b = get("QLFS_REF2_NEW_REV");
            let old = Checkpoint::parse(&owner, "1", &a, &get("QLFS_REF2_OLD_HASH")).unwrap();
            let next = Checkpoint::parse(&owner, "2", &b, &get("QLFS_REF2_NEW_HASH")).unwrap();
            let p = Prepared::build(&old, &get("QLFS_REF2_OP"), &b, Origin::Native).unwrap();
            assert_eq!(p.checkpoint(), &next);
            assert_eq!(open(&root, &a).unwrap().0.nickname, "Before");
            assert_eq!(open(&root, &b).unwrap().0.nickname, "After");
            match phase.as_str() {
                "Prepared" | "Staged" | "Verified" => {
                    assert_eq!(verify(&root, &old).unwrap(), old);
                    assert_eq!(commit(&root, &p, &next).unwrap(), next);
                }
                "CommitPublished" => {
                    if verify(&root, &old).is_ok() {
                        assert_eq!(commit(&root, &p, &next).unwrap(), next);
                    } else if verify(&root, &next).is_err() {
                        assert!(reconcile(&root, &old).is_err());
                        assert_eq!(reconcile(&root, &next).unwrap(), next);
                    }
                }
                "Published" | "Reconciled" => {
                    if verify(&root, &next).is_err() {
                        assert!(verify(&root, &old).is_err());
                        assert_eq!(reconcile(&root, &next).unwrap(), next);
                    }
                }
                _ => unreachable!(),
            }
            assert_eq!(verify(&root, &next).unwrap(), next);
            assert!(verify(&root, &old).is_err());
            assert_eq!(commit(&root, &p, &next).unwrap(), next);
            println!("QLFS_REF2_VERIFIED {phase}");
        }
        _ => panic!("invalid lab mode"),
    }
}

#[cfg(windows)]
#[test]
fn actual_terminate_process_at_all_ref2_boundaries() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
        sync::mpsc,
        time::Duration,
    };
    const FIXTURE: &str = "qlfs::ref2::tests::ref2_powercut_fixture";
    for phase in [
        "Prepared",
        "Staged",
        "Verified",
        "CommitPublished",
        "Published",
        "Reconciled",
    ] {
        let root = std::env::temp_dir().join(format!("qlfs-ref2-powercut-{}", uuid().unwrap()));
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", FIXTURE, "--ignored", "--nocapture"])
            .env("QLFS_REF2_ROOT", &root)
            .env("QLFS_REF2_MODE", "write")
            .env("QLFS_REF2_PHASE", phase)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pipe = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if let Some(payload) = line.strip_prefix("QLFS_REF2_READY ") {
                    let _ = tx.send(payload.to_owned());
                    break;
                }
            }
        });
        let saved = rx.recv_timeout(Duration::from_secs(30));
        let kill = child.kill();
        let status = child.wait().unwrap();
        reader.join().unwrap();
        kill.unwrap();
        assert!(!status.success());
        let saved = saved.expect("child did not reach boundary");
        let fields: Vec<_> = saved.split_whitespace().collect();
        assert_eq!(fields.len(), 7);
        assert_eq!(fields[0], phase);
        let verification = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", FIXTURE, "--ignored", "--nocapture"])
            .env("QLFS_REF2_ROOT", &root)
            .env("QLFS_REF2_MODE", "verify")
            .env("QLFS_REF2_PHASE", phase)
            .env("QLFS_REF2_OWNER", fields[1])
            .env("QLFS_REF2_OLD_REV", fields[2])
            .env("QLFS_REF2_OLD_HASH", fields[3])
            .env("QLFS_REF2_OP", fields[4])
            .env("QLFS_REF2_NEW_REV", fields[5])
            .env("QLFS_REF2_NEW_HASH", fields[6])
            .output()
            .unwrap();
        assert!(
            verification.status.success(),
            "{phase}: {}",
            String::from_utf8_lossy(&verification.stdout)
        );
        assert!(String::from_utf8_lossy(&verification.stdout)
            .contains(&format!("QLFS_REF2_VERIFIED {phase}")));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[test]
fn strict_checkpoint_and_record_field_contract() {
    let id = "12345678-1234-4234-8234-123456789abc";
    let op = "abcdefab-cdef-4abc-8def-abcdefabcdef";
    let initial = Checkpoint::genesis(id).unwrap();
    let valid = "a".repeat(64);
    assert_eq!(initial.owner(), id);
    assert_eq!(initial.generation(), 0);
    assert!(initial.target().is_none());
    assert_eq!(
        Checkpoint::parse(id, "0", "-", initial.record_hash()).unwrap(),
        initial
    );
    assert!(Checkpoint::parse(id, "0", &valid, initial.record_hash()).is_err());
    assert!(Checkpoint::parse(id, "1", "bad", &valid).is_err());
    assert!(Checkpoint::parse(id, "1", &valid, "bad").is_err());
    let anchor = Checkpoint::parse(id, "2", &valid, &valid).unwrap();
    assert_eq!(anchor.owner(), id);
    assert_eq!(anchor.generation(), 2);
    assert_eq!(anchor.target(), Some(valid.as_str()));
    assert_eq!(anchor.token(), format!("2 {valid} {valid}"));
    let cap = Checkpoint::parse(id, &MAX_GENERATIONS.to_string(), &valid, &valid).unwrap();
    assert!(Prepared::build(&cap, op, &valid, Origin::Native).is_err());
    assert!(Prepared::build(&initial, op, "bad", Origin::Native).is_err());
    assert!(Record::decode(&format!("REF2 {id} 0 {op} {valid} {valid} native")).is_err());
    assert!(Record::decode(&format!("REF2 {id} 1 {op} bad {valid} native")).is_err());
    assert!(Record::decode(&format!("REF2 {id} 1 {op} {valid} bad native")).is_err());
    assert!(Origin::parse("legacy-0", 1).is_err());
    assert!(Origin::parse("legacy-4097", 1).is_err());
    assert!(Origin::parse("legacy-1", 2).is_err());
    assert_eq!(
        Origin::parse("legacy-4096", 1).unwrap(),
        Origin::LegacyBaseline(4096)
    );
}

#[test]
fn scan_enforces_filename_and_chain_structure_independently_of_anchor() {
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let zero = f.root().join(format!("{id}.0.ref2.commit"));
    fs::write(&zero, b"invalid").unwrap();
    assert!(scan(f.root(), &id, false).is_err());
    fs::remove_file(&zero).unwrap();
    let old = f.root().join(format!("{id}.1.commit"));
    fs::write(&old, b"legacy").unwrap();
    assert!(scan(f.root(), &id, false).is_err());
    fs::remove_file(&old).unwrap();
    let genesis = Checkpoint::genesis(&id).unwrap();
    let p = prepare(f.root(), &genesis, &uuid().unwrap(), &a).unwrap();
    for which in 0..3 {
        let mut record = p.record.clone();
        match which {
            0 => record.owner = "00000000-0000-4000-8000-000000000001".into(),
            1 => record.generation = 2,
            _ => record.previous = "f".repeat(64),
        }
        let (c, w) = names(&id, 1);
        fs::write(f.root().join(c), record.encode()).unwrap();
        fs::write(f.root().join(w), record.encode()).unwrap();
        assert!(
            scan(f.root(), &id, false).is_err(),
            "invalid structural field {which}"
        );
    }
    let directory = f.root().join("not-a-file");
    fs::create_dir(directory).unwrap();
    assert!(read_optional(f.root(), "not-a-file").is_err());
    assert!(read_optional(f.root(), "missing-file").unwrap().is_none());
}

#[test]
fn incomplete_interior_is_not_a_tail_and_genesis_is_not_repairable() {
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let genesis = Checkpoint::genesis(&id).unwrap();
    assert!(reconcile(f.root(), &genesis).is_err());
    let first = append(&f, &genesis, &a);
    let b = f.rename(&a, "B");
    let second = append(&f, &first, &b);
    let (_, witness) = names(&id, 1);
    fs::remove_file(f.root().join(witness)).unwrap();
    assert_eq!(
        scan(f.root(), &id, false).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert!(reconcile(f.root(), &second).is_err());
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let zero = Checkpoint::genesis(&id).unwrap();
    let h = append(&f, &zero, &a);
    let (_, witness) = names(&id, 1);
    fs::remove_file(f.root().join(witness)).unwrap();
    assert_eq!(
        scan(f.root(), &id, false).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(reconcile(f.root(), &h).unwrap(), h);
}

#[test]
fn migration_rejects_nested_roots_and_false_legacy_anchor() {
    let src = Fixture::new();
    let dest = Fixture::new();
    let (id, a) = src.identity("A");
    storage::advance(src.root(), &id, "0", "-", &a).unwrap();
    let op = uuid().unwrap();
    let nested = src.root().join("nested");
    fs::create_dir(&nested).unwrap();
    assert!(prepare_migration(src.root(), &nested, &id, "1", &a, &op).is_err());
    let outer = Fixture::new();
    let inner = outer.root().join("source");
    fs::create_dir(&inner).unwrap();
    let other = execute(&["create", inner.to_str().unwrap(), "Other", "ru"]).unwrap();
    let oid = open(&inner, &other).unwrap().0.id.as_str().to_owned();
    storage::advance(&inner, &oid, "0", "-", &other).unwrap();
    assert!(prepare_migration(&inner, outer.root(), &oid, "1", &other, &op).is_err());
    assert!(prepare_migration(src.root(), dest.root(), &id, "2", &a, &op).is_err());
    assert_eq!(fs::read_dir(dest.root()).unwrap().count(), 0);
}

#[test]
fn public_cli_dispatch_all_ref2_subcommands() {
    let f = Fixture::new();
    let (id, a) = f.identity("A");
    let r = f.0.to_str().unwrap();
    let op = uuid().unwrap();
    let g = Checkpoint::genesis(&id).unwrap();
    assert_eq!(cli(&["ref2-genesis", &id]).unwrap(), g.token());
    let intent = cli(&["ref2-plan", r, &id, "0", "-", g.record_hash(), &op, &a]).unwrap();
    let v: Vec<_> = intent.split(' ').collect();
    assert_eq!(v.len(), 3);
    let next = Checkpoint::parse(&id, v[0], v[1], v[2]).unwrap();
    assert_eq!(
        cli(&[
            "ref2-commit",
            r,
            &id,
            "0",
            "-",
            g.record_hash(),
            &op,
            &a,
            v[2]
        ])
        .unwrap(),
        intent
    );
    assert_eq!(
        cli(&["ref2-verify", r, &id, "1", &a, v[2]]).unwrap(),
        next.token()
    );
    let (_, w) = names(&id, 1);
    fs::remove_file(f.root().join(w)).unwrap();
    assert_eq!(
        cli(&["ref2-reconcile", r, &id, "1", &a, v[2]]).unwrap(),
        next.token()
    );
    let src = Fixture::new();
    let dst = Fixture::new();
    let (id, a) = src.identity("B");
    storage::advance(src.root(), &id, "0", "-", &a).unwrap();
    let op = uuid().unwrap();
    let s = src.0.to_str().unwrap();
    let d = dst.0.to_str().unwrap();
    let intent = cli(&["ref2-migrate-plan", s, d, &id, "1", &a, &op]).unwrap();
    let fields: Vec<_> = intent.split(' ').collect();
    assert_eq!(fields.len(), 3);
    assert_eq!(
        cli(&["ref2-migrate-commit", s, d, &id, "1", &a, &op, fields[2]]).unwrap(),
        intent
    );
    assert!(cli(&["ref2-unknown"]).is_err());
}

#[test]
fn reconcile_concurrent_publish_checks_exact_data_and_error_kind() {
    for (kind, same, succeeds) in [
        (ErrorKind::AlreadyExists, true, true),
        (ErrorKind::AlreadyExists, false, false),
        (ErrorKind::PermissionDenied, true, false),
    ] {
        let f = Fixture::new();
        let (id, a) = f.identity("A");
        let zero = Checkpoint::genesis(&id).unwrap();
        let head = append(&f, &zero, &a);
        let (_, witness) = names(&id, 1);
        fs::remove_file(f.root().join(&witness)).unwrap();
        let result = reconcile_with(f.root(), &head, |root, name, data| {
            assert_eq!(name, witness);
            if same {
                fs::write(root.join(name), data)?;
            } else {
                fs::write(root.join(name), b"conflicting witness")?;
            }
            Err(Error::new(
                kind,
                "controlled concurrent publisher or I/O failure",
            ))
        });
        if succeeds {
            assert_eq!(result.unwrap(), head);
            assert_eq!(verify(f.root(), &head).unwrap(), head);
        } else if kind == ErrorKind::PermissionDenied {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
        } else {
            assert!(result.is_err());
            assert_eq!(
                fs::read(f.root().join(witness)).unwrap(),
                b"conflicting witness"
            );
        }
    }
}
