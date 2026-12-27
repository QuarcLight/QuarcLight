use super::*;
use crate::qlfs::worldgit::history::Change;
use std::{fs, path::PathBuf};
const W: &str = "11111111-1111-4111-8111-111111111111";
const A: &str = "22222222-2222-4222-8222-222222222222";
const B: &str = "33333333-3333-4333-8333-333333333333";
const C: &str = "44444444-4444-4444-8444-444444444444";
const ONE:&str="QLWG1 11111111-1111-4111-8111-111111111111 1 d4322c14e4209ead532265378499f6848372505fa2c88b244a39309b6932835d 29f206d63da73aa17c166f8b32e0a81526238214d1e696f32bdf59781de776b1";
const TWO:&str="QLWG1 11111111-1111-4111-8111-111111111111 2 eb9ae17def0d2f3f3617d75b074b42bc2bb04021b9c8c1ebdebb9fcf6e48e8f1 32818f8c3822e983338d9b09d51a61c7897b794d6b9a60380b2964307dd29870";

struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("worldgit-{}", crate::platform::uuid().unwrap()));
        fs::create_dir(&path).unwrap();
        let lab = Self(path);
        lab.init();
        lab
    }
    fn init(&self) {
        for name in ["source", "cache", "output"] {
            fs::create_dir(self.0.join(name)).unwrap();
        }
        use std::io::Write;
        // The baseline represents a closed, already persisted source. Merely
        // dropping an fs::write handle permits loss of dirty data at power cut.
        let mut file = File::create(self.source().join("level.dat")).unwrap();
        file.write_all(b"synthetic level").unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert_eq!(
            fs::read(self.source().join("level.dat")).unwrap(),
            b"synthetic level"
        );
        create_journal(&self.0.join("refs")).unwrap();
    }
    fn source(&self) -> PathBuf {
        self.0.join("source")
    }
    fn store(&self) -> StreamingCas {
        StreamingCas::open(&self.0.join("cache")).unwrap()
    }
    fn journal<'a>(&self, store: &'a StreamingCas) -> WorldJournal<'a> {
        WorldJournal::open(store, &self.0.join("refs")).unwrap()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn zero() -> WorldCheckpoint {
    WorldCheckpoint::genesis(W).unwrap()
}

#[test]
fn exact_ref2_world_vectors_and_replay() {
    let f = Lab::new();
    let store = f.store();
    let journal = f.journal(&store);
    let base = zero();
    let first = journal.plan_public(&base, A, &f.source()).unwrap();
    assert_eq!(first.encode(), ONE);
    assert!(journal.history(&base).unwrap().is_empty());
    assert!(journal.history(&first).is_err());
    journal.commit(&base, &first).unwrap();
    journal.commit(&base, &first).unwrap();
    assert!(journal.history(&base).is_err());
    let second = journal.plan_public(&first, B, &f.source()).unwrap();
    assert_eq!(second.encode(), TWO);
    assert!(journal.commit(&base, &second).is_err());
    assert!(journal
        .commit(
            &first,
            &WorldCheckpoint::parse(&TWO.replace("32818", "12818")).unwrap()
        )
        .is_err());
    journal.commit(&first, &second).unwrap();
    assert_eq!(journal.history(&second).unwrap().len(), 2);
    assert!(journal.plan_public(&second, A, &f.source()).is_err());
    assert!(journal.commit(&base, &first).is_err());
}
#[test]
fn closed_world_diff_tag_and_restore() {
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let path = f.source();
    fs::write(path.join("old"), b"old").unwrap();
    let first = j.plan_public(&zero(), A, &path).unwrap();
    j.commit(&zero(), &first).unwrap();
    fs::remove_file(path.join("old")).unwrap();
    fs::write(path.join("level.dat"), b"other").unwrap();
    fs::write(path.join("added"), b"new").unwrap();
    let next = j.plan_public(&first, B, &path).unwrap();
    j.commit(&first, &next).unwrap();
    let tag = j.pin(&next, 1, "before-update").unwrap();
    assert_eq!(WorldPin::parse(&tag.encode()).unwrap(), tag);
    assert!(j.pin(&next, 0, "tag").is_err());
    assert!(j.pin(&next, 3, "tag").is_err());
    assert!(j.pin(&next, 1, "../../bad").is_err());
    assert_eq!(
        j.diff(&next, 1, 2).unwrap(),
        vec![
            Change::Added {
                path: "added".into()
            },
            Change::Modified {
                path: "level.dat".into()
            },
            Change::Removed { path: "old".into() }
        ]
    );
    let parent = f.0.join("output");
    let restore = || j.restore(&next, &tag, &parent, "copy");
    restore().unwrap();
    assert_eq!(fs::read(parent.join("copy/old")).unwrap(), b"old");
    assert_eq!(
        fs::read(parent.join("copy/level.dat")).unwrap(),
        b"synthetic level"
    );
    assert_eq!(fs::read(path.join("level.dat")).unwrap(), b"other");
    assert!(restore().is_err());
    assert!(j.restore(&next, &tag, &f.0.join("cache"), "bad").is_err());
    assert!(j.restore(&next, &tag, &f.0.join("refs"), "bad").is_err());
}

#[test]
fn partial_commit_requires_exact_intent_and_intact_prefix() {
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let one = j.plan_public(&zero(), A, &f.source()).unwrap();
    j.commit(&zero(), &one).unwrap();
    let two = j.plan_public(&one, B, &f.source()).unwrap();
    let alternative = j.plan_public(&one, C, &f.source()).unwrap();
    for cut in [Phase::Prepared, Phase::Commit, Phase::Witness] {
        let error = j
            .commit_with(&one, &two, |phase| {
                if phase == cut {
                    Err(io::Error::other("cut"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "cut");
        match cut {
            Phase::Prepared => {
                j.history(&one).unwrap();
            }
            Phase::Commit => {
                assert!(j.history(&one).is_err());
                assert!(j.history(&two).is_err());
                assert!(j.commit(&one, &alternative).is_err());
            }
            Phase::Witness => {
                j.history(&two).unwrap();
            }
        }
    }
    let [commit, witness] = filenames(2).map(|n| j.root.join(n));
    fs::remove_file(&commit).unwrap();
    assert!(j.commit(&one, &alternative).is_err());
    j.commit(&one, &two).unwrap();
    assert_eq!(fs::read(&commit).unwrap(), fs::read(&witness).unwrap());
    let first = j.root.join(filenames(1)[0].clone());
    let old = fs::read(&first).unwrap();
    fs::remove_file(&first).unwrap();
    assert!(j.commit(&one, &two).is_err());
    assert!(!first.exists());
    fs::write(&first, &old).unwrap();
    for file in filenames(1) {
        fs::write(j.root.join(file), fs::read(&witness).unwrap()).unwrap();
    }
    assert!(j.history(&two).is_err());
}

#[test]
fn false_heads_and_overlapping_or_mixed_journals_are_rejected() {
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    assert!(WorldJournal::open(&store, &f.source()).is_err());
    assert!(WorldJournal::open(&store, &f.0.join("cache")).is_err());
    assert!(j.plan_public(&zero(), A, &j.root).is_err());
    let one = j.plan_public(&zero(), A, &f.source()).unwrap();
    assert!(j
        .commit(&WorldCheckpoint::genesis(C).unwrap(), &one)
        .is_err());
    j.commit(&zero(), &one).unwrap();
    assert!(j
        .history(&WorldCheckpoint::parse(&ONE.replace(" 1 ", " 2 ")).unwrap())
        .is_err());
    assert!(j
        .history(&WorldCheckpoint::parse(&ONE.replace("29f206", "39f206")).unwrap())
        .is_err());
    for name in [
        "0.world.ref2.commit",
        "01.world.ref2.commit",
        "3.world.ref2.witness",
        "2.ref2.commit",
        "junk",
        ".invalid.stage",
    ] {
        let path = j.root.join(name);
        fs::write(&path, b"foreign").unwrap();
        assert!(j.history(&one).is_err(), "{name}");
        fs::remove_file(path).unwrap();
    }
    fs::write(j.root.join(format!(".{B}.stage")), b"orphan").unwrap();
    j.history(&one).unwrap();
    let [commit, witness] = filenames(1).map(|n| j.root.join(n));
    fs::remove_file(&witness).unwrap();
    fs::hard_link(&commit, &witness).unwrap();
    assert!(j.history(&one).is_err());
}

#[test]
fn distinct_concurrent_proposals_never_mix() {
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let a = j.plan_public(&zero(), A, &f.source()).unwrap();
    let b = j.plan_public(&zero(), B, &f.source()).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let compete = |head: &WorldCheckpoint| {
        j.commit_with(&zero(), head, |p| {
            if p == Phase::Prepared {
                barrier.wait();
            }
            Ok(())
        })
    };
    let (x, y) = std::thread::scope(|scope| {
        let x = scope.spawn(|| compete(&a));
        let y = compete(&b);
        (x.join().unwrap(), y)
    });
    assert_ne!(x.is_ok(), y.is_ok(), "{x:?} {y:?}");
    assert_eq!(j.history(&a).is_ok(), x.is_ok());
    assert_eq!(j.history(&b).is_ok(), y.is_ok());
}

#[test]
fn corrupted_payload_cannot_advance_or_restore() {
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let one = j.plan_public(&zero(), A, &f.source()).unwrap();
    j.commit(&zero(), &one).unwrap();
    let pin = j.pin(&one, 1, "first").unwrap();
    let two = j.plan_public(&one, B, &f.source()).unwrap();
    let dest = f.0.join("output");
    for false_pin in [
        pin.encode().replace(W, C),
        pin.encode()
            .replace(pin.target().digest(), two.head().unwrap().unwrap().digest()),
    ] {
        assert!(j
            .restore(&one, &WorldPin::parse(&false_pin).unwrap(), &dest, "bad")
            .is_err());
    }
    let sha = crate::platform::sha256(b"synthetic level");
    let path =
        f.0.join("cache/.qlcas-v1")
            .join(&sha[..2])
            .join(format!("{sha}.blob"));
    assert_eq!(fs::read(&path).unwrap(), b"synthetic level");
    fs::write(path, b"changed").unwrap();
    assert!(j.commit(&one, &two).is_err());
    j.history(&one).unwrap();
    assert!(j.restore(&one, &pin, &dest, "bad").is_err());
    assert!(!dest.join("bad").exists());
}

#[test]
#[ignore = "only in the dedicated synthetic Windows VM"]
fn worldgit_powercut_fixture() {
    use std::{env, io::Write};
    let phase = env::var("QLWG_PHASE").unwrap();
    assert!(matches!(phase.as_str(), "Prepared" | "Commit" | "Witness"));
    let root = PathBuf::from(env::var("QLWG_ROOT").unwrap());
    assert_eq!(
        root,
        PathBuf::from(r"C:\Users\LabQLFS\QLFS-Lab").join(format!("world20-powercut-{phase}"))
    );
    // Never clean a path supplied by the environment. Guest disposal is external.
    let f = std::mem::ManuallyDrop::new(Lab(root));
    let one = WorldCheckpoint::parse(ONE).unwrap();
    let two = WorldCheckpoint::parse(TWO).unwrap();
    match env::var("QLWG_MODE").unwrap().as_str() {
        "write" => {
            f.init();
            let store = f.store();
            let j = f.journal(&store);
            assert_eq!(j.plan_public(&zero(), A, &f.source()).unwrap(), one);
            j.commit(&zero(), &one).unwrap();
            assert_eq!(j.plan_public(&one, B, &f.source()).unwrap(), two);
            // Separate the prior checkpoint and CAS preparation from the power cut.
            std::thread::sleep(std::time::Duration::from_secs(12));
            j.commit_with(&one, &two, |p| {
                if format!("{p:?}") == phase {
                    println!("QLWG_READY {phase} {} {}", one.encode(), two.encode());
                    io::stdout().flush()?;
                    std::thread::sleep(std::time::Duration::from_secs(180));
                }
                Ok(())
            })
            .unwrap();
            panic!("no reset")
        }
        "verify" => {
            assert_eq!(env::var("QLWG_ONE").unwrap(), one.0.record_hash());
            assert_eq!(env::var("QLWG_TWO").unwrap(), two.0.record_hash());
            let store = f.store();
            let j = f.journal(&store);
            let state = j.inventory(2).unwrap();
            assert_eq!(state[0], [true, true]);
            let before = j.history(&two).is_ok();
            assert_eq!(before, state[1] == [true, true]);
            j.commit(&one, &two).unwrap();
            let pin = j.pin(&two, 1, "old").unwrap();
            let output = f.0.join("output");
            j.restore(&two, &pin, &output, "recovered").unwrap();
            assert_eq!(
                fs::read(output.join("recovered/level.dat")).unwrap(),
                b"synthetic level"
            );
            assert_eq!(
                fs::read(f.source().join("level.dat")).unwrap(),
                b"synthetic level"
            );
            println!(
                "QLWG_RECOVERED {phase} before={:?} verified={before}",
                state[1]
            );
        }
        _ => panic!(),
    }
}

#[test]
fn changed_content_during_publication_never_reports_success() {
    for cut in [Phase::Prepared, Phase::Commit, Phase::Witness] {
        let f = Lab::new();
        let store = f.store();
        let j = f.journal(&store);
        let one = j.plan_public(&zero(), A, &f.source()).unwrap();
        let sha = crate::platform::sha256(b"synthetic level");
        let path =
            f.0.join("cache/.qlcas-v1")
                .join(&sha[..2])
                .join(format!("{sha}.blob"));
        let result = j.commit_with(&zero(), &one, |phase| {
            if phase == cut {
                fs::remove_file(&path)?;
            }
            Ok(())
        });
        assert!(!path.exists());
        assert!(result.is_err(), "{cut:?}");
        let pair = j.inventory(1).unwrap();
        assert_eq!(pair[0], [cut != Phase::Prepared, cut == Phase::Witness]);
        assert!(j.commit(&zero(), &one).is_err());
        store.put_public(&b"synthetic level"[..]).unwrap();
        j.commit(&zero(), &one).unwrap();
    }
}

#[test]
fn exact_journal_stage_and_record_boundaries() {
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let one = j.plan_public(&zero(), A, &f.source()).unwrap();
    j.commit(&zero(), &one).unwrap();
    let [commit, _] = filenames(1).map(|n| j.root.join(n));
    let raw = fs::read(&commit).unwrap();
    let mut extra = raw.clone();
    extra.push(0);
    fs::write(&commit, &extra).unwrap();
    assert!(j.history(&one).is_err());
    fs::write(&commit, &raw).unwrap();
    for i in 0..1024 {
        fs::write(
            j.root
                .join(format!(".00000000-0000-4000-8000-{i:012x}.stage")),
            [],
        )
        .unwrap();
    }
    assert_eq!(j.inventory(1).unwrap(), vec![[true, true]]);
    fs::write(
        j.root.join(".00000000-0000-4000-8000-000000000400.stage"),
        [],
    )
    .unwrap();
    assert!(j.inventory(1).is_err());
}

#[test]
fn plan_and_transition_guards_are_independent() {
    let one = WorldCheckpoint::parse(ONE).unwrap();
    let two = WorldCheckpoint::parse(TWO).unwrap();
    let max = WorldCheckpoint::parse(&ONE.replace(" 1 ", " 100000 ")).unwrap();
    let almost = WorldCheckpoint::parse(&ONE.replace(" 1 ", " 99999 ")).unwrap();
    assert!(check_plan(&almost, &[], C).is_ok());
    assert!(check_plan(&max, &[], C).is_err());
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let first = j.plan_public(&zero(), A, &f.source()).unwrap();
    j.commit(&zero(), &first).unwrap();
    let records = j.history(&first).unwrap();
    assert!(check_plan(&first, &records, A).is_err());
    assert!(check_plan(&first, &records, C).is_ok());
    assert!(check_transition(&one, &two).is_ok());
    assert!(check_transition(&one, &one).is_err());
    let foreign = WorldCheckpoint::parse(&TWO.replace(W, C)).unwrap();
    assert!(check_transition(&one, &foreign).is_err());
}

#[test]
fn journal_records_reject_undeclared_ntfs_streams_before_maintenance() {
    use crate::qlfs::{
        fsck::{Limits, Root},
        gc_plan,
    };
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let first = j.plan_public(&zero(), A, &f.source()).unwrap();
    j.commit(&zero(), &first).unwrap();
    let record = j.root.join(&filenames(1)[0]);
    let original = fs::read(&record).unwrap();
    let stream = format!("{}:extra", record.display());
    fs::write(&stream, b"synthetic hidden stream").unwrap();
    let root = Root::World {
        journal: &j.root,
        checkpoint: &first,
    };
    assert!(
        j.history(&first).is_err(),
        "history accepted an undeclared stream"
    );
    assert!(gc_plan::preview(&store, &[root], &[], Limits::default()).is_err());
    assert_eq!(fs::read(&record).unwrap(), original);
    assert_eq!(fs::read(&stream).unwrap(), b"synthetic hidden stream");
}

#[test]
fn journal_directory_rejects_undeclared_ntfs_streams() {
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let stream = format!("{}:extra", j.root.display());
    fs::write(&stream, b"synthetic hidden stream").unwrap();
    assert!(
        j.history(&zero()).is_err(),
        "empty journal accepted an undeclared stream"
    );
    assert!(j.plan_public(&zero(), A, &f.source()).is_err());
    assert_eq!(fs::read(&stream).unwrap(), b"synthetic hidden stream");
}

#[test]
#[ignore = "explicit isolated scale lab: 500 real journal commits"]
fn five_hundred_world_snapshots_preserve_anchored_history() {
    use crate::qlfs::fsck::{audit, Limits, Root};
    use std::time::Instant;
    let f = Lab::new();
    let store = f.store();
    let j = f.journal(&store);
    let mut current = zero();
    let start = Instant::now();
    for i in 1..=500u64 {
        fs::write(f.source().join("level.dat"), i.to_be_bytes()).unwrap();
        let id = format!("55555555-5555-4555-8555-{i:012x}");
        let next = j.plan_public(&current, &id, &f.source()).unwrap();
        j.commit(&current, &next).unwrap();
        current = next;
        if i % 50 == 0 {
            println!(
                "QLFS_HISTORY_PROGRESS generations={i} elapsed_ms={}",
                start.elapsed().as_millis()
            );
        }
    }
    let elapsed = start.elapsed();
    let audit_start = Instant::now();
    let report = audit(
        &store,
        &[Root::World {
            journal: &j.root,
            checkpoint: &current,
        }],
        Limits::default(),
    )
    .unwrap();
    assert_eq!(current.generation(), 500);
    assert_eq!(j.history(&current).unwrap().len(), 500);
    assert!(report.unreferenced.is_empty());
    let first = j.pin(&current, 1, "first").unwrap();
    let last = j.pin(&current, 500, "last").unwrap();
    let output = f.0.join("output");
    j.restore(&current, &first, &output, "first").unwrap();
    j.restore(&current, &last, &output, "last").unwrap();
    assert_eq!(
        fs::read(output.join("first/level.dat")).unwrap(),
        1u64.to_be_bytes()
    );
    assert_eq!(
        fs::read(output.join("last/level.dat")).unwrap(),
        500u64.to_be_bytes()
    );
    assert_eq!(
        fs::read(f.source().join("level.dat")).unwrap(),
        500u64.to_be_bytes()
    );
    println!(
        "QLFS_HISTORY_SCALE generations=500 objects={} bytes={} commit_ms={} audit_restore_ms={}",
        report.objects,
        report.bytes,
        elapsed.as_millis(),
        audit_start.elapsed().as_millis()
    );
}
