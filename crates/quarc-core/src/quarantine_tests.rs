use super::*;
use crate::qlfs::stream_cas::StreamingCas;
use std::{fs, path::PathBuf};
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!("qlqi-{}", crate::platform::uuid().unwrap()));
        fs::create_dir(&base).unwrap();
        let f = Self(base);
        f.setup();
        f
    }
    fn setup(&self) {
        fs::create_dir(self.cache()).unwrap();
        create(&self.q()).unwrap();
        let store = StreamingCas::open(&self.cache()).unwrap();
        for value in [&b"live"[..], &b"leased"[..], &b"candidate"[..]] {
            store.put_public(value).unwrap();
        }
    }
    fn cache(&self) -> PathBuf {
        self.0.join("cache")
    }
    fn q(&self) -> PathBuf {
        self.0.join("quarantine")
    }
    fn object(&self, b: &StreamBlob) -> PathBuf {
        self.cache()
            .join(".qlcas-v1")
            .join(&b.digest()[..2])
            .join(format!("{}.blob", b.digest()))
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
const OP: &str = "22222222-2222-4222-8222-222222222222";
fn blob(bytes: &[u8]) -> StreamBlob {
    StreamBlob::from_parts(&crate::platform::sha256(bytes), bytes.len() as u64).unwrap()
}
#[test]
fn quarantine_restore_is_bound_reversible_and_terminal() {
    let f = Lab::new();
    let (a, b, c) = (blob(b"live"), blob(b"leased"), blob(b"candidate"));
    let roots = [Root::Leaf { descriptor: &a }];
    let pins = [Root::Leaf { descriptor: &b }];
    let view = Roots::new(&roots, &pins, Limits::default());
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let p = s.preview(&roots, &pins, Limits::default()).unwrap();
    assert!(Transfer::bind(&mut s, &f.q(), OP, &p, &a).is_err());
    assert!(Transfer::bind(&mut s, &f.q(), OP, &p, &b).is_err());
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    let expected = tx.intent();
    assert!(tx.quarantine(&blob(b"bad"), view).is_err());
    assert!(tx
        .quarantine(&expected, Roots::new(&roots, &[], Limits::default()))
        .is_err());
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
    let receipt = tx.quarantine(&expected, view).unwrap();
    assert_eq!(tx.quarantine(&expected, view).unwrap(), receipt);
    assert!(!f.object(&c).exists());
    assert_eq!(fs::read(f.q().join("object")).unwrap(), b"candidate");
    assert!(tx.restore(&expected, view).is_err());
    assert_eq!(tx.restore(&receipt, view).unwrap(), Restore::Restored);
    assert_eq!(
        tx.restore(&receipt, view).unwrap(),
        Restore::AlreadyRestored
    );
    assert!(tx.quarantine(&expected, view).is_err());
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
    assert_eq!(fs::read(f.object(&a)).unwrap(), b"live");
    assert_eq!(fs::read(f.object(&b)).unwrap(), b"leased");
}

#[test]
fn every_interruption_resumes_only_the_exact_direction() {
    for reverse in [false, true] {
        for cut in [Phase::Prepared, Phase::Moved, Phase::Observed] {
            let f = Lab::new();
            let (a, b, c) = (blob(b"live"), blob(b"leased"), blob(b"candidate"));
            let roots = [Root::Leaf { descriptor: &a }];
            let pins = [Root::Leaf { descriptor: &b }];
            let view = Roots::new(&roots, &pins, Limits::default());
            let mut s = MaintenanceSession::open(&f.cache()).unwrap();
            let p = s.preview(&roots, &pins, Limits::default()).unwrap();
            let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
            let intent = tx.intent();
            let auth = if reverse {
                tx.quarantine(&intent, view).unwrap()
            } else {
                intent.clone()
            };
            let e = tx
                .execute(reverse, &auth, view, |stage| {
                    if stage == cut {
                        Err(io::Error::other("cut"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert_eq!(e.to_string(), "cut");
            drop(tx);
            drop(s);
            let mut s = MaintenanceSession::open(&f.cache()).unwrap();
            let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
            assert_eq!(tx.intent(), intent);
            let r = if reverse {
                assert!(tx.quarantine(&intent, view).is_err());
                auth
            } else {
                let r = tx.quarantine(&auth, view).unwrap();
                assert!(!f.object(&c).exists());
                r
            };
            tx.restore(&r, view).unwrap();
            assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
            assert_eq!(fs::read_dir(f.q()).unwrap().count(), 4);
        }
    }
}
#[test]
fn conflict_corruption_and_namespace_drift_fail_closed() {
    let f = Lab::new();
    let a = blob(b"live");
    let c = blob(b"candidate");
    let roots = [Root::Leaf { descriptor: &a }];
    let view = Roots::new(&roots, &[], Limits::default());
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let p = s.preview(&roots, &[], Limits::default()).unwrap();
    assert!(Transfer::bind(&mut s, &f.cache(), OP, &p, &c).is_err());
    assert!(Transfer::bind(&mut s, &f.q(), "../", &p, &c).is_err());
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    let auth = tx.intent();
    let foreign = f.q().join("foreign");
    fs::write(&foreign, b"extra").unwrap();
    assert!(tx.quarantine(&auth, view).is_err());
    fs::remove_file(&foreign).unwrap();
    let dst = f.q().join("object");
    let collision = tx.execute(false, &auth, view, |stage| {
        if stage == Phase::Prepared {
            fs::write(&dst, b"keep")?;
        }
        Ok(())
    });
    assert!(collision.is_err());
    assert_eq!(fs::read(&dst).unwrap(), b"keep");
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
    fs::remove_file(&dst).unwrap();
    let pending = f.q().join("pending");
    let raw = fs::read(&pending).unwrap();
    assert_eq!(raw.len(), 184);
    fs::write(&pending, [raw.clone(), vec![0]].concat()).unwrap();
    assert!(tx.quarantine(&auth, view).is_err());
    fs::write(&pending, raw).unwrap();
    let r = tx.quarantine(&auth, view).unwrap();
    assert!(tx
        .restore(&r, Roots::new(&roots, &roots, Limits::default()))
        .is_err());
    fs::write(f.object(&c), b"other").unwrap();
    assert!(tx.restore(&r, view).is_err());
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"other");
    fs::remove_file(f.object(&c)).unwrap();
    fs::write(&dst, b"corrupted").unwrap();
    assert!(tx.restore(&r, view).is_err());
    fs::remove_file(&dst).unwrap();
    assert!(tx.restore(&r, view).is_err());
    assert!(!f.object(&c).exists());
}
#[test]
fn stale_inventory_or_live_writer_blocks_move() {
    let f = Lab::new();
    let a = blob(b"live");
    let c = blob(b"candidate");
    let roots = [Root::Leaf { descriptor: &a }];
    let view = Roots::new(&roots, &[], Limits::default());
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let p = s.preview(&roots, &[], Limits::default()).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    let auth = tx.intent();
    let open = fs::OpenOptions::new()
        .write(true)
        .open(f.object(&c))
        .unwrap();
    assert!(tx.quarantine(&auth, view).is_err());
    drop(open);
    let alias = f.0.join("alias");
    fs::hard_link(f.object(&c), &alias).unwrap();
    assert!(tx.quarantine(&auth, view).is_err());
    fs::remove_file(alias).unwrap();
    drop(tx);
    drop(s);
    StreamingCas::open(&f.cache())
        .unwrap()
        .put_public(&b"later"[..])
        .unwrap();
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    assert!(tx.quarantine(&auth, view).is_err());
    assert_eq!(fs::read_dir(f.q()).unwrap().count(), 0);
}
#[test]
#[ignore = "dedicated isolated synthetic VM"]
fn quarantine_powercut_fixture() {
    use std::{env, io::Write};
    let phase = env::var("QLGC_PHASE").unwrap();
    assert!(matches!(
        phase.as_str(),
        "Prepared" | "Moved" | "Observed" | "Reverse"
    ));
    let root = PathBuf::from(env::var("QLGC_ROOT").unwrap());
    assert_eq!(
        root,
        PathBuf::from(r"C:\Users\LabQLFS\QLFS-Lab").join(format!("quar24-powercut-{phase}"))
    );
    let f = std::mem::ManuallyDrop::new(Lab(root));
    let write = match env::var("QLGC_MODE").unwrap().as_str() {
        "write" => true,
        "verify" => false,
        _ => panic!(),
    };
    if write {
        f.setup();
    }
    let (a, b, c) = (blob(b"live"), blob(b"leased"), blob(b"candidate"));
    let roots = [Root::Leaf { descriptor: &a }];
    let pins = [Root::Leaf { descriptor: &b }];
    let view = Roots::new(&roots, &pins, Limits::default());
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let bytes = env::var("QLGC_PLAN_HEX").unwrap();
    let raw: Vec<u8> = bytes
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect();
    let desc = StreamBlob::from_parts(&env::var("QLGC_PLAN_SHA").unwrap(), 188).unwrap();
    let plan = Plan::decode_trusted(&raw, &desc).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &plan, &c).unwrap();
    let reverse = phase == "Reverse";
    if write {
        let mut auth = tx.intent();
        if reverse {
            auth = tx.quarantine(&auth, view).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_secs(12));
        let data = tx.records[usize::from(reverse)]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        tx.execute(reverse, &auth, view, |stage| {
            if (reverse && stage == Phase::Moved) || format!("{stage:?}") == phase {
                println!("QLGC_READY {phase} {} {data}", auth.digest());
                io::stdout().flush()?;
                std::thread::sleep(std::time::Duration::from_secs(180));
            }
            Ok(())
        })
        .unwrap();
        panic!("no reset")
    } else {
        let auth = StreamBlob::from_parts(&env::var("QLGC_AUTH").unwrap(), 184).unwrap();
        let state = tx.inspect().unwrap();
        let receipt = if reverse {
            auth
        } else {
            tx.quarantine(&auth, view).unwrap()
        };
        tx.restore(&receipt, view).unwrap();
        assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
        drop(tx);
        s.revalidate(&plan, &roots, &pins, Limits::default())
            .unwrap();
        println!("QLGC_RECOVERED {phase} before={state:?} verified=true");
    }
}

#[test]
fn exact_location_and_record_binding() {
    let f = Lab::new();
    let a = blob(b"live");
    let c = blob(b"candidate");
    let roots = [Root::Leaf { descriptor: &a }];
    let view = Roots::new(&roots, &[], Limits::default());
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let p = s.preview(&roots, &[], Limits::default()).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    let auth = tx.intent();
    let old = f.0.join("old");
    fs::rename(f.object(&c), &old).unwrap();
    fs::write(f.object(&c), b"candidate").unwrap();
    assert!(tx.quarantine(&auth, view).is_err());
    fs::remove_file(f.object(&c)).unwrap();
    fs::rename(&old, f.object(&c)).unwrap();
    let dir = tx.proof.pin(&tx.path).unwrap();
    fs::create_dir(f.q().join(OBJECT)).unwrap();
    assert!(optional(&dir, OBJECT).is_err());
    fs::remove_dir(f.q().join(OBJECT)).unwrap();
    fs::rename(f.object(&c), f.q().join(OBJECT)).unwrap();
    assert!(tx.quarantine(&auth, view).is_err());
    fs::rename(f.q().join(OBJECT), f.object(&c)).unwrap();
    let r = tx.quarantine(&auth, view).unwrap();
    fs::rename(f.q().join(OBJECT), f.object(&c)).unwrap();
    assert!(tx.quarantine(&auth, view).is_err());
    assert!(tx.restore(&r, view).is_err());
}
#[test]
fn projection_preserves_all_other_objects_and_roots() {
    let f = Lab::new();
    let a = blob(b"live");
    let b = blob(b"leased");
    let c = blob(b"candidate");
    let roots = [Root::Leaf { descriptor: &a }];
    let pins = [Root::Leaf { descriptor: &b }];
    let store = StreamingCas::open_existing(&f.cache()).unwrap();
    let d = store.put_public(&b"another"[..]).unwrap();
    drop(store);
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let l = Limits::default();
    let p = s.preview(&roots, &pins, l).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    let intent = tx.intent();
    tx.quarantine(&intent, Roots::new(&roots, &pins, l))
        .unwrap();
    drop(tx);
    let after = s.preview(&roots, &pins, l).unwrap();
    p.without(&c, &after).unwrap();
    assert!(p.without(&d, &after).is_err());
    let wrong = StreamBlob::from_parts(c.digest(), c.size() + 1).unwrap();
    assert!(p.without(&wrong, &after).is_err());
    let flip = |at: usize| {
        let mut v = after.encode().unwrap();
        v[at] ^= 1;
        let end = v.len() - 32;
        let hash = Sha256::digest(&v[..end]);
        v[end..].copy_from_slice(&hash);
        Plan::decode_checked(&v).unwrap()
    };
    for at in [8, 72] {
        assert!(p.without(&c, &flip(at)).is_err());
    }
    fs::remove_file(f.object(&d)).unwrap();
    assert!(p
        .without(&c, &s.preview(&roots, &pins, l).unwrap())
        .is_err());
}

#[test]
fn new_reference_or_lease_and_replaced_directory_block_replay() {
    let f = Lab::new();
    let a = blob(b"live");
    let c = blob(b"candidate");
    let roots = [Root::Leaf { descriptor: &a }];
    let lease = [Root::Leaf { descriptor: &c }];
    let l = Limits::default();
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let p = s.preview(&roots, &[], l).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    let auth = tx.intent();
    for view in [
        Roots::new(&roots, &lease, l),
        Roots::new(&lease, &roots, l),
        Roots::new(&[], &roots, l),
    ] {
        assert!(tx.quarantine(&auth, view).is_err());
    }
    assert_eq!(fs::read_dir(f.q()).unwrap().count(), 0);
    drop(tx);
    let saved = f.0.join("saved");
    fs::rename(f.q(), &saved).unwrap();
    fs::create_dir(f.q()).unwrap();
    assert!(Transfer::bind(&mut s, &f.q(), OP, &p, &c).is_err());
    fs::remove_dir(f.q()).unwrap();
    create(&f.q()).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    assert_ne!(tx.intent(), auth);
    assert!(tx.quarantine(&auth, Roots::new(&roots, &[], l)).is_err());
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
}

#[test]
fn disk_full_preserves_pending_evidence_and_stages_block_recovery() {
    let f = Lab::new();
    let a = blob(b"live");
    let c = blob(b"candidate");
    let roots = [Root::Leaf { descriptor: &a }];
    let l = Limits::default();
    let view = Roots::new(&roots, &[], l);
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let p = s.preview(&roots, &[], l).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    let intent = tx.intent();
    // ERROR_DISK_FULL after rename, before receipt publication.
    let err = tx
        .execute(false, &intent, view, |phase| {
            if phase == Phase::Moved {
                Err(io::Error::from_raw_os_error(112))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(112));
    assert_eq!(tx.inspect().unwrap(), (1, true));
    let path = f.q().join("pending");
    let expected = fs::read(&path).unwrap();
    for i in 0..512 {
        let mut mutated = expected.clone();
        let bit = i * 787 % (8 * mutated.len());
        mutated[bit / 8] ^= 1 << (bit % 8);
        fs::write(&path, mutated).unwrap();
        assert!(tx.inspect().is_err());
    }
    fs::write(&path, expected).unwrap();
    let stray = f.q().join(".unknown-stage");
    fs::write(&stray, b"keep").unwrap();
    assert!(tx.quarantine(&intent, view).is_err());
    assert_eq!(fs::read(&stray).unwrap(), b"keep");
    fs::remove_file(stray).unwrap();
    let receipt = tx.quarantine(&intent, view).unwrap();
    assert_eq!(tx.restore(&receipt, view).unwrap(), Restore::Restored);
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
}

#[test]
fn world_stage_or_advanced_checkpoint_blocks_the_old_intent() {
    use crate::qlfs::worldgit::{create_journal, WorldCheckpoint, WorldJournal};
    let f = Lab::new();
    let src = f.0.join("world");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("level.dat"), b"first").unwrap();
    let path = f.0.join("refs");
    create_journal(&path).unwrap();
    let base = WorldCheckpoint::genesis("11111111-1111-4111-8111-111111111111").unwrap();
    let store = StreamingCas::open_existing(&f.cache()).unwrap();
    let j = WorldJournal::open(&store, &path).unwrap();
    let first = j
        .plan_public(&base, "33333333-3333-4333-8333-333333333333", &src)
        .unwrap();
    j.commit(&base, &first).unwrap();
    let roots = [Root::World {
        journal: &path,
        checkpoint: &first,
    }];
    let l = Limits::default();
    let c = blob(b"candidate");
    let p = crate::qlfs::gc_plan::preview(&store, &roots, &[], l).unwrap();
    drop(j);
    drop(store);
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    let intent = tx.intent();
    let stage = path.join(format!(".{OP}.stage"));
    fs::write(&stage, b"unresolved").unwrap();
    assert!(tx.quarantine(&intent, Roots::new(&roots, &[], l)).is_err());
    assert_eq!(fs::read(&stage).unwrap(), b"unresolved");
    assert_eq!(fs::read_dir(f.q()).unwrap().count(), 0);
    drop(tx);
    drop(s);
    fs::remove_file(stage).unwrap();
    let store = StreamingCas::open_existing(&f.cache()).unwrap();
    let j = WorldJournal::open(&store, &path).unwrap();
    fs::write(src.join("level.dat"), b"candidate").unwrap();
    let next = j
        .plan_public(&first, "44444444-4444-4444-8444-444444444444", &src)
        .unwrap();
    j.commit(&first, &next).unwrap();
    drop(j);
    drop(store);
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let current = [Root::World {
        journal: &path,
        checkpoint: &next,
    }];
    assert!(!s
        .preview(&current, &[], l)
        .unwrap()
        .candidates()
        .contains(&c));
    let mut tx = Transfer::bind(&mut s, &f.q(), OP, &p, &c).unwrap();
    for r in [&roots, &current] {
        assert!(tx.quarantine(&intent, Roots::new(r, &[], l)).is_err());
    }
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
}
#[test]
fn empty_journal_is_not_an_operation_directory() {
    use crate::qlfs::worldgit::WorldCheckpoint;
    let f = Lab::new();
    let path = f.q();
    let base = WorldCheckpoint::genesis("11111111-1111-4111-8111-111111111111").unwrap();
    let a = blob(b"live");
    let c = blob(b"candidate");
    let roots = [Root::Leaf { descriptor: &a }];
    let pins = [Root::World {
        journal: &path,
        checkpoint: &base,
    }];
    let l = Limits::default();
    let mut s = MaintenanceSession::open(&f.cache()).unwrap();
    let p = s.preview(&roots, &pins, l).unwrap();
    let mut tx = Transfer::bind(&mut s, &path, OP, &p, &c).unwrap();
    assert!(tx
        .quarantine(&tx.intent(), Roots::new(&roots, &pins, l))
        .is_err());
    assert_eq!(fs::read_dir(path).unwrap().count(), 0);
}

#[test]
fn reconstruction_budget_blocks_both_moves_before_intent_publication() {
    use crate::qlfs::{
        chunk_engine::{put_chunked_public, ChunkPolicy},
        manifest::ChunkManifest,
    };
    let f = Lab::new();
    let (a, b, c) = (blob(b"live"), blob(b"leased"), blob(b"candidate"));
    let store = StreamingCas::open(&f.cache()).unwrap();
    let data = b"world fixture";
    let content =
        put_chunked_public(&store, &data[..], ChunkPolicy::FixedV1, data.len() as u64).unwrap();
    let m = ChunkManifest::new(content.summary().clone(), content.chunks().to_vec()).unwrap();
    let mut encoded = Vec::new();
    let id = m.encode(&mut encoded).unwrap();
    store.put_verified_public(&encoded[..], &id).unwrap();
    drop(store);
    let roots = [
        Root::Leaf { descriptor: &a },
        Root::Manifest { descriptor: &id },
    ];
    let pins = [Root::Leaf { descriptor: &b }];
    let sufficient = Limits {
        max_reconstructed_bytes: data.len() as u64,
        ..Limits::default()
    };
    let insufficient = Limits {
        max_reconstructed_bytes: data.len() as u64 - 1,
        ..Limits::default()
    };
    let good = Roots::new(&roots, &pins, sufficient);
    let low = Roots::new(&roots, &pins, insufficient);
    let mut session = MaintenanceSession::open(&f.cache()).unwrap();
    let plan = session.preview(&roots, &pins, sufficient).unwrap();
    assert_eq!(plan.candidates(), std::slice::from_ref(&c));
    let mut tx = Transfer::bind(&mut session, &f.q(), OP, &plan, &c).unwrap();
    let intent = tx.intent();
    assert!(tx.quarantine(&intent, low).is_err());
    assert_eq!(fs::read_dir(f.q()).unwrap().count(), 0);
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
    let receipt = tx.quarantine(&intent, good).unwrap();
    assert!(tx.restore(&receipt, low).is_err());
    assert!(!f.q().join("returning").exists());
    assert_eq!(fs::read(f.q().join("object")).unwrap(), b"candidate");
    assert_eq!(tx.restore(&receipt, good).unwrap(), Restore::Restored);
    assert_eq!(fs::read(f.object(&c)).unwrap(), b"candidate");
}
