use super::*;
use crate::qlfs::{
    fsck::{Limits, Root},
    stream_cas::StreamingCas,
};
use std::{fs, path::PathBuf};
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("gc-plan-{}", crate::platform::uuid().unwrap()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn live_leased_and_unreachable_are_distinct() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.0).unwrap();
    let a = store.put_public(&b"live"[..]).unwrap();
    let b = store.put_public(&b"leased"[..]).unwrap();
    let c = store.put_public(&b"candidate"[..]).unwrap();
    let live = [Root::Leaf { descriptor: &a }];
    let leases = [Root::Leaf { descriptor: &b }];
    let plan = preview(&store, &live, &leases, Limits::default()).unwrap();
    assert_eq!(plan.candidates(), std::slice::from_ref(&c));
    assert_eq!(plan.candidate_bytes(), c.size());
    let encoded = plan.encode().unwrap();
    let anchor = plan.descriptor().unwrap();
    assert_eq!(
        anchor.digest(),
        "a3add1f87930ccb0fa5f77f3f4640aa09e6dbc09efa88ef6f87a3ffd446805d0"
    );
    assert_eq!(Plan::decode_trusted(&encoded, &anchor).unwrap(), plan);
    plan.revalidate(&store, &live, &leases, Limits::default())
        .unwrap();
    store.verify(&c).unwrap();
    let other = store.put_public(&b"new content"[..]).unwrap();
    assert!(plan
        .revalidate(&store, &live, &leases, Limits::default())
        .is_err());
    store.verify(&other).unwrap();
    store.verify(&c).unwrap();
}
#[test]
fn role_and_order_and_inflight_stage_protection() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.0).unwrap();
    let a = store.put_public(&b"a"[..]).unwrap();
    let b = store.put_public(&b"b"[..]).unwrap();
    let c = store.put_public(&b"c"[..]).unwrap();
    let l = [Root::Leaf { descriptor: &a }, Root::Leaf { descriptor: &b }];
    let r = [Root::Leaf { descriptor: &b }, Root::Leaf { descriptor: &a }];
    let first = preview(&store, &l, &[], Limits::default()).unwrap();
    assert_eq!(first, preview(&store, &r, &[], Limits::default()).unwrap());
    assert_ne!(
        first,
        preview(
            &store,
            &[Root::Leaf { descriptor: &a }],
            &[Root::Leaf { descriptor: &b }],
            Limits::default()
        )
        .unwrap()
    );
    assert!(preview(&store, &[], &r, Limits::default()).is_err());
    let stage =
        f.0.join(".qlcas-v1/.stream-11111111-1111-4111-8111-111111111111.stage");
    fs::write(&stage, b"unfinished").unwrap();
    assert!(preview(&store, &l, &[], Limits::default()).is_err());
    assert!(first
        .revalidate(&store, &l, &[], Limits::default())
        .is_err());
    assert_eq!(fs::read(&stage).unwrap(), b"unfinished");
    store.verify(&c).unwrap();
}
#[test]
fn lease_manifest_protects_chunks_not_just_manifest_bytes() {
    use crate::qlfs::{
        chunk_engine::{put_chunked_public, ChunkPolicy},
        manifest::ChunkManifest,
    };
    let f = Lab::new();
    let store = StreamingCas::open(&f.0).unwrap();
    let live = store.put_public(&b"root"[..]).unwrap();
    let obj = put_chunked_public(&store, &b"pending file"[..], ChunkPolicy::FixedV1, 12).unwrap();
    let chunk = obj.chunks()[0].blob.clone();
    let m = ChunkManifest::new(obj.summary().clone(), obj.chunks().to_vec()).unwrap();
    let mut bytes = vec![];
    let man = m.encode(&mut bytes).unwrap();
    store.put_verified_public(&bytes[..], &man).unwrap();
    let plan = preview(
        &store,
        &[Root::Leaf { descriptor: &live }],
        &[Root::Manifest { descriptor: &man }],
        Limits::default(),
    )
    .unwrap();
    assert!(plan.candidates().is_empty());
    store.verify(&chunk).unwrap();
    let dropped = preview(
        &store,
        &[Root::Leaf { descriptor: &live }],
        &[],
        Limits::default(),
    )
    .unwrap();
    assert_eq!(dropped.candidates().len(), 2);
    assert!(plan
        .revalidate(
            &store,
            &[Root::Leaf { descriptor: &live }],
            &[],
            Limits::default()
        )
        .is_err());
}

#[test]
fn journal_roots_anchor_every_generation_and_empty_is_not_authority() {
    use crate::qlfs::worldgit::{create_journal, WorldCheckpoint, WorldJournal};
    let f = Lab::new();
    let cache = f.0.join("cache");
    fs::create_dir(&cache).unwrap();
    let source = f.0.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("level.dat"), b"old").unwrap();
    let store = StreamingCas::open(&cache).unwrap();
    let refs = f.0.join("refs");
    create_journal(&refs).unwrap();
    let journal = WorldJournal::open(&store, &refs).unwrap();
    let zero = WorldCheckpoint::genesis("11111111-1111-4111-8111-111111111111").unwrap();
    let pending = store.put_public(&b"orphan"[..]).unwrap();
    assert!(preview(
        &store,
        &[Root::World {
            journal: &refs,
            checkpoint: &zero
        }],
        &[],
        Limits::default()
    )
    .is_err());
    let one = journal
        .plan_public(&zero, "22222222-2222-4222-8222-222222222222", &source)
        .unwrap();
    journal.commit(&zero, &one).unwrap();
    let p = preview(
        &store,
        &[Root::World {
            journal: &refs,
            checkpoint: &one,
        }],
        &[],
        Limits::default(),
    )
    .unwrap();
    assert_eq!(p.candidates(), std::slice::from_ref(&pending));
    fs::write(source.join("level.dat"), b"new").unwrap();
    let two = journal
        .plan_public(&one, "33333333-3333-4333-8333-333333333333", &source)
        .unwrap();
    journal.commit(&one, &two).unwrap();
    assert!(p
        .revalidate(
            &store,
            &[Root::World {
                journal: &refs,
                checkpoint: &one
            }],
            &[],
            Limits::default()
        )
        .is_err());
    let p2 = preview(
        &store,
        &[Root::World {
            journal: &refs,
            checkpoint: &two,
        }],
        &[],
        Limits::default(),
    )
    .unwrap();
    assert_eq!(p2.candidates(), std::slice::from_ref(&pending));
    store.verify(&pending).unwrap();
}

#[test]
#[ignore = "only in the isolated synthetic Windows VM"]
fn gc_plan_powercut_fixture() {
    use std::{env, io::Write};
    let phase = env::var("QLGC_PHASE").unwrap();
    assert!(matches!(phase.as_str(), "Previewed" | "Stale"));
    let root = PathBuf::from(env::var("QLGC_ROOT").unwrap());
    assert_eq!(
        root,
        PathBuf::from(r"C:\Users\LabQLFS\QLFS-Lab").join(format!("gc22-powercut-{phase}"))
    );
    let bytes = env::var("QLGC_PLAN_HEX").unwrap();
    let bytes: Vec<_> = bytes
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect();
    let anchor =
        StreamBlob::from_parts(&env::var("QLGC_PLAN_SHA").unwrap(), bytes.len() as u64).unwrap();
    let external = Plan::decode_trusted(&bytes, &anchor).unwrap();
    let blob = |v: &[u8]| raw_blob(&hash(v), v.len() as u64).unwrap();
    let a = blob(b"live");
    let b = blob(b"leased");
    let c = blob(b"candidate");
    let d = blob(b"new content");
    let live = [Root::Leaf { descriptor: &a }];
    let leased = [Root::Leaf { descriptor: &b }];
    let cache = root.join("cache");
    match env::var("QLGC_MODE").unwrap().as_str() {
        "write" => {
            fs::create_dir(&cache).unwrap();
            let store = StreamingCas::open(&cache).unwrap();
            for (bytes, expected) in [
                (&b"live"[..], &a),
                (&b"leased"[..], &b),
                (&b"candidate"[..], &c),
            ] {
                store.put_verified_public(bytes, expected).unwrap();
            }
            let plan = preview(&store, &live, &leased, Limits::default()).unwrap();
            assert_eq!(plan, external);
            if phase == "Stale" {
                store.put_verified_public(&b"new content"[..], &d).unwrap();
                assert!(plan
                    .revalidate(&store, &live, &leased, Limits::default())
                    .is_err());
            }
            std::thread::sleep(std::time::Duration::from_secs(12));
            println!("QLGC_READY {phase} {} {}", anchor.digest(), anchor.size());
            io::stdout().flush().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(180));
            panic!("no reset");
        }
        "verify" => {
            let store = StreamingCas::open_existing(&cache).unwrap();
            for item in [&a, &b, &c] {
                store.verify(item).unwrap();
            }
            if phase == "Stale" {
                store.verify(&d).unwrap();
                assert!(external
                    .revalidate(&store, &live, &leased, Limits::default())
                    .is_err());
            } else {
                external
                    .revalidate(&store, &live, &leased, Limits::default())
                    .unwrap();
            }
            assert_eq!(external.candidates(), &[c]);
            println!(
                "QLGC_RECOVERED {phase} candidate_preserved=true stale={}",
                phase == "Stale"
            );
        }
        _ => panic!("unexpected mode"),
    }
}

#[test]
fn root_kind_tags_and_exact_root_count() {
    use crate::qlfs::tree::TreeKind;
    let f = Lab::new();
    let store = StreamingCas::open(&f.0).unwrap();
    let a = store.put_public(&b"root"[..]).unwrap();
    let expected = |tag: u8| {
        let mut b = b"QLFS:GC:roots:v1\0".to_vec();
        b.push(1);
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&41u32.to_be_bytes());
        b.push(tag);
        b.extend_from_slice(&digest_raw(&a).unwrap());
        b.extend_from_slice(&a.size().to_be_bytes());
        b.push(2);
        b.extend_from_slice(&0u32.to_be_bytes());
        hash(&b)
    };
    assert_eq!(
        root_fingerprint(
            &[Root::Tree {
                descriptor: &a,
                kind: TreeKind::World
            }],
            &[]
        )
        .unwrap(),
        expected(3)
    );
    assert_eq!(
        root_fingerprint(
            &[Root::Tree {
                descriptor: &a,
                kind: TreeKind::Pack
            }],
            &[]
        )
        .unwrap(),
        expected(4)
    );
    let many = vec![Root::Leaf { descriptor: &a }; MAX_ROOTS];
    assert!(preview(&store, &many[..1], &many[1..], Limits::default()).is_ok());
    assert!(preview(
        &store,
        &many,
        &[Root::Leaf { descriptor: &a }],
        Limits::default()
    )
    .is_err());
}
