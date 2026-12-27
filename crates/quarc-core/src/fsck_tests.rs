use super::*;
use crate::qlfs::{
    stream_cas::StreamingCas,
    worldgit::{create_journal, WorldCheckpoint, WorldJournal},
};
use std::{fs, path::PathBuf};

struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("qlfs-fsck-{}", crate::platform::uuid().unwrap()));
        fs::create_dir(&root).unwrap();
        for name in ["cache", "source", "refs-parent"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        fs::write(root.join("source/level.dat"), b"version one").unwrap();
        Self(root)
    }
    fn cache(&self) -> PathBuf {
        self.0.join("cache")
    }
    fn refs(&self) -> PathBuf {
        self.0.join("refs-parent/refs")
    }
    fn blob(&self, b: &StreamBlob) -> PathBuf {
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

#[test]
fn absent_store_does_not_create_it() {
    let f = Lab::new();
    assert!(StreamingCas::open_existing(&f.cache()).is_err());
    assert!(!f.cache().join(".qlcas-v1").exists());
}

#[test]
fn historic_content_and_unreferenced_objects() {
    const W: &str = "11111111-1111-4111-8111-111111111111";
    const A: &str = "22222222-2222-4222-8222-222222222222";
    const B: &str = "33333333-3333-4333-8333-333333333333";
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    create_journal(&f.refs()).unwrap();
    let j = WorldJournal::open(&store, &f.refs()).unwrap();
    let zero = WorldCheckpoint::genesis(W).unwrap();
    let one = j.plan_public(&zero, A, &f.0.join("source")).unwrap();
    j.commit(&zero, &one).unwrap();
    fs::write(f.0.join("source/level.dat"), b"version two").unwrap();
    let two = j.plan_public(&one, B, &f.0.join("source")).unwrap();
    j.commit(&one, &two).unwrap();
    let orphan = store.put_public(&b"unreferenced"[..]).unwrap();
    let refs = f.refs();
    let roots = [Root::World {
        journal: &refs,
        checkpoint: &two,
    }];
    let report = audit(&store, &roots, Limits::default()).unwrap();
    assert_eq!(report.unreferenced, vec![orphan.clone()]);
    assert_eq!(report.objects, report.referenced + 1);
    assert!(f.blob(&orphan).exists());
    let before = store.put_public(&b"version one"[..]).unwrap();
    assert!(f.blob(&before).exists());
    fs::remove_file(f.blob(&before)).unwrap();
    assert!(audit(&store, &roots, Limits::default()).is_err());
    assert!(f.blob(&orphan).exists());
}

#[test]
fn malformed_corrupt_and_bounded_inventory_never_mutates() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let b = store.put_public(&b"abcdef"[..]).unwrap();
    let lim = Limits {
        max_bytes: 5,
        ..Limits::default()
    };
    assert!(audit(&store, &[], lim).is_err());
    assert_eq!(
        audit(&store, &[], Limits::default()).unwrap().unreferenced,
        vec![b.clone()]
    );
    let foreign = f.cache().join(".qlcas-v1/unknown");
    fs::write(&foreign, b"preserve").unwrap();
    assert!(audit(&store, &[], Limits::default()).is_err());
    assert_eq!(fs::read(&foreign).unwrap(), b"preserve");
    fs::remove_file(&foreign).unwrap();
    let path = f.blob(&b);
    fs::write(&path, b"ABCDEF").unwrap();
    assert!(audit(&store, &[], Limits::default()).is_err());
    assert_eq!(fs::read(path).unwrap(), b"ABCDEF");
}

#[test]
fn stage_is_not_an_object_or_deletion_candidate() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let stage = f
        .cache()
        .join(".qlcas-v1/.stream-11111111-1111-4111-8111-111111111111.stage");
    fs::write(&stage, b"unfinished stage").unwrap();
    let report = audit(&store, &[], Limits::default()).unwrap();
    assert_eq!(report.stages, 1);
    assert_eq!(report.objects, 0);
    assert!(report.unreferenced.is_empty());
    assert_eq!(fs::read(stage).unwrap(), b"unfinished stage");
}

fn pack(store: &StreamingCas, fake_whole: bool) -> (StreamBlob, StreamBlob) {
    use crate::qlfs::{
        chunk_engine::{put_chunked_public, ChunkPolicy},
        tree::TreeEntry,
    };
    let object = put_chunked_public(store, &b"public data"[..], ChunkPolicy::FixedV1, 11).unwrap();
    let mut summary = object.summary().clone();
    if fake_whole {
        summary.whole = StreamBlob::from_parts(&"a".repeat(64), 11).unwrap();
    }
    let manifest = ChunkManifest::new(summary.clone(), object.chunks().to_vec()).unwrap();
    let mut bytes = Vec::new();
    let man = manifest.encode(&mut bytes).unwrap();
    store.put_verified_public(&bytes[..], &man).unwrap();
    let tree = TreeDescriptor::new(
        TreeKind::Pack,
        vec![TreeEntry {
            path: "mods/public.bin".into(),
            file: summary.whole,
            manifest: man,
        }],
    )
    .unwrap();
    let mut bytes = Vec::new();
    let id = tree.encode(&mut bytes).unwrap();
    store.put_verified_public(&bytes[..], &id).unwrap();
    (id, object.chunks()[0].blob.clone())
}

#[test]
fn pack_roots_check_whole_file_kind_edges_and_duplicates() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let (tree, chunk) = pack(&store, false);
    let root = Root::Tree {
        descriptor: &tree,
        kind: TreeKind::Pack,
    };
    let rep = audit(&store, &[root], Limits::default()).unwrap();
    assert_eq!((rep.objects, rep.referenced, rep.bytes > 11), (3, 3, true));
    assert!(rep.unreferenced.is_empty());
    let duplicate = [
        Root::Tree {
            descriptor: &tree,
            kind: TreeKind::Pack,
        },
        Root::Tree {
            descriptor: &tree,
            kind: TreeKind::Pack,
        },
    ];
    let rep = audit(
        &store,
        &duplicate,
        Limits {
            max_edges: 4,
            ..Limits::default()
        },
    )
    .unwrap();
    assert_eq!(rep.referenced, 3);
    assert!(audit(
        &store,
        &duplicate,
        Limits {
            max_edges: 3,
            ..Limits::default()
        }
    )
    .is_err());
    let wrong = [
        Root::Tree {
            descriptor: &tree,
            kind: TreeKind::Pack,
        },
        Root::Tree {
            descriptor: &tree,
            kind: TreeKind::World,
        },
    ];
    assert!(audit(&store, &wrong, Limits::default()).is_err());
    let bad_size = StreamBlob::from_parts(tree.digest(), tree.size() + 1).unwrap();
    assert!(audit(
        &store,
        &[Root::Tree {
            descriptor: &bad_size,
            kind: TreeKind::Pack
        }],
        Limits::default()
    )
    .is_err());
    let (fake, _) = pack(&store, true);
    assert!(audit(
        &store,
        &[Root::Tree {
            descriptor: &fake,
            kind: TreeKind::Pack
        }],
        Limits::default()
    )
    .is_err());
    assert_eq!(fs::read(f.blob(&chunk)).unwrap(), b"public data");
}

#[test]
fn physical_layout_and_budget_guards() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let b = store.put_public(&b"abc"[..]).unwrap();
    assert!(audit(
        &store,
        &[],
        Limits {
            max_objects: 0,
            ..Limits::default()
        }
    )
    .is_err());
    let limit = Limits {
        max_objects: 1,
        max_bytes: 3,
        max_edges: 0,
        max_reconstructed_bytes: 0,
    };
    assert_eq!(audit(&store, &[], limit).unwrap().bytes, 3);
    for lim in [
        Limits {
            max_objects: MAX_OBJECTS + 1,
            ..Limits::default()
        },
        Limits {
            max_bytes: MAX_BLOB_BYTES * MAX_OBJECTS as u64 + 1,
            ..Limits::default()
        },
        Limits {
            max_edges: MAX_EDGES + 1,
            ..Limits::default()
        },
    ] {
        assert!(audit(&store, &[], lim).is_err());
    }
    let obj = f.blob(&b);
    let wrong_shard = f.cache().join(".qlcas-v1/00");
    fs::create_dir_all(&wrong_shard).unwrap();
    let misplaced = wrong_shard.join(obj.file_name().unwrap());
    fs::copy(&obj, &misplaced).unwrap();
    assert!(audit(&store, &[], Limits::default()).is_err());
    fs::remove_file(&misplaced).unwrap();
    let alias = f.0.join("alias");
    fs::hard_link(&obj, &alias).unwrap();
    assert!(audit(&store, &[], Limits::default()).is_err());
    fs::remove_file(alias).unwrap();
    fs::write(format!("{}:hidden", obj.display()), b"secret stream").unwrap();
    assert!(audit(&store, &[], Limits::default()).is_err());
    assert_eq!(fs::read(&obj).unwrap(), b"abc");
}

#[test]
fn excessive_roots_and_bad_stage_names_fail_closed() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let (tree, _) = pack(&store, false);
    let roots: Vec<_> = (0..=MAX_ROOTS)
        .map(|_| Root::Tree {
            descriptor: &tree,
            kind: TreeKind::Pack,
        })
        .collect();
    assert!(audit(&store, &roots, Limits::default()).is_err());
    let invalid = f.cache().join(".qlcas-v1/.stream-invalid.stage");
    fs::write(&invalid, b"leave untouched").unwrap();
    assert!(audit(&store, &[], Limits::default()).is_err());
    assert_eq!(fs::read(invalid).unwrap(), b"leave untouched");
}

#[test]
#[ignore = "only on the isolated synthetic Windows VM"]
fn fsck_powercut_fixture() {
    use std::{env, io::Write};
    let phase = env::var("QLFS_FSCK_PHASE").unwrap();
    assert!(matches!(phase.as_str(), "Inventory" | "Complete"));
    let root = PathBuf::from(env::var("QLFS_FSCK_ROOT").unwrap());
    assert_eq!(
        root,
        PathBuf::from(r"C:\Users\LabQLFS\QLFS-Lab").join(format!("fsck21-powercut-{phase}"))
    );
    let expected = StreamBlob::from_parts(&env::var("QLFS_FSCK_TREE").unwrap(), 145).unwrap();
    let orphan = StreamBlob::from_parts(&env::var("QLFS_FSCK_ORPHAN").unwrap(), 12).unwrap();
    let cache = root.join("cache");
    let roots = [Root::Tree {
        descriptor: &expected,
        kind: TreeKind::Pack,
    }];
    let check = |store: &StreamingCas| {
        let report = audit(store, &roots, Limits::default()).unwrap();
        assert_eq!(
            (report.objects, report.referenced, report.stages),
            (4, 3, 0)
        );
        assert_eq!(report.unreferenced, vec![orphan.clone()]);
        report
    };
    match env::var("QLFS_FSCK_MODE").unwrap().as_str() {
        "write" => {
            fs::create_dir(&cache).unwrap();
            let store = StreamingCas::open(&cache).unwrap();
            let (actual, _) = pack(&store, false);
            assert_eq!(actual, expected);
            assert_eq!(store.put_public(&b"unreferenced"[..]).unwrap(), orphan);
            check(&store);
            std::thread::sleep(std::time::Duration::from_secs(12));
            audit_with(&store, &roots, Limits::default(), |p| {
                if format!("{p:?}") == phase {
                    println!(
                        "QLFS_FSCK_READY {phase} {} {} {}",
                        expected.digest(),
                        expected.size(),
                        orphan.digest()
                    );
                    io::stdout().flush()?;
                    std::thread::sleep(std::time::Duration::from_secs(180));
                }
                Ok(())
            })
            .unwrap();
            panic!("no reset");
        }
        "verify" => {
            let store = StreamingCas::open_existing(&cache).unwrap();
            let report = check(&store);
            let mut orphan_bytes = Vec::new();
            store.copy_verified(&orphan, &mut orphan_bytes).unwrap();
            assert_eq!(orphan_bytes, b"unreferenced");
            println!(
                "QLFS_FSCK_RECOVERED {phase} objects={} refs={} orphan={}",
                report.objects,
                report.referenced,
                report.unreferenced.len()
            );
        }
        _ => panic!("unexpected test mode"),
    }
}

#[test]
fn namespace_grammar_exact_boundaries() {
    use crate::qlfs::fsck_layout::{namespace_name, object_digest, NamespaceName};
    let id = "11111111-1111-4111-8111-111111111111";
    assert_eq!(namespace_name("af"), Some(NamespaceName::Shard("af")));
    for bad in [
        "a",
        "aaa",
        "AF",
        "a!",
        "/",
        "é",
        ".stream-abc.stage",
        ".stream-11111111-1111-4111-8111-111111111111.stage.extra",
    ] {
        assert!(namespace_name(bad).is_none(), "{bad}");
    }
    assert_eq!(
        namespace_name(&format!(".stream-{id}.stage")),
        Some(NamespaceName::Stage(id))
    );
    let hash = "af".repeat(32);
    let name = format!("{hash}.blob");
    assert_eq!(object_digest("af", &name), Some(hash.as_str()));
    for shard in ["a", "aff", "AF", "", "bf", "../af"] {
        assert!(object_digest(shard, &name).is_none());
    }
    for bad in [
        format!("{}.blob", "af".repeat(31)),
        format!("{}.blob", "af".repeat(33)),
        format!("{}.blob", hash.to_uppercase()),
        format!("{hash}.BLOB"),
        format!("{hash}.blob.extra"),
    ] {
        assert!(object_digest("af", &bad).is_none());
    }
}

#[test]
fn metadata_limits_and_reused_manifest_checks() {
    for max in [
        crate::qlfs::tree::MAX_TREE_BYTES,
        crate::qlfs::manifest::MAX_MANIFEST_BYTES,
    ] {
        assert!(bounded_metadata(max, max).is_ok());
        assert!(bounded_metadata(max - 1, max).is_ok());
        assert!(bounded_metadata(max + 1, max).is_err());
    }
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let (id, _) = pack(&store, false);
    let mut bytes = Vec::new();
    store.copy_verified(&id, &mut bytes).unwrap();
    let tree = TreeDescriptor::decode_trusted(&bytes[..], &id, TreeKind::Pack).unwrap();
    let entry = tree.entries()[0].clone();
    let mut other = entry.clone();
    other.path = "mods/second.bin".into();
    let make = |other| {
        let t = TreeDescriptor::new(TreeKind::Pack, vec![entry.clone(), other]).unwrap();
        let mut bytes = Vec::new();
        let id = t.encode(&mut bytes).unwrap();
        store.put_verified_public(&bytes[..], &id).unwrap()
    };
    let same = make(other.clone());
    assert!(audit(
        &store,
        &[Root::Tree {
            descriptor: &same,
            kind: TreeKind::Pack
        }],
        Limits::default()
    )
    .is_ok());
    other.file = StreamBlob::from_parts(&"f".repeat(64), other.file.size()).unwrap();
    let wrong = make(other);
    assert!(audit(
        &store,
        &[Root::Tree {
            descriptor: &wrong,
            kind: TreeKind::Pack
        }],
        Limits::default()
    )
    .is_err());
}

#[test]
fn exact_upper_budgets_and_empty_history() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    create_journal(&f.refs()).unwrap();
    let zero = WorldCheckpoint::genesis("11111111-1111-4111-8111-111111111111").unwrap();
    let refs = f.refs();
    let limits = Limits {
        max_objects: MAX_OBJECTS,
        max_bytes: MAX_BLOB_BYTES * MAX_OBJECTS as u64,
        max_edges: 0,
        max_reconstructed_bytes: 0,
    };
    assert!(audit(
        &store,
        &[Root::World {
            journal: &refs,
            checkpoint: &zero
        }],
        limits
    )
    .is_ok());
    let mut stages = Vec::new();
    for i in 0..1024 {
        let stage = f
            .cache()
            .join(".qlcas-v1")
            .join(format!(".stream-00000000-0000-4000-8000-{i:012x}.stage"));
        fs::write(&stage, []).unwrap();
        stages.push(stage);
    }
    assert_eq!(audit(&store, &[], limits).unwrap().stages, 1024);
    let extra = f
        .cache()
        .join(".qlcas-v1/.stream-00000000-0000-4000-8000-000000000400.stage");
    fs::write(&extra, []).unwrap();
    assert!(audit(&store, &[], limits).is_err());
    fs::remove_file(extra).unwrap();
    assert!(stages.iter().all(|s| s.exists()));
    let (tree, _) = pack(&store, false);
    let roots: Vec<_> = (0..MAX_ROOTS)
        .map(|_| Root::Tree {
            descriptor: &tree,
            kind: TreeKind::Pack,
        })
        .collect();
    assert!(audit(&store, &roots, Limits::default()).is_ok());
}

#[test]
fn direct_cas_reads_and_dedup_refuse_undeclared_ntfs_streams() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let b = store.put_public(&b"fixture"[..]).unwrap();
    let path = f.blob(&b);
    let stream = format!("{}:extra", path.display());
    fs::write(&stream, b"synthetic hidden stream").unwrap();
    let mut copied = Vec::new();
    let verified = store.verify(&b);
    let copied_result = store.copy_verified(&b, &mut copied);
    let dedup = store.put_verified_public(&b"fixture"[..], &b);
    assert!(verified.is_err(), "verify accepted an undeclared stream");
    assert!(copied_result.is_err());
    assert!(copied.is_empty());
    assert!(dedup.is_err());
    assert_eq!(fs::read(&path).unwrap(), b"fixture");
    assert_eq!(fs::read(&stream).unwrap(), b"synthetic hidden stream");
}

#[test]
fn direct_cas_reads_refuse_undeclared_ntfs_streams_on_namespace_and_shard() {
    for shard in [false, true] {
        let f = Lab::new();
        let store = StreamingCas::open(&f.cache()).unwrap();
        let b = store.put_public(&b"fixture"[..]).unwrap();
        let path = f.blob(&b);
        let namespace = f.cache().join(".qlcas-v1");
        let directory = if shard {
            path.parent().unwrap()
        } else {
            &namespace
        };
        let stream = format!("{}:extra", directory.display());
        fs::write(&stream, b"synthetic hidden stream").unwrap();
        assert!(
            store.verify(&b).is_err(),
            "unverified directory streams: shard={shard}"
        );
        assert!(store.put_verified_public(&b"fixture"[..], &b).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"fixture");
        assert_eq!(fs::read(&stream).unwrap(), b"synthetic hidden stream");
    }
}

/// Real files on NTFS, not just encoded descriptors. Populate a synthetic
/// fixture directly so this measures inventory/graph scan, not publication speed.
#[test]
#[ignore = "explicit isolated scale lab: creates 100000 small physical files"]
fn physical_inventory_one_hundred_thousand_objects() {
    use crate::qlfs::{gc_plan, manifest::raw_blob};
    use std::{io::Write, time::Instant};
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let dir = f.cache().join(".qlcas-v1");
    for i in 0..256 {
        fs::create_dir(dir.join(format!("{i:02x}"))).unwrap();
    }
    let start = Instant::now();
    let mut root = None;
    for i in 0..MAX_OBJECTS {
        let data = (i as u64).to_be_bytes();
        let id = raw_blob(&Sha256::digest(data).into(), data.len() as u64).unwrap();
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(f.blob(&id))
            .unwrap();
        file.write_all(&data).unwrap();
        if i == 0 {
            root = Some(id);
        }
    }
    let fixture_time = start.elapsed();
    let root = root.unwrap();
    let roots = [Root::Leaf { descriptor: &root }];
    let start = Instant::now();
    let plan = gc_plan::preview(&store, &roots, &[], Limits::default()).unwrap();
    let scan = start.elapsed();
    assert_eq!(plan.candidates().len(), MAX_OBJECTS - 1);
    assert_eq!(plan.candidate_bytes(), (MAX_OBJECTS as u64 - 1) * 8);
    assert!(!plan.candidates().contains(&root));
    assert_eq!(fs::read(f.blob(&root)).unwrap(), 0u64.to_be_bytes());
    let count: usize = fs::read_dir(&dir)
        .unwrap()
        .map(|shard| fs::read_dir(shard.unwrap().path()).unwrap().count())
        .sum();
    assert_eq!(count, MAX_OBJECTS);
    let anchor = plan.descriptor().unwrap();
    assert_eq!(
        gc_plan::Plan::decode_trusted(&plan.encode().unwrap(), &anchor).unwrap(),
        plan
    );
    println!("QLFS_PHYSICAL_SCALE files={count} logical_bytes={} fixture_ms={} preview_ms={} candidates={} plan={}", count*8, fixture_time.as_millis(), scan.as_millis(), plan.candidates().len(), anchor.digest());
}

#[test]
fn logical_reconstruction_budget_counts_distinct_manifests_not_duplicate_roots() {
    use crate::qlfs::{
        chunk_engine::{put_chunked_public, ChunkPolicy},
        gc_plan,
    };
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let data = b"public data";
    let publish = |policy| {
        let object = put_chunked_public(&store, &data[..], policy, data.len() as u64).unwrap();
        let manifest =
            ChunkManifest::new(object.summary().clone(), object.chunks().to_vec()).unwrap();
        let mut encoded = Vec::new();
        let id = manifest.encode(&mut encoded).unwrap();
        store.put_verified_public(&encoded[..], &id).unwrap();
        id
    };
    let a = publish(ChunkPolicy::FixedV1);
    let b = publish(ChunkPolicy::GearV1);
    assert_ne!(a, b);
    let x = Root::Manifest { descriptor: &a };
    let y = Root::Manifest { descriptor: &b };
    let limit = |n| Limits {
        max_reconstructed_bytes: n,
        ..Limits::default()
    };
    assert!(
        audit(&store, &[x], limit(10)).is_err(),
        "logical budget was ignored"
    );
    assert!(gc_plan::preview(&store, &[x, y], &[], limit(21)).is_err());
    assert_eq!(
        audit(&store, &[x, x], limit(11))
            .unwrap()
            .reconstructed_bytes,
        11
    );
    let rep = audit(&store, &[x, y], limit(22)).unwrap();
    assert_eq!(
        (rep.objects, rep.referenced, rep.reconstructed_bytes),
        (3, 3, 22)
    );
    assert!(rep.unreferenced.is_empty());
    assert_eq!(
        audit(&store, &[x], limit(100)).unwrap().reconstructed_bytes,
        11
    );
    assert_eq!(
        audit(&store, &[], limit(100)).unwrap().reconstructed_bytes,
        0
    );
    assert_eq!(audit(&store, &[], limit(0)).unwrap().reconstructed_bytes, 0);
    assert!(audit(&store, &[], limit(MAX_RECONSTRUCTED_BYTES + 1)).is_err());
    assert!(store.verify(&a).is_ok());
    assert!(store.verify(&b).is_ok());
}

#[test]
fn logical_reconstruction_budget_counts_repeated_chunks_and_preserves_graph() {
    use crate::qlfs::chunk_engine::{put_chunked_public, ChunkPolicy, AVG_CHUNK};
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let data = vec![42u8; AVG_CHUNK * 2];
    let object =
        put_chunked_public(&store, &data[..], ChunkPolicy::FixedV1, data.len() as u64).unwrap();
    assert_eq!(object.chunks().len(), 2);
    assert_eq!(object.chunks()[0].blob, object.chunks()[1].blob);
    let manifest = ChunkManifest::new(object.summary().clone(), object.chunks().to_vec()).unwrap();
    let mut encoded = Vec::new();
    let id = manifest.encode(&mut encoded).unwrap();
    store.put_verified_public(&encoded[..], &id).unwrap();
    let roots = [Root::Manifest { descriptor: &id }];
    let limit = |n| Limits {
        max_reconstructed_bytes: n,
        ..Limits::default()
    };
    assert!(
        audit(&store, &roots, limit(AVG_CHUNK as u64)).is_err(),
        "counted only deduplicated bytes"
    );
    let rep = audit(&store, &roots, limit(data.len() as u64)).unwrap();
    assert_eq!(rep.reconstructed_bytes, data.len() as u64);
    assert_eq!(rep.objects, 2);
    assert_eq!(rep.referenced, 2);
    assert_eq!(rep.bytes, AVG_CHUNK as u64 + id.size());
    assert!(rep.unreferenced.is_empty());
    assert!(store.verify(&id).is_ok());
}

#[test]
fn v2_directory_markers_do_not_require_cas_objects() {
    let f = Lab::new();
    let store = StreamingCas::open(&f.cache()).unwrap();
    let tree =
        TreeDescriptor::new_with_empty_dirs(TreeKind::Pack, vec![], vec!["empty".into()]).unwrap();
    let mut bytes = Vec::new();
    let id = tree.encode(&mut bytes).unwrap();
    store.put_verified_public(&bytes[..], &id).unwrap();
    assert!(audit(
        &store,
        &[Root::Tree {
            descriptor: &id,
            kind: TreeKind::Pack
        }],
        Limits::default()
    )
    .is_ok());
}
