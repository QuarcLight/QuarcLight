use super::*;
use crate::qlfs::chunk_engine::{chunk_stream, ChunkPolicy};
use crate::qlfs::tree::TreeEntry;
use std::collections::HashMap;
const WORLD: &str = "f31703cabcdb120b969b59c6b17a2773a13e42c3953dc7a91f5200718f11ca8a";
const PACK: &str = "189e724e4fa13659feee12166dfed9bbb495edf4a8c09721807a7830df9e56b3";
fn fixture(kind: TreeKind, files: &[(&str, &[u8])]) -> (TreeDescriptor, HashMap<String, Vec<u8>>) {
    let mut objects = HashMap::new();
    let mut entries = vec![];
    for &(path, data) in files {
        let mut chunks = vec![];
        let summary = chunk_stream(data, ChunkPolicy::FixedV1, data.len() as u64, |c, bytes| {
            objects.insert(c.blob.digest().into(), bytes.to_vec());
            chunks.push(c.clone());
            Ok(())
        })
        .unwrap();
        let file = summary.whole.clone();
        let mut buf = vec![];
        let manifest = ChunkManifest::new(summary, chunks)
            .unwrap()
            .encode(&mut buf)
            .unwrap();
        objects.insert(manifest.digest().into(), buf);
        entries.push(TreeEntry {
            path: path.into(),
            file,
            manifest,
        });
    }
    (TreeDescriptor::new(kind, entries).unwrap(), objects)
}
fn sample(kind: TreeKind) -> (Vec<u8>, StreamBlob) {
    let (tree, objects) = fixture(kind, &[("level.dat", b"synthetic level")]);
    let mut data = vec![];
    let id = write_public(&tree, &mut data, |b| Ok(objects[b.digest()].clone())).unwrap();
    (data, id)
}
#[test]
fn independent_vectors() {
    for (kind, hash) in [(TreeKind::World, WORLD), (TreeKind::Pack, PACK)] {
        let (data, id) = sample(kind);
        assert_eq!(id, StreamBlob::from_parts(hash, 322).unwrap());
        assert_eq!(preview(&data[..], &id, kind).unwrap().total_bytes(), 15);
    }
}
fn anchor(bytes: &[u8]) -> StreamBlob {
    raw_blob(&Sha256::digest(bytes).into(), bytes.len() as u64).unwrap()
}
#[test]
fn strict_stream() {
    let kind = TreeKind::World;
    let (mut data, id) = sample(kind);
    assert!(preview(&data[..], &id, TreeKind::Pack).is_err());
    assert!(preview(&data[..], &anchor(&vec![0; 322]), kind).is_err());
    for i in 0..data.len() {
        assert!(preview(&data[..i], &id, kind).is_err());
        data[i] ^= 1;
        assert!(preview(&data[..], &anchor(&data), kind).is_err(), "{i}");
        data[i] ^= 1;
    }
    data.push(0);
    assert!(preview(&data[..], &id, kind).is_err());
    assert!(preview(&data[..], &anchor(&data), kind).is_err());
}
#[test]
fn restricted_paths_and_failed_export() {
    for path in ["a.QLKEY", "x.qlprofile/a", "x.qlvault"] {
        let (tree, _) = fixture(TreeKind::World, &[(path, b"")]);
        assert!(write_public(&tree, io::sink(), |_| panic!()).is_err());
    }
    let (tree, objects) = fixture(TreeKind::World, &[("x", b"foo")]);
    assert!(write_public(&tree, &mut [0u8; 48][..], |_| panic!()).is_err());
    for bad in [b"bar".to_vec(), vec![]] {
        assert!(write_public(&tree, io::sink(), |b| Ok(if b.size() == 3 {
            bad.clone()
        } else {
            objects[b.digest()].clone()
        }))
        .is_err());
    }
}
#[test]
fn whole_file_and_manifest_must_agree() {
    let (tree, objects) = fixture(TreeKind::World, &[("x", b"abc")]);
    let mut entries = tree.entries().to_vec();
    entries[0].file = anchor(b"def");
    let wrong = TreeDescriptor::new(TreeKind::World, entries.clone()).unwrap();
    assert!(write_public(&wrong, io::sink(), |b| Ok(objects[b.digest()].clone())).is_err());
    let m = ChunkManifest::decode_checked(&objects[entries[0].manifest.digest()][..]).unwrap();
    let mut summary = m.summary().clone();
    summary.whole = anchor(b"def");
    let mut buf = vec![];
    entries[0].manifest = ChunkManifest::new(summary, m.chunks().to_vec())
        .unwrap()
        .encode(&mut buf)
        .unwrap();
    let wrong = TreeDescriptor::new(TreeKind::World, entries).unwrap();
    assert!(write_public(&wrong, io::sink(), |b| Ok(if b.size() == 3 {
        b"abc".to_vec()
    } else {
        buf.clone()
    }))
    .is_err());
}
#[test]
fn changed_source_never_admits_unbound_objects() {
    let (bytes, id) = sample(TreeKind::World);
    let prior = TreeDescriptor::new(TreeKind::World, vec![]).unwrap();
    assert!(scan(
        &bytes[..],
        &id,
        TreeKind::World,
        Some(&prior),
        |_, _| panic!()
    )
    .is_err());
}
#[cfg(windows)]
#[test]
fn standalone_import() {
    use std::{fs, io::Cursor};
    let root = std::env::temp_dir().join(crate::platform::uuid().unwrap());
    fs::create_dir(&root).unwrap();
    let store = StreamingCas::open(&root).unwrap();
    let big = vec![7u8; 1024 * 1024 + 5];
    for (kind, leaf) in [(TreeKind::World, "world"), (TreeKind::Pack, "pack")] {
        let (t, objects) = fixture(
            kind,
            &[("a/b", &big), ("empty", b""), ("a/run.cmd", b"inert")],
        );
        let mut data = vec![];
        let id = write_public(&t, &mut data, |b| Ok(objects[b.digest()].clone())).unwrap();
        drop(objects);
        let run = |leaf| import_public(Cursor::new(&data), &id, kind, &store, &root, leaf);
        assert!(run("../bad").is_err());
        assert_eq!(run(leaf).unwrap(), RestoreOutcome::Committed);
        let dest = root.join(leaf);
        assert_eq!(fs::read(dest.join("a/b")).unwrap(), big);
        assert_eq!(fs::read(dest.join("empty")).unwrap(), b"");
        assert_eq!(fs::read(dest.join("a/run.cmd")).unwrap(), b"inert");
        fs::write(dest.join("empty"), b"keep").unwrap();
        assert!(run(leaf).is_err());
        assert_eq!(fs::read(dest.join("empty")).unwrap(), b"keep");
    }
    drop(store);
    fs::remove_dir_all(root).unwrap();
}
#[cfg(windows)]
#[test]
#[ignore = "dedicated synthetic Windows guest"]
fn bundle_powercut_fixture() {
    use std::{
        env, fs,
        io::{Cursor, Write},
    };
    let root = std::path::PathBuf::from(env::var("QLSP_ROOT").unwrap());
    let phase = env::var("QLSP_PHASE").unwrap();
    let kind = TreeKind::World;
    let (data, id) = sample(kind);
    let store = StreamingCas::open(&root).unwrap();
    let tree = ingest(Cursor::new(&data), &id, kind, &store).unwrap();
    match env::var("QLSP_MODE").unwrap().as_str() {
        "write" => {
            tree::restore::restore_descriptor_with(&store, &tree, &root, "out", |p, _| {
                if format!("{p:?}") == phase {
                    println!("QLSP_READY {phase} {} {}", id.digest(), id.size());
                    io::stdout().flush().unwrap();
                    std::thread::sleep(std::time::Duration::from_secs(180));
                }
                Ok(())
            })
            .unwrap();
            panic!("no reset")
        }
        "verify" => {
            assert_eq!(env::var("QLSP_HEAD_SHA").unwrap(), id.digest());
            let mut index = vec![];
            let td = tree.encode(&mut index).unwrap();
            let outcome = tree::recover_tree(&store, &index[..], &td, kind, &root, "out").unwrap();
            assert_eq!(
                fs::read(root.join("out/level.dat")).unwrap(),
                b"synthetic level"
            );
            println!("QLSP_RECOVERED {phase} {outcome:?}");
        }
        _ => panic!(),
    }
}

#[test]
fn exact_limits_before_payload() {
    let kind = TreeKind::World;
    let d = |n| StreamBlob::from_parts(WORLD, n).unwrap();
    let tree = TreeDescriptor::new(kind, vec![]).unwrap();
    let (mut bytes, id) = (vec![], d(0));
    assert_eq!(
        length(&tree, &d(MAX_BLOB_BYTES - 48)).unwrap(),
        MAX_BLOB_BYTES
    );
    assert!(length(&tree, &d(MAX_BLOB_BYTES - 47)).is_err());
    assert!(validate(b"", &id).is_err());
    assert!(validate(
        b"",
        &StreamBlob::from_parts(anchor(b"").digest(), 1).unwrap()
    )
    .is_err());
    let trusted = write_public(&tree, &mut bytes, |_| panic!()).unwrap();
    assert_eq!(preview(&bytes[..], &trusted, kind).unwrap(), tree);
    for (n, total, read) in [
        (MAX_TREE_BYTES + 1, MAX_BLOB_BYTES, false),
        (MAX_TREE_BYTES, MAX_BLOB_BYTES, true),
        (52, 99, false),
    ] {
        let mut data = header(kind, &d(n)).unwrap().to_vec();
        data.push(1);
        let mut input = io::Cursor::new(data);
        assert!(preview(&mut input, &d(total), kind).is_err());
        assert_eq!(input.position(), if read { 49 } else { 48 });
    }
    let (data, _) = sample(kind);
    let mut input = io::Cursor::new(data);
    assert!(preview(&mut input, &d(323), kind).is_err());
    assert_eq!(input.position(), 187);
}

#[test]
fn empty_directory_bundle_roundtrip_and_sensitive_markers() {
    let (base, objects) = fixture(TreeKind::World, &[("level.dat", b"synthetic")]);
    let t = TreeDescriptor::new_with_empty_dirs(
        TreeKind::World,
        base.entries().to_vec(),
        vec!["region/empty".into()],
    )
    .unwrap();
    let mut data = vec![];
    let id = write_public(&t, &mut data, |b| Ok(objects[b.digest()].clone())).unwrap();
    assert_eq!(preview(&data[..], &id, TreeKind::World).unwrap(), t);
    for bad in ["key.qlkey", "x.qlvault/leaf", "x.qlprofile"] {
        let t =
            TreeDescriptor::new_with_empty_dirs(TreeKind::World, vec![], vec![bad.into()]).unwrap();
        assert!(write_public(&t, io::sink(), |_| panic!()).is_err());
    }
}

#[cfg(windows)]
#[test]
fn v2_bundle_import_creates_empty_dirs_without_extra_payload() {
    use std::{fs, io::Cursor};
    let root = std::env::temp_dir().join(crate::platform::uuid().unwrap());
    fs::create_dir(&root).unwrap();
    let store = StreamingCas::open(&root).unwrap();
    for (kind, leaf) in [(TreeKind::World, "world"), (TreeKind::Pack, "pack")] {
        let tree =
            TreeDescriptor::new_with_empty_dirs(kind, vec![], vec!["nested/empty".into()]).unwrap();
        let mut data = vec![];
        let id = write_public(&tree, &mut data, |_| {
            panic!("empty dirs must not fetch blobs")
        })
        .unwrap();
        assert_eq!(
            import_public(Cursor::new(&data), &id, kind, &store, &root, leaf).unwrap(),
            RestoreOutcome::Committed
        );
        assert_eq!(
            fs::read_dir(root.join(leaf).join("nested/empty"))
                .unwrap()
                .count(),
            0
        );
    }
    drop(store);
    fs::remove_dir_all(root).unwrap();
}
