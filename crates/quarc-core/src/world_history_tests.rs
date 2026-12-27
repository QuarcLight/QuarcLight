use super::*;
use crate::qlfs::tree::TreeEntry;
use sha2::{Digest, Sha256};

const W: &str = "11111111-1111-4111-8111-111111111111";
const A: &str = "22222222-2222-4222-8222-222222222222";
const B: &str = "33333333-3333-4333-8333-333333333333";

fn blob(tag: &str, bytes: u64) -> StreamBlob {
    StreamBlob::from_parts(&tag.repeat(32), bytes).unwrap()
}

#[test]
fn newest_first_checks_all_ancestors_once() {
    let first = Snapshot::genesis(W, A, blob("ca", 52)).unwrap();
    let mut one = Vec::new();
    let root = first.encode(&mut one).unwrap();
    let second = Snapshot::child(&first, &root, B, blob("ca", 52)).unwrap();
    let mut two = Vec::new();
    let head = second.encode(&mut two).unwrap();
    let mut requests = vec![];
    let records = history(W, &head, |reference| {
        requests.push(reference.clone());
        Ok(if reference == &head {
            two.clone()
        } else {
            one.clone()
        })
    })
    .unwrap();
    assert_eq!(requests, [head.clone(), root.clone()]);
    assert_eq!(records, [second, first]);

    assert!(history(A, &head, |_| Ok(two.clone())).is_err());
    assert_eq!(
        history(W, &head, |id| {
            if id == &head {
                Ok(two.clone())
            } else {
                Err(io::ErrorKind::NotFound.into())
            }
        })
        .unwrap_err()
        .kind(),
        io::ErrorKind::NotFound
    );
    assert!(history(W, &head, |_| Ok(one.clone())).is_err());
    for bad in [
        one[..199].to_vec(),
        [one.as_slice(), &[0]].concat(),
        vec![0; 200],
    ] {
        assert!(history(W, &head, |id| {
            Ok(if id == &head {
                two.clone()
            } else {
                bad.clone()
            })
        })
        .is_err());
    }

    // A validly sealed child still cannot skip a generation or change worlds.
    for (offset, value) in [(87, 3), (8, b'2')] {
        let mut altered = two.clone();
        altered[offset] = value;
        let checksum = Sha256::digest(&altered[..168]);
        altered[168..].copy_from_slice(&checksum);
        let trusted =
            StreamBlob::from_parts(&format!("{:x}", Sha256::digest(&altered)), 200).unwrap();
        assert!(Snapshot::decode_trusted(&altered[..], &trusted).is_ok());
        let world = if offset == 8 {
            "21111111-1111-4111-8111-111111111111"
        } else {
            W
        };
        assert!(history(world, &trusted, |id| {
            Ok(if id == &trusted {
                altered.clone()
            } else {
                one.clone()
            })
        })
        .is_err());
    }
}

fn entry(path: &str, content: &str, manifest: &str) -> TreeEntry {
    TreeEntry {
        path: path.into(),
        file: blob(content, 10),
        manifest: blob(manifest, 120),
    }
}

#[test]
fn compares_exact_paths_and_file_identity_in_tree_order() {
    use Change::*;
    let before = TreeDescriptor::new(
        TreeKind::World,
        vec![
            entry("region/a.mca", "ab", "11"),
            entry("region/B.mca", "ab", "11"),
            entry("gone", "ab", "11"),
            entry("level.dat", "ab", "11"),
            entry("Same", "ab", "11"),
        ],
    )
    .unwrap();
    let after = TreeDescriptor::new(
        TreeKind::World,
        vec![
            entry("region/B.mca", "ab", "22"),
            entry("region/A.mca", "ab", "11"),
            entry("z", "ab", "11"),
            entry("level.dat", "cc", "22"),
            entry("added", "ab", "11"),
            entry("Same", "ab", "11"),
        ],
    )
    .unwrap();
    assert_eq!(
        diff(&before, &after).unwrap(),
        [
            Added {
                path: "added".into()
            },
            Removed {
                path: "gone".into()
            },
            Modified {
                path: "level.dat".into()
            },
            Removed {
                path: "region/a.mca".into()
            },
            Added {
                path: "region/A.mca".into()
            },
            Added { path: "z".into() },
        ]
    );
    assert_eq!(
        diff(&after, &before).unwrap().last(),
        Some(&Removed { path: "z".into() })
    );
    assert!(diff(&after, &after).unwrap().is_empty());
    let pack = TreeDescriptor::new(TreeKind::Pack, vec![]).unwrap();
    assert!(diff(&pack, &after).is_err());
    assert!(diff(&before, &pack).is_err());
}

#[test]
fn directory_diff_reports_type_changes_and_removals() {
    use Change::*;
    let before = TreeDescriptor::new_with_empty_dirs(
        TreeKind::World,
        vec![entry("file", "ab", "11")],
        vec!["empty".into(), "gone".into()],
    )
    .unwrap();
    let after = TreeDescriptor::new_with_empty_dirs(
        TreeKind::World,
        vec![entry("empty", "ab", "11")],
        vec!["file".into(), "new".into()],
    )
    .unwrap();
    assert_eq!(
        diff(&before, &after).unwrap(),
        [
            DirectoryRemoved {
                path: "empty".into()
            },
            Added {
                path: "empty".into()
            },
            Removed {
                path: "file".into()
            },
            DirectoryAdded {
                path: "file".into()
            },
            DirectoryRemoved {
                path: "gone".into()
            },
            DirectoryAdded { path: "new".into() },
        ]
    );
    assert!(diff(&before, &before).unwrap().is_empty());
}
