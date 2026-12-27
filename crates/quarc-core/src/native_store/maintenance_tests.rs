use super::*;
use crate::qlfs::fsck::{Limits, Root};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("qlmg-{}", crate::platform::uuid().unwrap()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn blocked<T>(result: io::Result<T>) {
    assert_eq!(
        result.err().expect("expected contention").kind(),
        io::ErrorKind::WouldBlock
    );
}
#[test]
fn shared_users_and_exclusive_maintenance_are_mutually_exclusive() {
    let f = Lab::new();
    let a = StreamingCas::open(&f.0).unwrap();
    let b = StreamingCas::open_existing(&f.0).unwrap();
    let live = a.put_public(&b"live"[..]).unwrap();
    let extra = a.put_public(&b"extra"[..]).unwrap();
    blocked(MaintenanceSession::open(&f.0));
    drop(a);
    blocked(MaintenanceSession::open(&f.0));
    drop(b);
    let exclusive = MaintenanceSession::open(&f.0).unwrap();
    blocked(StreamingCas::open_existing(&f.0));
    blocked(StreamingCas::open(&f.0));
    blocked(MaintenanceSession::open(&f.0));
    let plan = exclusive
        .preview(&[Root::Leaf { descriptor: &live }], &[], Limits::default())
        .unwrap();
    assert_eq!(plan.candidates(), std::slice::from_ref(&extra));
    assert!(exclusive
        .revalidate(
            &plan,
            &[Root::Leaf { descriptor: &live }],
            &[Root::Leaf { descriptor: &extra }],
            Limits::default()
        )
        .is_err());
    exclusive
        .revalidate(
            &plan,
            &[Root::Leaf { descriptor: &live }],
            &[],
            Limits::default(),
        )
        .unwrap();
    drop(exclusive);
    let c = StreamingCas::open_existing(&f.0).unwrap();
    c.verify(&extra).unwrap();
}
#[test]
fn legacy_read_only_never_creates_gate_and_corruption_fails_closed() {
    let f = Lab::new();
    fs::create_dir(f.0.join(".qlcas-v1")).unwrap();
    assert!(StreamingCas::open_existing(&f.0).is_err());
    assert!(MaintenanceSession::open(&f.0).is_err());
    let marker = f.0.join(".qlcas-maint-v1");
    assert!(!marker.exists());
    let s = StreamingCas::open(&f.0).unwrap();
    let obj = s.put_public(&b"public"[..]).unwrap();
    drop(s);
    let raw = fs::read(&marker).unwrap();
    assert_eq!(raw.len(), 64);
    fs::write(&marker, [0; 64]).unwrap();
    assert!(StreamingCas::open(&f.0).is_err());
    assert!(MaintenanceSession::open(&f.0).is_err());
    assert_eq!(fs::read(&marker).unwrap(), [0; 64]);
    fs::write(&marker, raw).unwrap();
    StreamingCas::open_existing(&f.0)
        .unwrap()
        .verify(&obj)
        .unwrap();
}
#[test]
fn gate_cannot_move_to_another_store_or_have_named_streams() {
    let a = Lab::new();
    let b = Lab::new();
    drop(StreamingCas::open(&a.0).unwrap());
    drop(StreamingCas::open(&b.0).unwrap());
    let pa = a.0.join(".qlcas-maint-v1");
    let pb = b.0.join(".qlcas-maint-v1");
    let original = fs::read(&pb).unwrap();
    fs::copy(&pa, &pb).unwrap();
    assert!(MaintenanceSession::open(&b.0).is_err());
    fs::write(&pb, original).unwrap();
    let alias = b.0.join("alias");
    fs::hard_link(&pb, &alias).unwrap();
    assert!(StreamingCas::open_existing(&b.0).is_err());
    fs::remove_file(alias).unwrap();
    fs::write(format!("{}:extra", pb.display()), b"unexpected").unwrap();
    assert!(StreamingCas::open_existing(&b.0).is_err());
}
#[test]
#[ignore = "child process of the synthetic gate test"]
fn gate_probe_fixture() {
    let root = PathBuf::from(std::env::var("QLMG_ROOT").unwrap());
    assert!(root
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("qlmg-"));
    match std::env::var("QLMG_MODE").unwrap().as_str() {
        "blocked-exclusive" => blocked(MaintenanceSession::open(&root)),
        "blocked-shared" => blocked(StreamingCas::open_existing(&root)),
        "hold-shared" => {
            use std::io::Write;
            let _store = StreamingCas::open_existing(&root).unwrap();
            println!("QLMG_READY");
            std::io::stdout().flush().unwrap();
            std::thread::sleep(Duration::from_secs(30));
        }
        _ => panic!(),
    }
}
#[test]
fn cross_process_contention_and_abandoned_handle_release() {
    let f = Lab::new();
    let a = StreamingCas::open(&f.0).unwrap();
    let child = |mode: &str| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args([
            "--exact",
            "qlfs::stream_cas::native_store::maintenance_tests::gate_probe_fixture",
            "--ignored",
            "--nocapture",
        ]);
        c.env("QLMG_ROOT", &f.0).env("QLMG_MODE", mode);
        c
    };
    assert!(child("blocked-exclusive").status().unwrap().success());
    drop(a);
    let session = MaintenanceSession::open(&f.0).unwrap();
    assert!(child("blocked-shared").status().unwrap().success());
    drop(session);
    let mut hold = child("hold-shared").stdout(Stdio::piped()).spawn().unwrap();
    let stdout = hold.stdout.take().unwrap();
    let ready = BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
        .any(|s| s == "QLMG_READY");
    assert!(ready);
    blocked(MaintenanceSession::open(&f.0));
    // Terminate only the child test process just spawned, never another process.
    hold.kill().unwrap();
    hold.wait().unwrap();
    MaintenanceSession::open(&f.0).unwrap();
}

#[test]
fn independent_marker_and_exact_size() {
    let bytes = maintenance::marker(
        [0x01020304, 0x05060708, 0x090a0b0c],
        [0x0d0e0f10, 0x11121314, 0x15161718],
    );
    assert_eq!(&bytes[..8], b"QLMG\x01\0\0\0");
    assert!(bytes[8..32].iter().copied().eq(1..=24));
    assert_eq!(
        crate::platform::sha256(&bytes[..32]),
        "44a62250cd614ef057802b05867ad068c0029f17be38a18162508cb9aa4d00f4"
    );
    assert_eq!(
        bytes[32..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "44a62250cd614ef057802b05867ad068c0029f17be38a18162508cb9aa4d00f4"
    );
    let f = Lab::new();
    assert!(StreamingCas::open_existing(&f.0).is_err());
    assert!(MaintenanceSession::open(&f.0).is_err());
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 0);
    drop(StreamingCas::open(&f.0).unwrap());
    let path = f.0.join(".qlcas-maint-v1");
    let mut data = fs::read(&path).unwrap();
    for i in 0..64 {
        fs::write(&path, &data[..i]).unwrap();
        assert!(StreamingCas::open(&f.0).is_err());
        data[i] ^= 1;
        fs::write(&path, &data).unwrap();
        assert!(MaintenanceSession::open(&f.0).is_err());
        data[i] ^= 1;
    }
    data.push(0);
    fs::write(&path, &data).unwrap();
    assert!(StreamingCas::open_existing(&f.0).is_err());
    fs::write(&path, &data[..64]).unwrap();
    fs::rename(f.0.join(".qlcas-v1"), f.0.join("original")).unwrap();
    assert!(StreamingCas::open(&f.0).is_err());
    assert!(!f.0.join(".qlcas-v1").exists());
    fs::create_dir(f.0.join(".qlcas-v1")).unwrap();
    assert!(StreamingCas::open(&f.0).is_err());
}

#[test]
fn concurrent_initializers_converge_without_replacement() {
    let f = Lab::new();
    let start = std::sync::Barrier::new(8);
    let clients = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    StreamingCas::open(&f.0)
                })
            })
            .collect();
        threads
            .into_iter()
            .filter_map(|thread| match thread.join().unwrap() {
                Ok(client) => Some(client),
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
                    None
                }
            })
            .collect::<Vec<_>>()
    });
    assert!(!clients.is_empty());
    let marker = f.0.join(".qlcas-maint-v1");
    assert!(fs::remove_file(&marker).is_err());
    assert!(fs::write(&marker, b"changed").is_err());
    blocked(MaintenanceSession::open(&f.0));
    drop(clients);
    MaintenanceSession::open(&f.0).unwrap();
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 2);
}

#[test]
#[ignore = "isolated synthetic guest only"]
fn maintenance_powercut_fixture() {
    use std::{env, io::Write};
    let phase = env::var("QLGC_PHASE").unwrap();
    assert!(matches!(phase.as_str(), "Shared" | "Exclusive"));
    let root = PathBuf::from(env::var("QLGC_ROOT").unwrap());
    assert_eq!(
        root,
        PathBuf::from(r"C:\Users\LabQLFS\QLFS-Lab").join(format!("maint23-powercut-{phase}"))
    );
    let descriptor =
        |s: &[u8]| StreamBlob::from_parts(&crate::platform::sha256(s), s.len() as u64).unwrap();
    let live = descriptor(b"live");
    let leased = descriptor(b"leased");
    let anchor = StreamBlob::from_parts(&env::var("QLGC_PLAN_SHA").unwrap(), 188).unwrap();
    let check = |session: &MaintenanceSession| {
        let plan = session
            .preview(
                &[Root::Leaf { descriptor: &live }],
                &[Root::Leaf {
                    descriptor: &leased,
                }],
                Limits::default(),
            )
            .unwrap();
        assert_eq!(plan.descriptor().unwrap(), anchor);
    };
    match env::var("QLGC_MODE").unwrap().as_str() {
        "write" => {
            let s = StreamingCas::open(&root).unwrap();
            for data in [&b"live"[..], &b"leased"[..], &b"candidate"[..]] {
                s.put_public(data).unwrap();
            }
            let wait = || {
                std::thread::sleep(Duration::from_secs(12));
                println!("QLGC_READY {phase} {} 188", anchor.digest());
                io::stdout().flush().unwrap();
                std::thread::sleep(Duration::from_secs(180));
                panic!("reset missing")
            };
            if phase == "Shared" {
                blocked(MaintenanceSession::open(&root));
                wait();
            }
            drop(s);
            let session = MaintenanceSession::open(&root).unwrap();
            check(&session);
            blocked(StreamingCas::open_existing(&root));
            wait();
        }
        "verify" => {
            let session = MaintenanceSession::open(&root).unwrap();
            check(&session);
            blocked(StreamingCas::open_existing(&root));
            drop(session);
            StreamingCas::open_existing(&root)
                .unwrap()
                .verify(&descriptor(b"candidate"))
                .unwrap();
            println!("QLGC_RECOVERED {phase} candidate_preserved=true gate_released=true");
        }
        _ => panic!(),
    }
}

#[test]
fn old_marker_time_never_breaks_a_duplicated_live_handle() {
    let f = Lab::new();
    drop(StreamingCas::open(&f.0).unwrap());
    let marker = f.0.join(".qlcas-maint-v1");
    let file = fs::OpenOptions::new().write(true).open(&marker).unwrap();
    file.set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap();
    drop(file);
    let store = StreamingCas::open_existing(&f.0).unwrap();
    let copy = store._gate.try_clone().unwrap();
    drop(store);
    blocked(MaintenanceSession::open(&f.0));
    drop(copy);
    MaintenanceSession::open(&f.0).unwrap();
    assert_eq!(
        fs::metadata(marker).unwrap().modified().unwrap(),
        std::time::SystemTime::UNIX_EPOCH
    );
}
