//! Regression cases derived from isolated mutation and synthetic-world testing.
use super::*;

struct Fixture(std::path::PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("qlfs-regression-{}", uuid().unwrap()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn root(&self) -> &Path {
        &self.0
    }
    fn lifecycle(&self) -> (String, String, String) {
        let r = self.0.to_str().unwrap();
        let a = execute(&["create", r, "Before", "ru"]).unwrap();
        let id = open(&self.0, &a).unwrap().0.id.as_str().to_owned();
        advance(&self.0, &id, "0", "-", &a).unwrap();
        let b = execute(&["rename", r, &a, "After"]).unwrap();
        advance(&self.0, &id, "1", &a, &b).unwrap();
        (a, b, id)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cas_exact_limit_and_corrupt_trailing_byte() {
    let f = Fixture::new();
    let data = vec![0xb7; LIMIT];
    let id = put_public(f.root(), &data).unwrap();
    assert_eq!(public_copy(f.root(), &id).unwrap(), data);
    assert_eq!(put_public(f.root(), &data).unwrap(), id);
    let mut larger = data.clone();
    larger.push(42);
    assert!(put_public(f.root(), &larger).is_err());
    fs::write(f.root().join(format!("{}.blob", id.as_str())), larger).unwrap();
    assert!(public_copy(f.root(), &id).is_err());
    assert!(put_public(f.root(), &data).is_err());
}

#[test]
fn invalid_record_fields_rejected_even_if_copies_match() {
    for field in [1usize, 3, 4, 5, 6] {
        let f = Fixture::new();
        let (_, b, id) = f.lifecycle();
        let commit = f.root().join(format!("{id}.1.commit"));
        let witness = f.root().join(format!("{id}.1.witness"));
        let text = fs::read_to_string(&commit).unwrap();
        let mut fields: Vec<_> = text.split(' ').map(str::to_owned).collect();
        fields[field] = match field {
            1 => "00000000-0000-4000-8000-000000000000",
            3 => "999",
            4 => "bad-prev",
            5 => "9",
            6 => "not-a-digest",
            _ => unreachable!(),
        }
        .into();
        let broken = fields.join(" ");
        fs::write(commit, &broken).unwrap();
        fs::write(witness, &broken).unwrap();
        assert!(
            current_verified(f.root(), &id, "2", &b).is_err(),
            "field {field}"
        );
    }
}

#[test]
fn rejects_foreign_owner_and_zero_generation_repair() {
    let f = Fixture::new();
    let r = f.0.to_str().unwrap();
    let (_, b, id) = f.lifecycle();
    let alien = execute(&["create", r, "Alien", "ru"]).unwrap();
    assert!(advance(f.root(), &id, "2", &b, &alien).is_err());
    let other = open(f.root(), &alien).unwrap().0.id.as_str().to_owned();
    assert!(reconcile(f.root(), &other, "0", "-").is_err());
    assert!(witness_legacy(f.root(), &other, "0", "-").is_err());
}

#[test]
fn distinguishes_interior_gap_and_incomplete_tail() {
    let f = Fixture::new();
    let (_, b, id) = f.lifecycle();
    fs::remove_file(f.root().join(format!("{id}.1.witness"))).unwrap();
    assert_eq!(
        current(f.root(), &id).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert!(reconcile(f.root(), &id, "2", &b).is_err());
    let f = Fixture::new();
    let (_, b, id) = f.lifecycle();
    fs::remove_file(f.root().join(format!("{id}.2.witness"))).unwrap();
    assert_eq!(
        current(f.root(), &id).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(reconcile(f.root(), &id, "2", &b).unwrap(), format!("2 {b}"));
}

#[test]
fn refuses_to_witness_missing_legacy_profile() {
    let f = Fixture::new();
    let (a, b, id) = f.lifecycle();
    let witness = f.root().join(format!("{id}.1.witness"));
    fs::remove_file(&witness).unwrap();
    fs::remove_file(f.root().join(format!("{a}.qlprofile"))).unwrap();
    assert!(witness_legacy(f.root(), &id, "2", &b).is_err());
    assert!(!witness.exists());
}

#[test]
fn generation_limit_does_not_publish_out_of_bounds_record() {
    let f = Fixture::new();
    let a = execute(&["create", f.0.to_str().unwrap(), "Before", "ru"]).unwrap();
    let id = open(f.root(), &a).unwrap().0.id.as_str().to_owned();
    for generation in 1..=MAX_COMMITS {
        let prev = if generation == 1 { "-" } else { &a };
        let op = format!("00000000-0000-4000-8000-{generation:012x}");
        let text = format!("REF1 {id} {op} {} {prev} {generation} {a}", generation - 1);
        fs::write(f.root().join(format!("{id}.{generation}.commit")), &text).unwrap();
        fs::write(f.root().join(format!("{id}.{generation}.witness")), &text).unwrap();
    }
    assert!(advance(f.root(), &id, &MAX_COMMITS.to_string(), &a, &a).is_err());
    assert!(!f
        .root()
        .join(format!("{id}.{}.commit", MAX_COMMITS + 1))
        .exists());
    assert_eq!(
        current_verified(f.root(), &id, &MAX_COMMITS.to_string(), &a).unwrap(),
        format!("{MAX_COMMITS} {a}")
    );
}

#[test]
fn opaque_record_limits_and_roundtrip() {
    let f = Fixture::new();
    assert!(persist_record(f.root(), &[]).is_err());
    assert!(persist_record(f.root(), &vec![1; 4097]).is_err());
    let value = vec![2; 4096];
    let id = persist_record(f.root(), &value).unwrap();
    assert_eq!(read_record(f.root(), &id).unwrap(), value);
    let mut invalid = value;
    invalid.push(1);
    fs::write(f.root().join(format!("{id}.qlkey")), invalid).unwrap();
    assert!(read_record(f.root(), &id).is_err());
}
