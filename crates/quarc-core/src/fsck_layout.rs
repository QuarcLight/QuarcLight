//! Closed, allocation-free public CAS namespace grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NamespaceName<'a> {
    Shard(&'a str),
    Stage(&'a str),
}
fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub(crate) fn namespace_name(name: &str) -> Option<NamespaceName<'_>> {
    if name.len() == 2 && lower_hex(name) {
        Some(NamespaceName::Shard(name))
    } else if let Some(id) = name
        .strip_prefix(".stream-")
        .and_then(|s| s.strip_suffix(".stage"))
    {
        if id.len() == 36 {
            Some(NamespaceName::Stage(id))
        } else {
            None
        }
    } else {
        None
    }
}
pub(crate) fn object_digest<'a>(shard: &str, name: &'a str) -> Option<&'a str> {
    let hash = name.strip_suffix(".blob")?;
    if shard.len() == 2
        && lower_hex(shard)
        && hash.len() == 64
        && lower_hex(hash)
        && hash.starts_with(shard)
    {
        Some(hash)
    } else {
        None
    }
}
