//! Mechanically enforces the crate footprint ban from docs/PORTING.md.

const BANNED_CRATES: &[&str] = &["openssl", "openssl-sys", "async-std", "smol"];
const BANNED_PREFIXES: &[&str] = &["aws-sdk-"];

#[test]
fn cargo_lock_excludes_banned_heavy_crates() {
    let lock = include_str!("../Cargo.lock");
    let mut violations = Vec::new();
    for line in lock.lines() {
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                if BANNED_CRATES.contains(&name)
                    || BANNED_PREFIXES.iter().any(|p| name.starts_with(p))
                {
                    violations.push(name.to_string());
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "Banned crates found in Cargo.lock: {violations:?}"
    );
}
