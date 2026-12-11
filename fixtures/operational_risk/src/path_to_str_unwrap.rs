//! `path_to_str_unwrap` true-positives + false-positive controls.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

// TP1: Path receiver, .unwrap()
pub fn tp1_path_unwrap(p: &Path) -> &str {
    p.to_str().unwrap()
}

// TP2: PathBuf receiver, .expect(..)
pub fn tp2_pathbuf_expect(p: &PathBuf) -> String {
    p.to_str().expect("path is not utf-8").to_string()
}

// TP3: OsString receiver, .unwrap()
pub fn tp3_osstring_unwrap(p: &OsString) -> &str {
    p.to_str().unwrap()
}

// FP1: String — `to_str` returns &str directly with no Option, so a
// chained .unwrap() wouldn't compile. We exercise the type-gate path
// by calling `to_string` (similar shape) which is not panicky.
pub fn fp1_string_to_string(s: &String) -> String {
    s.to_string()
}

// FP2: Path receiver but `.to_string_lossy().into_owned()` — different
// adapter, never panics. Should NOT fire.
pub fn fp2_lossy(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // FP3 (test context): Same shape as TP1 but inside a `#[cfg(test)]`
    // module — must be suppressed.
    #[test]
    fn fp3_test_context_unwrap_suppressed() {
        let p = Path::new("/tmp/x");
        let _ = p.to_str().unwrap();
    }
}
