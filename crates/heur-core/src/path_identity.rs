//! Stable lexical identity for source paths carried in reports.
//!
//! Compiler artifacts can spell one file through `.` / `..` aliases (and
//! Windows-produced artifacts can contain `\\` separators). Identity must not
//! depend on those spellings, but it also must not consult the filesystem:
//! reports and baselines remain meaningful after files are moved or deleted.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

pub fn normalize(raw: &str) -> String {
    let portable = raw.replace('\\', "/");
    portable_display(&lexical_normalize(Path::new(&portable)))
}

fn portable_display(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Normalize only the path-bearing v1 reconciliation-key form:
/// `rk:v1:<lint>:<path>:<line>`. Owner keys and unknown future key forms are
/// returned unchanged. Splitting from both ends preserves `:` inside paths
/// (notably Windows drive prefixes) and inside owner-like text.
pub fn normalize_reconciliation_key(key: &str) -> String {
    let Some(rest) = key.strip_prefix("rk:v1:") else {
        return key.to_string();
    };
    let Some((lint, path_and_line)) = rest.split_once(':') else {
        return key.to_string();
    };
    let Some((path, line)) = path_and_line.rsplit_once(':') else {
        return key.to_string();
    };
    if line.parse::<u32>().is_err() {
        return key.to_string();
    }
    format!("rk:v1:{lint}:{}:{line}", normalize(path))
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out: Vec<OsString> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match out.last().and_then(|part| part.to_str()) {
                Some("/") => {}
                Some("..") | None => out.push(OsString::from("..")),
                Some(_) => {
                    out.pop();
                }
            },
            Component::RootDir => out.push(OsString::from("/")),
            Component::Prefix(prefix) => out.push(prefix.as_os_str().to_os_string()),
            Component::Normal(part) => out.push(part.to_os_string()),
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_identity_collapses_dot_dot_and_portable_separators() {
        assert_eq!(
            normalize("service-api/tests/../src/routes.rs"),
            "service-api/src/routes.rs"
        );
        assert_eq!(normalize("tests/../build_stamp.rs"), "build_stamp.rs");
        assert_eq!(normalize(r"src\generated\..\lib.rs"), "src/lib.rs");
    }

    #[test]
    fn reconciliation_key_normalizes_only_its_path_component() {
        assert_eq!(
            normalize_reconciliation_key(r"rk:v1:demo:src\generated\..\lib.rs:10"),
            "rk:v1:demo:src/lib.rs:10"
        );
        assert_eq!(
            normalize_reconciliation_key("rk:v1:demo:crate::owner:owner"),
            "rk:v1:demo:crate::owner:owner"
        );
    }

    #[test]
    fn rendered_path_uses_report_separator_on_every_host() {
        // Synthetic Windows rendering: this exercises the post-PathBuf boundary
        // even when the test host itself is Unix.
        assert_eq!(portable_display(Path::new(r"src\lib.rs")), "src/lib.rs");
    }
}
