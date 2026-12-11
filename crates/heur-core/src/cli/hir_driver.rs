//! Companion `heur-hir` binary discovery, ABI/version probing, and dynamic
//! loader drift detection.
//!
//! Discovery order (strict):
//! 1. `$HEUR_HIR_BIN` (if set and non-empty)
//! 2. Sibling of `std::env::current_exe()` named `heur-hir`
//! 3. `heur-hir` on `$PATH`

use crate::catalog::Tier;
use crate::gate::GateRefusal;
use crate::wire::{HirDriverVersion, SCHEMA_VERSION};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const HEUR_HIR_BIN_ENV: &str = "HEUR_HIR_BIN";
pub const REBUILD_HIR_COMMAND: &str =
    "cargo +nightly install --git https://github.com/flightspace-dev/heur heur-hir";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHirDriver {
    pub bin_path: PathBuf,
    pub version: HirDriverVersion,
    pub rustc_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HirDriverLookup {
    /// `heur-hir` located and verified via `--version --json`.
    Available(ResolvedHirDriver),
    /// `heur-hir` was not found in `$HEUR_HIR_BIN`, sibling dir, or `$PATH`.
    Absent,
    /// `heur-hir` was found (or explicitly configured via `$HEUR_HIR_BIN`),
    /// but probing failed with a typed refusal (ABI drift, wire mismatch, or
    /// missing explicit binary).
    Refused(GateRefusal),
}

fn driver_binary_name() -> &'static str {
    if cfg!(windows) {
        "heur-hir.exe"
    } else {
        "heur-hir"
    }
}

fn rustc_binary_name() -> &'static str {
    if cfg!(windows) {
        "rustc.exe"
    } else {
        "rustc"
    }
}

/// Locate the `heur-hir` binary following strict discovery precedence:
/// `$HEUR_HIR_BIN` -> sibling of `current_exe()` -> `$PATH`.
pub fn discover_hir_bin() -> Result<Option<PathBuf>, GateRefusal> {
    let exe = std::env::current_exe().ok();
    discover_hir_bin_with(
        std::env::var_os(HEUR_HIR_BIN_ENV),
        exe.as_deref(),
        std::env::var_os("PATH"),
    )
}

fn canonicalize_or_abs(path: PathBuf) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(&path) {
        return canon;
    }
    if path.is_relative() {
        if let Ok(cwd) = std::env::current_dir() {
            return cwd.join(path);
        }
    }
    path
}

fn discover_hir_bin_with(
    env_override: Option<std::ffi::OsString>,
    current_exe: Option<&Path>,
    path_env: Option<std::ffi::OsString>,
) -> Result<Option<PathBuf>, GateRefusal> {
    if let Some(raw) = env_override {
        if !raw.is_empty() {
            if raw.to_string_lossy().eq_ignore_ascii_case("none") {
                return Ok(None);
            }
            let explicit = PathBuf::from(raw);
            if explicit.is_file() {
                return Ok(Some(canonicalize_or_abs(explicit)));
            }
            return Err(GateRefusal::MissingRequiredTier {
                tier: Tier::T2,
                reason: format!(
                    "{HEUR_HIR_BIN_ENV} points to missing binary {}",
                    explicit.display()
                ),
            });
        }
    }

    let bin_name = driver_binary_name();
    if let Some(sibling) = current_exe
        .and_then(Path::parent)
        .map(|dir| dir.join(bin_name))
    {
        if sibling.is_file() {
            return Ok(Some(canonicalize_or_abs(sibling)));
        }
    }

    if let Some(paths) = path_env {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Ok(Some(canonicalize_or_abs(candidate)));
            }
        }
    }

    Ok(None)
}

/// Discover and probe `heur-hir --version --json`.
pub fn resolve_and_probe() -> HirDriverLookup {
    let bin_path = match discover_hir_bin() {
        Ok(Some(path)) => path,
        Ok(None) => return HirDriverLookup::Absent,
        Err(refusal) => return HirDriverLookup::Refused(refusal),
    };
    probe_driver(&bin_path)
}

pub fn probe_driver(bin_path: &Path) -> HirDriverLookup {
    let output = match Command::new(bin_path)
        .args(["--version", "--json"])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return HirDriverLookup::Refused(GateRefusal::MissingRequiredTier {
                tier: Tier::T2,
                reason: format!("failed to execute {}: {e}", bin_path.display()),
            });
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if is_dynamic_loader_abi_drift(&stderr, output.status.code()) {
            let expected = extract_missing_rustc_driver(&stderr)
                .unwrap_or_else(|| "matching nightly librustc_driver".to_string());
            return HirDriverLookup::Refused(GateRefusal::NightlyAbiDrift {
                expected_rustc: Some(expected),
                rebuild_command: Some(REBUILD_HIR_COMMAND.to_string()),
                detail: stderr.trim().to_string(),
            });
        }
        return HirDriverLookup::Refused(GateRefusal::MissingRequiredTier {
            tier: Tier::T2,
            reason: format!(
                "{} --version --json exited with {}: {}",
                bin_path.display(),
                output.status,
                stderr.trim()
            ),
        });
    }

    let version: HirDriverVersion = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(e) => {
            return HirDriverLookup::Refused(GateRefusal::MissingRequiredTier {
                tier: Tier::T2,
                reason: format!(
                    "{} --version --json returned invalid JSON: {e}",
                    bin_path.display()
                ),
            });
        }
    };

    if version.wire_schema_version != SCHEMA_VERSION {
        return HirDriverLookup::Refused(GateRefusal::MissingRequiredTier {
            tier: Tier::T2,
            reason: format!(
                "heur-hir wire_schema_version {} does not match heur schema_version {}",
                version.wire_schema_version, SCHEMA_VERSION
            ),
        });
    }

    if version.sysroot.trim().is_empty() {
        return HirDriverLookup::Refused(GateRefusal::MissingRequiredTier {
            tier: Tier::T2,
            reason: format!(
                "{} --version --json reported an empty rustc sysroot",
                bin_path.display()
            ),
        });
    }

    let rustc_candidate = Path::new(&version.sysroot)
        .join("bin")
        .join(rustc_binary_name());
    let rustc_path = rustc_candidate.is_file().then_some(rustc_candidate);

    HirDriverLookup::Available(ResolvedHirDriver {
        bin_path: bin_path.to_path_buf(),
        version,
        rustc_path,
    })
}

/// Detect macOS `dyld` and Linux `ld.so` loader aborts caused by a missing or
/// mismatched `librustc_driver` after a floating-nightly toolchain update.
pub fn is_dynamic_loader_abi_drift(stderr: &str, exit_code: Option<i32>) -> bool {
    let lower = stderr.to_ascii_lowercase();
    let mentions_rustc_driver = lower.contains("rustc_driver");
    let mentions_loader = lower.contains("dyld")
        || lower.contains("library not loaded")
        || lower.contains("image not found")
        || lower.contains("error while loading shared libraries")
        || lower.contains("cannot open shared object file")
        || lower.contains("symbol lookup error")
        || lower.contains("ld.so");
    if mentions_rustc_driver && mentions_loader {
        return true;
    }
    // On macOS, dyld aborts with SIGABRT (exit_code == None) when librustc_driver
    // cannot be loaded even if stderr formatting varies.
    mentions_rustc_driver && exit_code.is_none()
}

fn extract_missing_rustc_driver(stderr: &str) -> Option<String> {
    for token in stderr.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| matches!(c, '\'' | '"' | ':' | ',' | '(' | ')'));
        if trimmed.contains("librustc_driver") {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_loader_abi_drift_matches_macos_and_linux_signatures() {
        let macos = "dyld[12345]: Library not loaded: @rpath/librustc_driver-abc123.dylib\n  Referenced from: /usr/local/bin/heur-hir";
        assert!(is_dynamic_loader_abi_drift(macos, None));
        assert_eq!(
            extract_missing_rustc_driver(macos).as_deref(),
            Some("@rpath/librustc_driver-abc123.dylib")
        );

        let linux = "heur-hir: error while loading shared libraries: librustc_driver-def456.so: cannot open shared object file: No such file or directory";
        assert!(is_dynamic_loader_abi_drift(linux, Some(127)));
        assert_eq!(
            extract_missing_rustc_driver(linux).as_deref(),
            Some("librustc_driver-def456.so")
        );

        let linux_sym = "heur-hir: symbol lookup error: librustc_driver-def456.so: undefined symbol: rustc_driver_foo";
        assert!(is_dynamic_loader_abi_drift(linux_sym, Some(127)));

        assert!(!is_dynamic_loader_abi_drift("error: unknown flag", Some(1)));
    }

    #[test]
    fn none_sentinel_disables_sibling_and_path_discovery() {
        let tmp = tempfile::tempdir().unwrap();
        let sib_bin = tmp.path().join(driver_binary_name());
        std::fs::write(&sib_bin, "").unwrap();
        let fake_exe = tmp.path().join("heur");
        let got = discover_hir_bin_with(
            Some(std::ffi::OsString::from("none")),
            Some(&fake_exe),
            Some(tmp.path().as_os_str().to_os_string()),
        )
        .unwrap();
        assert_eq!(got, None);
    }

    #[test]
    fn discovery_order_prefers_env_then_sibling_then_path() {
        let tmp = tempfile::tempdir().unwrap();
        let env_dir = tmp.path().join("env");
        let sib_dir = tmp.path().join("sib");
        let path_dir = tmp.path().join("path");
        for d in [&env_dir, &sib_dir, &path_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        let bin = driver_binary_name();
        let env_bin = env_dir.join(bin);
        let sib_bin = sib_dir.join(bin);
        let path_bin = path_dir.join(bin);
        let fake_heur = sib_dir.join("heur");
        for f in [&env_bin, &sib_bin, &path_bin, &fake_heur] {
            std::fs::write(f, "").unwrap();
        }

        // 1. HEUR_HIR_BIN wins over sibling and PATH.
        assert_eq!(
            discover_hir_bin_with(
                Some(env_bin.as_os_str().to_os_string()),
                Some(&fake_heur),
                Some(path_dir.as_os_str().to_os_string()),
            )
            .unwrap(),
            Some(canonicalize_or_abs(env_bin))
        );

        // 2. Sibling wins over PATH when HEUR_HIR_BIN is unset.
        assert_eq!(
            discover_hir_bin_with(
                None,
                Some(&fake_heur),
                Some(path_dir.as_os_str().to_os_string()),
            )
            .unwrap(),
            Some(canonicalize_or_abs(sib_bin))
        );

        // 3. PATH fallback when sibling is absent.
        let other_heur = tmp.path().join("other/heur");
        assert_eq!(
            discover_hir_bin_with(
                None,
                Some(&other_heur),
                Some(path_dir.as_os_str().to_os_string()),
            )
            .unwrap(),
            Some(canonicalize_or_abs(path_bin))
        );

        // 4. Missing explicit HEUR_HIR_BIN refuses loudly.
        let missing = tmp.path().join("nope/heur-hir");
        let err = discover_hir_bin_with(
            Some(missing.as_os_str().to_os_string()),
            Some(&fake_heur),
            Some(path_dir.as_os_str().to_os_string()),
        )
        .unwrap_err();
        assert!(matches!(err, GateRefusal::MissingRequiredTier { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn probe_driver_detects_abi_drift_and_wire_mismatch() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let drift_script = tmp.path().join("heur-hir-drift");
        std::fs::write(
            &drift_script,
            "#!/bin/sh\necho 'dyld: Library not loaded: @rpath/librustc_driver-deadbeef.dylib' >&2\nexit 134\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&drift_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&drift_script, perms).unwrap();

        let drift_res = probe_driver(&drift_script);
        assert!(
            matches!(
                drift_res,
                HirDriverLookup::Refused(GateRefusal::NightlyAbiDrift { .. })
            ),
            "expected NightlyAbiDrift, got {drift_res:?}"
        );

        let mismatch_script = tmp.path().join("heur-hir-mismatch");
        std::fs::write(
            &mismatch_script,
            "#!/bin/sh\necho '{\"tool\":\"heur-hir\",\"version\":\"0.1.0\",\"wire_schema_version\":999,\"rustc_version_verbose\":\"rustc 1.0\",\"sysroot\":\"/tmp\"}'\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&mismatch_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mismatch_script, perms).unwrap();

        let mismatch_res = probe_driver(&mismatch_script);
        assert!(
            matches!(
                mismatch_res,
                HirDriverLookup::Refused(GateRefusal::MissingRequiredTier { .. })
            ),
            "expected MissingRequiredTier on wire mismatch, got {mismatch_res:?}"
        );

        let empty_sysroot_script = tmp.path().join("heur-hir-empty-sysroot");
        std::fs::write(
            &empty_sysroot_script,
            format!(
                "#!/bin/sh\necho '{{\"tool\":\"heur-hir\",\"version\":\"0.1.0\",\"wire_schema_version\":{SCHEMA_VERSION},\"rustc_version_verbose\":\"rustc 1.0\",\"sysroot\":\"   \"}}'\n"
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&empty_sysroot_script)
            .unwrap()
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&empty_sysroot_script, perms).unwrap();

        let empty_sysroot_res = probe_driver(&empty_sysroot_script);
        assert!(
            matches!(
                empty_sysroot_res,
                HirDriverLookup::Refused(GateRefusal::MissingRequiredTier { .. })
            ),
            "expected MissingRequiredTier on empty sysroot, got {empty_sysroot_res:?}"
        );
    }
}
