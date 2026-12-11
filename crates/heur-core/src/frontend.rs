//! Coordination of the driver's single-threaded frontend override warning.

use std::path::Path;

// Keep the marker with invocation artifacts so normal run cleanup removes it.
// No .json suffix: aggregation must not treat it as an invocation report.
const OVERRIDE_MARKER: &str = "invocations/frontend-threads-overridden";
const WARNING: &str = "heur: warning: overriding requested frontend parallelism; heur requires a single-threaded frontend";

/// Called after rustc has parsed the caller's requested frontend job count.
/// Defer orchestrated warnings until cargo exits: cargo's capability probes
/// can consume driver stderr, and many wrapper invocations share one run.
pub fn record_override() {
    if let Some(run_dir) = std::env::var_os("HEURISTIC_RUN_DIR") {
        let marker = Path::new(&run_dir).join(OVERRIDE_MARKER);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => eprintln!("heur: could not record frontend override: {error}"),
        }
    } else {
        // Direct-driver and standalone wrapper runs have one invocation.
        eprintln!("{WARNING}");
    }
}

pub(crate) fn warn_if_overridden(run_dir: &Path) {
    if run_dir.join(OVERRIDE_MARKER).is_file() {
        eprintln!("{WARNING}");
    }
}
