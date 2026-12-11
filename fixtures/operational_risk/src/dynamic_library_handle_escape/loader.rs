//! `dynamic_library_handle_escape` true-positives + false-positive
//! controls. The module name must include a loader hint (`loader`,
//! `plugin`, `dylib`, `library`, `ffi`, `extension`) for the
//! module-path gate to fire.
//!
//! We don't depend on `libloading` to keep the fixture compile-only;
//! a stub `Library::new` shape is enough for the detector's structural
//! match (callee path ends in `Library::new`).

use std::sync::Mutex;

pub struct Library;
impl Library {
    pub fn new(_path: &str) -> Result<Self, String> {
        Ok(Library)
    }
}

#[derive(Default)]
pub struct Loader {
    libs: Mutex<Vec<Library>>,
}

// TP1: Library::new + `if let Ok(..) = lock()` with no else.
pub fn tp1_library_new_then_partial_lock(loader: &Loader) -> Result<(), String> {
    let lib = Library::new("/path/to/lib")?;
    if let Ok(mut libs) = loader.libs.lock() {
        libs.push(lib);
    }
    Ok(())
}

// TP2: Same shape, different lock method — `try_lock`.
pub fn tp2_library_new_try_lock(loader: &Loader) -> Result<(), String> {
    let lib = Library::new("/path/to/lib")?;
    if let Ok(mut libs) = loader.libs.try_lock() {
        libs.push(lib);
    }
    Ok(())
}

// FP1: lock branch HAS an `else` — handles poisoning. Must NOT fire.
pub fn fp1_lock_with_else(loader: &Loader) -> Result<(), String> {
    let lib = Library::new("/path/to/lib")?;
    if let Ok(mut libs) = loader.libs.lock() {
        libs.push(lib);
    } else {
        eprintln!("lock poisoned");
    }
    Ok(())
}

// FP2: No `Library::new` call — same lock pattern but unrelated. Must
// NOT fire.
pub fn fp2_lock_without_library(loader: &Loader) -> Result<(), String> {
    if let Ok(mut libs) = loader.libs.lock() {
        libs.clear();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // FP3 (test context): same shape as TP1 inside #[cfg(test)] — must
    // be suppressed.
    #[test]
    fn fp3_test_context_library_handle_suppressed() {
        // Wrap in a `Box` so the loader outlives both the lib local
        // and any lock guard in the inner block. The detector only
        // cares about the structural shape, not the lifetime
        // arithmetic.
        let loader = Box::leak(Box::new(Loader::default()));
        let lib = Library::new("/x").unwrap();
        if let Ok(mut libs) = loader.libs.lock() {
            libs.push(lib);
        }
    }
}
