//! `dynamic_library_handle_escape` — outer module re-exports the
//! `loader` submodule so the detector's segment-match (loader-hint
//! gate) fires on the nested fn paths.

pub mod loader;
