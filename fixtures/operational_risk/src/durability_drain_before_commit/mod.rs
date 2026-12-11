//! `durability_drain_before_commit` — outer module re-exports the
//! `audit` submodule so the detector's segment-match
//! (`split("::").any(|s| s == "audit")`) fires on the nested fn paths.

pub mod audit;
