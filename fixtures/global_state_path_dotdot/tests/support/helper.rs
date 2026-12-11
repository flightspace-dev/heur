use crate::a::{self as app, CALLS};
use std::sync::atomic::Ordering;

pub fn short_name() -> usize {
    CALLS.load(Ordering::Relaxed)
}

pub fn qualified_name() -> usize {
    app::CALLS.load(Ordering::Relaxed)
}

// A helper-owned static makes the erroneous orphan pass observable too:
// it has no parent module/import graph when this file is analyzed alone.
pub static HELPER_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn helper_calls() -> usize {
    app::helper::HELPER_CALLS.load(Ordering::Relaxed)
}
