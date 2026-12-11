use std::sync::atomic::AtomicUsize;

pub static CALLS: AtomicUsize = AtomicUsize::new(0);

#[path = "../../tests/support/helper.rs"]
mod helper;

pub fn read_calls() -> (usize, usize, usize) {
    (
        helper::short_name(),
        helper::qualified_name(),
        helper::helper_calls(),
    )
}
