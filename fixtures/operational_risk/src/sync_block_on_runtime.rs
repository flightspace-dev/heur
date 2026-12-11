//! `sync_block_on_runtime` true-positives + false-positive controls.

use tokio::runtime::Handle;
use tokio::task;

// TP1: block_in_place + Handle::current().block_on(...)
pub fn tp1_block_in_place_handle_current() -> u32 {
    task::block_in_place(|| Handle::current().block_on(async { 42 }))
}

// FP1: spawn_blocking is the idiomatic sync bridge — must NOT fire.
pub async fn fp1_spawn_blocking() -> u32 {
    task::spawn_blocking(|| 42).await.unwrap()
}

// FP2: bare async/await with no block_in_place — must NOT fire.
pub async fn fp2_async_only() -> u32 {
    let h = task::spawn(async { 42 });
    h.await.unwrap()
}

// FP3: block_in_place alone (no block_on inside the closure) — must NOT
// fire. The detector requires the pair.
pub fn fp3_block_in_place_alone() -> u32 {
    task::block_in_place(|| 42)
}

#[cfg(test)]
mod tests {
    use super::*;

    // FP4 (test context): Same shape as TP1 inside #[cfg(test)] — must
    // be suppressed.
    #[tokio::test(flavor = "multi_thread")]
    async fn fp4_test_context_block_on_suppressed() {
        let v = task::block_in_place(|| Handle::current().block_on(async { 42 }));
        assert_eq!(v, 42);
    }
}
