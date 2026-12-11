//! `detached_infinite_task` true-positives + false-positive controls.

use std::future::pending;
use tokio::task;

// TP1: statement-context spawn whose body awaits `pending()`.
pub fn tp1_pending_await_statement() {
    task::spawn(async {
        pending::<()>().await;
    });
}

// TP2: `let _ = ...` discard.
pub fn tp2_let_underscore() {
    let _ = task::spawn(async {
        pending::<()>().await;
    });
}

// TP3: `drop(spawn(...))` discard.
pub fn tp3_drop_of_spawn() {
    drop(task::spawn(async {
        pending::<()>().await;
    }));
}

// TP4: unbounded loop with no break.
pub fn tp4_unbounded_loop() {
    task::spawn(async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
}

// FP1: handle stored in a binding — caller can abort it. Should NOT fire.
pub fn fp1_handle_stored() -> tokio::task::JoinHandle<()> {
    task::spawn(async {
        pending::<()>().await;
    })
}

// FP2: bounded loop with `break` — idiomatic shutdown wiring. Should
// NOT fire.
pub fn fp2_bounded_loop() {
    task::spawn(async {
        loop {
            if std::env::var("STOP").is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
}

// FP3: spawn + immediate await — handle is consumed, not detached.
pub async fn fp3_spawn_await() {
    let handle = task::spawn(async {
        pending::<()>().await;
    });
    let _ = handle.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    // FP4 (test context): same shape as TP1 inside #[cfg(test)] — must
    // be suppressed.
    #[tokio::test]
    async fn fp4_test_context_detached_spawn_suppressed() {
        task::spawn(async {
            pending::<()>().await;
        });
    }
}
