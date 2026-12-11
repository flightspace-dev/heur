//! F697 operational-risk fixture.
//!
//! Each module owns one detector and exposes labelled true-positive (`tp_*`)
//! and false-positive control (`fp_*`) functions / items. `verify.sh`
//! asserts the per-detector hit counts against this layout.
//!
//! NOTE: the `_module_path` segment in each `mod` name must include a
//! durability/loader hint where required (`audit`, `loader`) so the
//! module-path-gated detectors actually fire.

#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(clippy::all)]

pub mod path_to_str_unwrap;
pub mod sync_block_on_runtime;
pub mod unsafe_impl_send_sync;
pub mod durability_drain_before_commit;
pub mod detached_infinite_task;
pub mod dynamic_library_handle_escape;
pub mod blocking_call_in_async;
