//! `unsafe_impl_send_sync` true-positives + false-positive controls.

// TP1: struct holding a raw pointer.
pub struct TpRawPtr {
    pub p: *mut u32,
}
unsafe impl Send for TpRawPtr {}
unsafe impl Sync for TpRawPtr {}

// TP2: tuple struct holding a function pointer.
pub struct TpFnPtr(pub extern "C" fn() -> u32);
unsafe impl Send for TpFnPtr {}

// TP3: enum variant containing a raw pointer.
pub enum TpEnum {
    Ptr(*const u8),
    Done,
}
unsafe impl Send for TpEnum {}

// TP4: a raw pointer hidden behind a transparent type alias remains FFI
// evidence after type resolution.
pub type PtrAlias = *mut u8;
pub struct TpAliasedRawPtr(pub PtrAlias);
unsafe impl Send for TpAliasedRawPtr {}

// FP1: ordinary type with no FFI fields. `unsafe impl` is unusual but
// the detector's job is to focus on FFI-shaped storage; this should NOT
// fire because the struct holds a Vec, not a raw pointer.
pub struct FpVec(pub Vec<u32>);
unsafe impl Send for FpVec {}

// FP2: safe trait impl on the same FFI struct — `impl T for U` (no
// `unsafe`) must NOT fire even though the type has a raw pointer.
pub trait Marker {}
impl Marker for TpRawPtr {}

#[cfg(test)]
mod tests {
    pub struct FpTestRawPtr {
        pub p: *mut u32,
    }
    // FP3 (test context): same shape as TP1 inside #[cfg(test)] — must
    // be suppressed.
    unsafe impl Send for FpTestRawPtr {}
}
