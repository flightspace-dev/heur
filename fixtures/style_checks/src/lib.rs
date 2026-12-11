#![allow(dead_code, unused_variables, let_underscore_lock)]
use std::sync::{Mutex, RwLock, PoisonError};
use std::ops::{Deref, DerefMut};
use std::marker::PhantomData;

fn closure_bypass(m: &Mutex<u8>) { drop(m.lock().unwrap_or_else(|e| e.into_inner())); }
fn path_bypass(m: &Mutex<u8>) { drop(m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)); }
fn read_bypass(m: &RwLock<u8>) { drop(m.read().unwrap_or_else(PoisonError::into_inner)); }
fn write_bypass(m: &RwLock<u8>) { drop(m.write().unwrap_or_else(|e| { e.into_inner() })); }
fn match_bypass(m: &Mutex<u8>) { drop(match m.lock() { Ok(g) => g, Err(e) => e.into_inner() }); }
fn if_bypass(m: &Mutex<u8>) {
    if let Err(e) = m.lock() { drop(e.into_inner()); }
}
fn if_else_bypass(m: &Mutex<u8>) {
    drop(if let Ok(g) = m.lock() { g } else {
        // The alternative is intentionally another lock, not a bypass.
        m.lock().unwrap()
    });
}
fn acknowledged_bypass(m: &Mutex<u8>) {
    // Recover because this cache can be reconstructed.
    drop(m.lock().unwrap_or_else(|e| e.into_inner()));
}
fn trailing_ack(m: &Mutex<u8>) {
    let guard = m.lock().unwrap_or_else(|e| e.into_inner()); // Recover because this cache is disposable.
    drop(guard);
}
fn ordinary(r: Result<u8, ()>) { r.unwrap_or_else(|_| 0); }
fn unrelated(r: Result<u8, PoisonError<u8>>) { r.unwrap_or_else(|e| e.into_inner()); }
fn not_recovery(m: &Mutex<u8>) { drop(m.lock().unwrap_or_else(|e| { let _ = e; panic!("poisoned") })); }

fn configure(value: u8, enabled: bool) {}
fn set_visible(enabled: bool) {}
struct Device;
impl Device { fn configure(&self, value: u8, enabled: bool) {} }
fn bool_calls(d: &Device) {
    configure(1, true);
    configure(1, false);
    d.configure(1, true);
    Device::configure(d, 1, false);
    let alias = configure;
    alias(1, true);
    configure(1, /* enabled */ true);
    configure(1, false /* enabled */);
    configure(1, true); // enabled
    configure(1 /* enabled */, false);
    configure(1, true); // unrelated
    set_visible(true);
    std::hint::black_box(true);
    let _ = (true, false);
    macro_rules! call { () => { configure(1, true) }; }
    call!();
}
#[cfg(test)]
mod checks { #[test] fn bool_in_test() { super::configure(1, true); } }

// Both platform cfg_attr and direct section shapes, plus ctor/dtor.
extern "C" fn census_init() { Some(1).unwrap(); }
#[used]
#[cfg_attr(target_os = "linux", link_section = ".init_array")]
#[cfg_attr(target_os = "macos", link_section = "__DATA,__mod_init_func")]
#[cfg_attr(target_os = "windows", link_section = ".CRT$XCU")]
static CENSUS: extern "C" fn() = census_init;
extern "C" fn quiet_init() {}
// Keep a direct section attribute on each platform, alongside CENSUS's cfg_attr probe.
#[cfg(target_os = "macos")]
#[used]
#[link_section = "__DATA,__mod_init_func"]
static QUIET: extern "C" fn() = quiet_init;
#[cfg(not(target_os = "macos"))]
#[used]
#[link_section = ".ctors"]
static QUIET: extern "C" fn() = quiet_init;
#[style_attrs::ctor]
fn before_main() { Some(1).expect("available"); }
#[style_attrs::dtor]
fn after_main() {}
#[used]
static PLAIN: u8 = 1;
#[style_attrs::distributed_slice]
#[used]
#[cfg_attr(target_os = "macos", link_section = "__DATA,linkme_ITEMS")]
#[cfg_attr(not(target_os = "macos"), link_section = "linkme_ITEMS")]
static SLICE: [u8; 1] = [1];

struct Receipt { authority: String, warnings: Vec<String> }
impl Deref for Receipt { type Target = String; fn deref(&self) -> &String { &self.authority } }
impl DerefMut for Receipt { fn deref_mut(&mut self) -> &mut String { &mut self.authority } }
struct Newtype(String);
impl Deref for Newtype { type Target = String; fn deref(&self) -> &String { &self.0 } }
#[repr(transparent)]
struct Transparent(String, PhantomData<u8>);
impl Deref for Transparent { type Target = String; fn deref(&self) -> &String { &self.0 } }
struct Zsts { value: String, marker: PhantomData<u8>, unit: (), array: [u8; 0] }
impl Deref for Zsts { type Target = String; fn deref(&self) -> &String { &self.value } }
struct Guard { value: String, bookkeeping: usize }
impl Drop for Guard { fn drop(&mut self) {} }
impl Deref for Guard { type Target = String; fn deref(&self) -> &String { &self.value } }
struct Collection { values: Vec<String>, generation: usize }
impl Deref for Collection { type Target = [String]; fn deref(&self) -> &[String] { &self.values } }
struct Generic<T> { value: T, count: usize }
impl<T> Deref for Generic<T> { type Target = T; fn deref(&self) -> &T { &self.value } }
struct Empty;
struct OtherZst { value: String, empty: Empty }
impl Deref for OtherZst { type Target = String; fn deref(&self) -> &String { &self.value } }
use std::collections::*;
fn wildcard_probe() { let _: HashMap<u8, u8> = HashMap::new(); }

fn reviewed_bool_sample(d: &Device) {
    configure(1, true); // sample 01: reviewed bare literal
    configure(2, false); // sample 02: reviewed bare literal
    d.configure(3, true); // sample 03: reviewed bare literal
    Device::configure(d, 4, false); // sample 04: reviewed bare literal
    configure(5, false); // sample 05: reviewed bare literal
    configure(1, true); // sample 06: reviewed bare literal
    configure(2, false); // sample 07: reviewed bare literal
    d.configure(3, true); // sample 08: reviewed bare literal
    Device::configure(d, 4, false); // sample 09: reviewed bare literal
    configure(5, false); // sample 10: reviewed bare literal
    configure(1, true); // sample 11: reviewed bare literal
    configure(2, false); // sample 12: reviewed bare literal
    d.configure(3, true); // sample 13: reviewed bare literal
    Device::configure(d, 4, false); // sample 14: reviewed bare literal
    configure(5, false); // sample 15: reviewed bare literal
    configure(1, true); // sample 16: reviewed bare literal
    configure(2, false); // sample 17: reviewed bare literal
    d.configure(3, true); // sample 18: reviewed bare literal
    Device::configure(d, 4, false); // sample 19: reviewed bare literal
    configure(5, false); // sample 20: reviewed bare literal
    configure(1, true); // sample 21: reviewed bare literal
    configure(2, false); // sample 22: reviewed bare literal
    d.configure(3, true); // sample 23: reviewed bare literal
    Device::configure(d, 4, false); // sample 24: reviewed bare literal
    configure(5, false); // sample 25: reviewed bare literal
    configure(1, true); // sample 26: reviewed bare literal
    configure(2, false); // sample 27: reviewed bare literal
    d.configure(3, true); // sample 28: reviewed bare literal
    Device::configure(d, 4, false); // sample 29: reviewed bare literal
    configure(5, false); // sample 30: reviewed bare literal
}

struct Flags(bool, bool);
fn excluded_calls(d: &Device) {
    let _ = Flags(true, false);
    let _ = Flags { 0: true, 1: false };
    let enabled = true;
    configure(1, enabled);
    style_external::configure(1, true);
    style_external::Service.configure(1, false);
}
fn workspace_calls() {
    style_member::configure(1, true);
    use style_member::configure as renamed;
    renamed(1, false);
    style_member::Service.configure(1, true);
}
fn discard_bypass(m: &Mutex<u8>) {
    let _ = m.lock().unwrap_or_else(|e| e.into_inner());
}
fn labeled_not_reason(m: &Mutex<u8>) {
    // intentional
    drop(m.lock().unwrap_or_else(|e| e.into_inner()));
}
fn block_not_reason(m: &Mutex<u8>) {
    /* Recover because this cache can be reconstructed. */
    drop(m.lock().unwrap_or_else(|e| e.into_inner()));
}
fn separated_not_reason(m: &Mutex<u8>) {
    // Recover because this cache can be reconstructed.

    drop(m.lock().unwrap_or_else(|e| e.into_inner()));
}
fn anonymous_parameter(_: u8, _: bool) {}
fn anonymous_call() { anonymous_parameter(1, true); }

fn bool_first(enabled: bool, value: u8) {}
fn misplaced_suffix_comment() {
    bool_first(true, /* enabled */ 1);
    bool_first(true, // enabled
        1);
}
