#![allow(dead_code, unused_assignments)]
use serde::Serialize;
use serde_json::{json, Value};
type E = Box<dyn std::error::Error>;

pub fn object_macro() -> Result<(), E> {
    let mut value = json!({"count": 1});
    value.as_object_mut().unwrap().insert("extra".into(), json!(2));
    if true { value.as_object().expect("object"); }
    Ok(())
}
#[derive(Serialize)]
pub struct Record { count: usize }
pub fn object_derived(record: &Record) -> Result<(), E> {
    let mut value = serde_json::to_value(record).map_err(|e| e)?;
    value.as_object_mut().unwrap();
    Ok(())
}
pub fn object_input(input: &str) -> Result<(), E> {
    let mut value: Value = serde_json::from_str(input)?;
    value.as_object_mut().unwrap(); // report
    Ok(())
}
pub fn object_reassigned() -> Result<(), E> {
    let mut value = json!({"a": 1});
    value = json!(null);
    value.as_object_mut().unwrap(); // report
    Ok(())
}
pub fn object_escaped() -> Result<(), E> {
    let mut value = json!({"a": 1});
    replace(&mut value);
    value.as_object_mut().unwrap(); // report
    Ok(())
}
fn replace(value: &mut Value) { *value = Value::Null; }
#[derive(Serialize)]
#[serde(transparent)]
struct Transparent { count: usize }
pub fn object_transparent() -> Result<(), E> {
    let value = serde_json::to_value(Transparent { count: 1 })?;
    value.as_object().unwrap(); // report
    Ok(())
}
struct Manual;
impl Serialize for Manual {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(0)
    }
}
pub fn object_manual() -> Result<(), E> {
    let value = serde_json::to_value(Manual)?;
    value.as_object().unwrap(); // report
    Ok(())
}
#[derive(Serialize)]
struct FallibleField { value: Fails }
struct Fails;
impl Serialize for Fails {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("failure"))
    }
}
pub fn serialization_itself() -> Result<(), E> {
    serde_json::to_value(FallibleField { value: Fails }).unwrap(); // report
    Ok(())
}

pub fn initialized(value: &mut Option<usize>) -> Result<(), E> {
    if value.is_none() { *value = Some(1); }
    value.as_ref().unwrap();
    Ok(())
}
pub fn guarded(value: Option<usize>, other: bool) -> Result<(), E> {
    if value.is_none() || other {} else { value.unwrap(); }
    Ok(())
}
pub fn early_return(value: Option<usize>) -> Result<(), E> {
    if value.is_none() { return Ok(()); }
    value.unwrap();
    Ok(())
}
pub fn one_element(values: Vec<usize>) -> Result<(), E> {
    match values.len() {
        1 => { values.into_iter().next().unwrap(); }
        _ => {}
    }
    Ok(())
}
pub fn nonempty(values: Vec<usize>) -> Result<(), E> {
    if !values.is_empty() { values.into_iter().next().unwrap(); }
    Ok(())
}
pub fn wrong_variable(a: Option<usize>, b: Option<usize>) -> Result<(), E> {
    if a.is_some() { b.unwrap(); } // report
    Ok(())
}
pub fn guard_invalidated(mut value: Option<usize>) -> Result<(), E> {
    if value.is_some() {
        value = None;
        value.unwrap(); // report
    }
    Ok(())
}
pub fn wrong_length(a: Vec<usize>, b: Vec<usize>) -> Result<(), E> {
    match a.len() { 1 => { b.into_iter().next().unwrap(); } _ => {} } // report
    Ok(())
}
pub fn emptied(mut values: Vec<usize>) -> Result<(), E> {
    if !values.is_empty() { values.clear(); values.into_iter().next().unwrap(); } // report
    Ok(())
}
pub fn short_circuit(mut value: Option<usize>, yes: bool) -> Result<(), E> {
    let _ = yes && { value = Some(1); true };
    value.unwrap(); // report
    Ok(())
}
pub fn guard_side_effect(mut value: Option<usize>) -> Result<(), E> {
    if value.is_none() || { value = None; false } {} else { value.unwrap(); } // report
    Ok(())
}
pub fn repeated_next(values: Vec<usize>) -> Result<(), E> {
    if !values.is_empty() {
        let mut iter = values.into_iter();
        iter.next().unwrap();
        iter.next().unwrap(); // report
    }
    Ok(())
}

struct Entry { key: &'static str, value: usize }
static TABLE: &[Entry] = &[Entry { key: "known", value: 1 }];
impl Entry {
    fn lookup(key: &str) -> Option<&'static Self> {
        TABLE.iter().find(|row| row.key == key)
    }
}
pub fn literal_static() -> Result<(), E> {
    Entry::lookup("known").unwrap();
    Ok(())
}
pub fn missing_static_key() -> Result<(), E> {
    Entry::lookup("missing").unwrap(); // report
    Ok(())
}
pub fn dynamic_key(key: &str) -> Result<(), E> {
    Entry::lookup(key).unwrap(); // report
    Ok(())
}
pub fn local_table() -> Result<(), E> {
    let table = [Entry { key: "known", value: 1 }];
    table.iter().find(|row| row.key == "known").unwrap(); // report
    Ok(())
}
fn misleading(key: &str) -> Option<&'static Entry> {
    if key == "known" { None } else { TABLE.iter().find(|row| row.key == key) }
}
pub fn modified_accessor() -> Result<(), E> {
    misleading("known").unwrap(); // report
    Ok(())
}

pub fn indexed_object(other: bool) -> Result<(), E> {
    let mut value = json!({"a": 1});
    if other { value["extra"] = json!(2); }
    value.as_object_mut().unwrap();
    Ok(())
}
pub fn match_some(value: Option<usize>) -> Result<(), E> {
    match value { Some(_) => { value.unwrap(); }, None => {} }
    Ok(())
}
const CONST_TABLE: &[Entry] = &[Entry { key: "const", value: 2 }];
fn const_lookup(key: &str) -> Option<&'static Entry> {
    CONST_TABLE.iter().find(|row| key == row.key)
}
pub fn literal_const() -> Result<(), E> {
    const_lookup("const").unwrap();
    Ok(())
}
pub fn after_unsafe(mut value: Option<usize>) -> Result<(), E> {
    let ptr = &raw mut value;
    if value.is_some() {
        unsafe { *ptr = None; }
        value.unwrap(); // report
    }
    Ok(())
}
pub fn conditional_object(yes: bool) -> Result<(), E> {
    let mut value = json!({"a": 1});
    if yes { value = Value::Null; }
    value.as_object_mut().unwrap(); // report
    Ok(())
}
pub fn later_guard(mut value: Option<usize>) -> Result<(), E> {
    value.unwrap(); // report
    value = Some(1);
    Ok(())
}

pub fn direct_static() -> Result<(), E> {
    TABLE.iter().find(|row| row.key == "known").unwrap();
    Ok(())
}
pub fn direct_missing() -> Result<(), E> {
    TABLE.iter().find(|row| row.key == "absent").unwrap(); // report
    Ok(())
}
struct Forged { count: usize }
#[automatically_derived]
impl Serialize for Forged {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(0)
    }
}
pub fn forged_derive() -> Result<(), E> {
    let value = serde_json::to_value(Forged { count: 1 })?;
    value.as_object().unwrap(); // report
    Ok(())
}

pub fn failed_match_guard(mut value: Option<usize>, flag: bool) -> Result<(), E> {
    if value.is_some() {
        match flag {
            true if { value = None; false } => {}
            _ => { value.unwrap(); } // report
        }
    }
    Ok(())
}
pub fn length_changed_by_guard(mut values: Vec<usize>) -> Result<(), E> {
    match values.len() {
        1 if { values.clear(); false } => {}
        1 => { values.into_iter().next().unwrap(); } // report
        _ => {}
    }
    Ok(())
}

pub fn inside_unsafe(mut value: Option<usize>) -> Result<(), E> {
    let ptr = &raw mut value;
    unsafe {
        if value.is_some() {
            *ptr = None;
            value.unwrap(); // report
        }
    }
    Ok(())
}

pub fn callee_side_effect(mut value: Option<usize>) -> Result<(), E> {
    if value.is_some() {
        ({ value = None; std::hint::black_box::<usize> })(0);
        value.unwrap(); // report
    }
    Ok(())
}
pub fn compound_assignment(mut value: Option<usize>) -> Result<(), E> {
    let mut number = 0usize;
    if value.is_some() {
        number += { value = None; 1 };
        value.unwrap(); // report
    }
    let _ = number;
    Ok(())
}

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;
static SORTED: LazyLock<BTreeMap<&'static str, usize>> =
    LazyLock::new(|| BTreeMap::from([("sorted", 1)]));
static HASHED: LazyLock<HashMap<&'static str, usize>> =
    LazyLock::new(|| HashMap::from([("hashed", 1)]));
fn map_lookup(key: &str) -> Option<&'static usize> { SORTED.get(key) }
pub fn static_maps() -> Result<(), E> {
    SORTED.get("sorted").unwrap();
    HASHED.get("hashed").unwrap();
    map_lookup("sorted").unwrap();
    Ok(())
}
pub fn missing_map_key() -> Result<(), E> {
    SORTED.get("missing").unwrap(); // report
    Ok(())
}
pub fn local_map() -> Result<(), E> {
    let map = BTreeMap::from([("sorted", 1)]);
    map.get("sorted").unwrap(); // report
    Ok(())
}

// HE1112: production Result-path unreachable!() coverage + negative controls.
macro_rules! macro_generated_unreachable {
    () => {
        unreachable!()
    };
}

pub fn unreachable_plain(flag: bool) -> Result<(), E> {
    if flag {
        unreachable!(); // report
    }
    Ok(())
}

pub fn unreachable_formatted(code: u32) -> Result<(), E> {
    if code > 10 {
        unreachable!("unexpected code: {code}"); // report
    }
    Ok(())
}

pub fn unreachable_qualified(flag: bool) -> Result<(), E> {
    if flag {
        core::unreachable!("core qualified"); // report
    }
    if !flag {
        std::unreachable!(); // report
    }
    Ok(())
}

pub fn unreachable_non_result(flag: bool) -> usize {
    if flag {
        unreachable!();
    }
    0
}

pub fn unreachable_inside_macro(flag: bool) -> Result<(), E> {
    if flag {
        macro_generated_unreachable!();
    }
    Ok(())
}

pub fn other_panic_macros_not_flagged(flag: bool) -> Result<(), E> {
    if flag {
        panic!("explicit panic");
    }
    if !flag {
        todo!("pending");
    }
    Ok(())
}

#[cfg(test)]
mod unreachable_tests {
    use super::E;

    fn test_unreachable() -> Result<(), E> {
        unreachable!()
    }
}
