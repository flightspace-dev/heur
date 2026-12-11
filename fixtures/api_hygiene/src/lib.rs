#![allow(dead_code)]

pub struct Flags { pub a: bool, pub b: bool, pub c: bool, pub d: bool }

pub struct Value(pub u8);
impl From<&str> for Value {
    fn from(value: &str) -> Self { Value(value.parse().unwrap()) }
}

pub fn raw_read(value: &u8) -> u8 {
    unsafe { *(value as *const u8) }
}

pub unsafe fn unchecked_read(value: *const u8) -> u8 {
    *value
}

pub enum BigVariant {
    Small(u8),
    Big([u8; 256]),
}
