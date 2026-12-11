#![allow(unused_imports)]

// Multiple lint names count as one attribute.
#[allow(dead_code, unused_variables)]
fn multi(unused: bool) {}

// Separate attributes on the same item each count once.
#[allow(dead_code)]
#[allow(unused_variables)]
fn separate(unused: bool) {}

#[expect(dead_code, unused_variables)]
fn expected(unused: bool) {}

// Generated attributes must not inflate the user-written attribute counts.
#[derive(Debug)]
pub struct Derived;
