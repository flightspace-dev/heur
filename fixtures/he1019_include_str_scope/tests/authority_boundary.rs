// Regression shape: an integration-test target loads a library source file as
// data; it must not claim that source file as one of the test compilation
// unit's owned files.
use he1019_include_str_scope::{first, second};

#[test]
fn inspects_library_source() {
    let source = include_str!("../src/lib.rs");
    assert!(source.contains("pub fn first"));
    assert!(first() + second() > 1);
}
