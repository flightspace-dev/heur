#![allow(dead_code, unused_must_use)]

fn same_owner() -> Result<(), std::io::Error> {
    std::fs::read("missing").unwrap();
    Ok(())
}

fn main() {
    same_owner();
}
