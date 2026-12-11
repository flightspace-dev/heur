use std::os::unix::net::UnixListener;

mod descendants;

static mut STATE: usize = 0;

pub fn path_helper(path: &std::path::Path) -> &str {
    path.to_str().unwrap()
}

pub fn result_helper(value: Option<usize>) -> Result<(), &'static str> {
    // Keep this a fallible production control for the declaration-scope test.
    let _ = value.unwrap();
    Ok(())
}

pub fn signals(mut values: Vec<String>, source_path: &str, dest_path: &str) {
    assert!(!source_path.is_empty());
    for _ in 0..3 {
        values.push(dest_path.to_string());
    }
    let _ = std::fs::remove_file(source_path);
    println!("{}", values.len());
}

pub fn recursion(n: usize) -> usize {
    if n == 0 { 0 } else { recursion(n - 1) }
}
