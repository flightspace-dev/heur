/// A test helper at the start of a production file.
#[cfg(test)]
#[allow(unused_macros)]
macro_rules! first_test_helper {
    () => {};
}

pub fn signals(mut values: Vec<String>) -> usize {
    assert!(!values.is_empty());
    for _ in 0..3 {
        values.push("probe".to_string());
    }
    println!("{}", values.len());
    values.len()
}

pub fn recursion(n: usize) -> usize {
    if n == 0 {
        0
    } else {
        recursion(n - 1)
    }
}

// Retained item-level findings must still receive their own scope.
#[cfg(test)]
pub fn test_api() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

pub fn production_api() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}
