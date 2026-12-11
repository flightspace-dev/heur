#[path = "shared.rs"]
pub mod m3;

#[path = "shared.rs"]
pub mod m1;

#[path = "shared.rs"]
pub mod m2;

pub fn outer_with_result_closure(
    a: Result<u32, std::io::Error>,
    b: Result<u32, std::io::Error>,
) -> Result<u32, std::io::Error> {
    let step = || -> Result<u32, std::io::Error> {
        let x = a.unwrap();
        Ok(x)
    };
    let first = step()?;
    let second = b.unwrap();
    Ok(first + second)
}
