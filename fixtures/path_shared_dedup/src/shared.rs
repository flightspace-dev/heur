pub fn shared_helper(flag: Result<u32, std::io::Error>) -> Result<u32, std::io::Error> {
    let v = flag.unwrap();
    Ok(v)
}
