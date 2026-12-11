fn integration_crate_root_is_test_context() -> Result<(), std::io::Error> {
    std::fs::metadata("missing").map(|_| ()).unwrap();
    Ok(())
}

#[test]
fn smoke() {
    let _ = integration_crate_root_is_test_context();
}
