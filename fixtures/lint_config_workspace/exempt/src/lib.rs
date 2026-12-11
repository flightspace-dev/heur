pub fn export() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}
fn custom_block() {}
pub async fn work() {
    custom_block();
    let (tx, rx) = std::sync::mpsc::channel::<u8>(); drop((tx, rx));
}
