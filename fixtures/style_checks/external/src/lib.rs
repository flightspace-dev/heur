pub fn configure(value: u8, enabled: bool) { let _ = (value, enabled); }
pub struct Service;
impl Service {
    pub fn configure(&self, value: u8, enabled: bool) { let _ = (value, enabled); }
}
