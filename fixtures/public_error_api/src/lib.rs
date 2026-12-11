#[derive(Debug)] pub struct MyError;
pub fn public_anyhow() -> anyhow::Result<()> { Ok(()) }
pub(crate) fn private_anyhow() -> anyhow::Result<()> { Ok(()) }
pub fn typed() -> Result<(), MyError> { Ok(()) }
pub fn boxed() -> Result<(), Box<dyn std::error::Error + Send + Sync>> { Ok(()) }
pub fn eyre() -> Result<(), eyre::Report> { Ok(()) }
pub struct Public { pub error: Option<anyhow::Error>, hidden: Option<anyhow::Error> }
pub enum Choice { Error(eyre::Report), Fine }
mod hidden { pub fn unreachable() -> anyhow::Result<()> { Ok(()) } }

pub trait Service { fn act(&self) -> anyhow::Result<()>; }
pub struct Client;
impl Client { pub fn run(&self) -> Result<(), eyre::Report> { Ok(()) } }
pub type ErrorAlias = anyhow::Error;
pub struct Aliased { pub error: Option<ErrorAlias> }
