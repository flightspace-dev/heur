#![allow(dead_code)]
use std::io;

pub struct Blob(Vec<u8>);
impl Blob {
    pub fn new() -> Self {
        Self(std::fs::read("data").unwrap_or_default())
    }
    pub fn pure() -> Self {
        Self(Vec::new())
    }
    pub fn with_path(path: &str) -> Self {
        Self(std::fs::read(path).unwrap_or_default())
    }
    pub fn open(path: &str) -> io::Result<Self> {
        Ok(Self(std::fs::read(path)?))
    }
    pub fn load(path: &str) -> io::Result<Self> {
        Ok(Self(std::fs::read(path)?))
    }
    pub fn from_path(path: &str) -> io::Result<Self> {
        Ok(Self(std::fs::read(path)?))
    }
}
impl Default for Blob {
    fn default() -> Self {
        Self(std::fs::read("default").unwrap_or_default())
    }
}
mod fs {
    pub fn read(_: &str) -> Vec<u8> {
        Vec::new()
    }
}
pub struct Local(Vec<u8>);
impl Local {
    pub fn new() -> Self {
        Self(fs::read("local"))
    }
}

pub struct Listener;
impl Listener {
    pub fn with_listener() -> Self {
        let _ = std::net::TcpListener::bind("127.0.0.1:0");
        Self
    }
    pub fn connect() -> Self {
        let _ = std::net::TcpStream::connect("127.0.0.1:0");
        Self
    }
    pub fn bind() -> Self {
        let _ = std::net::TcpListener::bind("127.0.0.1:0");
        Self
    }
}

pub struct Alias(Vec<u8>);
impl Alias {
    pub fn new() -> Self {
        use std::fs as real_fs;
        Self(real_fs::read("alias").unwrap_or_default())
    }
}

pub struct Address;
impl Address {
    pub fn new() -> Self {
        let _ = std::net::Ipv4Addr::new(127, 0, 0, 1);
        Self
    }
}

pub struct BuilderOnly;
impl BuilderOnly {
    pub fn new() -> Self {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).append(true).create(true);
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        Self
    }
}

pub struct BuilderTerminal;
impl BuilderTerminal {
    pub fn new() -> Self {
        let _ = std::fs::OpenOptions::new().read(true).open("builder");
        Self
    }
}

pub struct Named;
impl Named {
    pub fn new() -> Named {
        let _ = std::fs::read("named");
        Named
    }
    pub fn with_box() -> Box<Self> {
        let _ = std::fs::read("box");
        Box::new(Self)
    }
    pub fn with_result() -> io::Result<Self> {
        let _ = std::fs::read("result");
        Ok(Self)
    }
    pub fn with_option() -> Option<Named> {
        let _ = std::fs::read("option");
        Some(Named)
    }
}

pub struct InlineClosure;
impl InlineClosure {
    pub fn new() -> Self {
        let _ = (|| std::fs::read("closure"))();
        Self
    }
}

pub struct TokioIo;
impl TokioIo {
    pub fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let _ = runtime.block_on(tokio::fs::read("tokio-file"));
        let _ = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"));
        Self
    }
}

pub struct DirTerminal;
impl DirTerminal {
    pub fn new() -> Self {
        let mut builder = std::fs::DirBuilder::new();
        let _ = builder.recursive(true).create("dir");
        Self
    }
}

pub struct TokioBuilderOnly;
impl TokioBuilderOnly {
    pub fn new() -> Self {
        let mut options = tokio::fs::OpenOptions::new();
        options.read(true).write(true).create(true).append(true);
        Self
    }
}

impl Named {
    pub fn with_std_result() -> Result<Self, io::Error> {
        let _ = std::fs::read("std-result");
        Ok(Self)
    }
    pub fn with_named_result() -> io::Result<Named> {
        let _ = std::fs::read("named-result");
        Ok(Named)
    }
}

pub struct Generic<T>(T);
impl<T: Default> Generic<T> {
    pub fn new() -> Generic<u8> {
        let _ = std::fs::read("different-instantiation");
        Generic(0)
    }
    pub fn with_same() -> Generic<T> {
        let _ = std::fs::read("same-instantiation");
        Generic(T::default())
    }
}

pub struct InlineMethodClosure;
impl InlineMethodClosure {
    pub fn new() -> Self {
        let _ = (|| std::fs::OpenOptions::new().open("inline-method"))();
        Self
    }
}

pub struct Shared;
impl Shared {
    pub fn with_arc() -> std::sync::Arc<Self> {
        let _ = std::fs::read("arc");
        std::sync::Arc::new(Self)
    }
    pub fn with_rc() -> std::rc::Rc<Self> {
        let _ = std::fs::read("rc");
        std::rc::Rc::new(Self)
    }
}

pub struct TokioDirOnly;
impl TokioDirOnly {
    pub fn new() -> Self {
        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true);
        Self
    }
}

pub struct TokioDirCreate;
impl TokioDirCreate {
    pub fn new() -> Self {
        let builder = tokio::fs::DirBuilder::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let _ = runtime.block_on(builder.create("tokio-dir"));
        Self
    }
}
