#![allow(dead_code, unused_imports)]

fn failure() -> std::io::Result<()> {
    Err(std::io::ErrorKind::WouldBlock.into())
}

pub fn gated_statement() -> std::io::Result<()> {
    #[cfg(test)]
    if true {
        failure().expect("test statement");
    }
    Ok(())
}

pub fn production_statement() -> std::io::Result<()> {
    if true {
        failure().expect("production statement");
    }
    Ok(())
}

pub fn mixed_same_line() -> std::io::Result<()> {
    #[cfg(test)] if true { failure().expect("test neighbor"); } failure().expect("production neighbor");
    Ok(())
}

pub fn nested_closure() -> std::io::Result<()> {
    let _ = std::panic::catch_unwind(|| {
        #[cfg(all(unix, all(test)))]
        if true {
            failure().expect("test nested closure");
        }
        failure().expect("production nested closure");
    });
    Ok(())
}

pub fn gated_let_and_arm() -> std::io::Result<()> {
    #[cfg(test)]
    let _ = failure().expect("test let initializer");
    match 0 {
        #[cfg(test)]
        1 => failure().expect("test match arm"),
        _ => (),
    }
    Ok(())
}

pub fn any_and_cfg_attr_stay_production() -> std::io::Result<()> {
    #[cfg(any(test, unix))]
    if true {
        failure().expect("any is production capable");
    }
    #[cfg_attr(test, allow(unused))]
    if true {
        failure().expect("cfg_attr does not gate");
    }
    #[cfg_attr(test, cfg(test))]
    if true {
        failure().expect("conditional cfg does not gate production");
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn compound_test_import() {
    use std::os::unix::net::UnixListener;
}

#[cfg(any(test, unix))]
fn production_import() {
    use std::os::unix::net::UnixListener;
}

// public_error_api retains test findings today; their scope must be explicit.
#[cfg(test)]
pub fn retained_test_api() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

pub fn retained_production_api() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

#[cfg_attr(test, cfg(test))]
pub fn conditional_cfg_item() -> std::io::Result<()> {
    failure().expect("cfg_attr item is production capable");
    Ok(())
}

#[cfg_attr(test, test)]
fn conditional_test_marker() -> std::io::Result<()> {
    failure().expect("conditional test marker is production capable");
    Ok(())
}
