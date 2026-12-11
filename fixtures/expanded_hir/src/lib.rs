//! HE1008 expanded-HIR regression fixture.

#![allow(dead_code)]

#[cfg(feature = "macro-shape")]
pub fn four_visible_ifs_end_in_tracing(flag: bool) {
    if flag {
        if flag {
            if flag {
                if flag {
                    tracing::warn!(flag, "four visible decisions");
                }
            }
        }
    }
}

#[cfg(feature = "source-depth-guard")]
pub fn six_visible_ifs_still_report(flag: bool) {
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        if flag {
                            tracing::warn!(flag, "six visible decisions");
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "tokio-regression")]
#[tokio::main(flavor = "current_thread")]
async fn service_rpc_main_regression() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

#[cfg(feature = "tokio-regression")]
#[tokio::main(flavor = "current_thread")]
async fn service_api_main_regression() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

#[cfg(feature = "tokio-regression")]
fn source_unwrap_control() -> Result<(), std::io::Error> {
    let result: Result<(), std::io::Error> = Err(std::io::Error::other("control"));
    result.unwrap();
    Ok(())
}

#[cfg(feature = "tokio-regression")]
fn unwrap_after_block_comment() -> Result<(), std::io::Error> {
    let res: Result<(), std::io::Error> = Err(std::io::Error::other("control"));
    res. /* why */ unwrap();
    Ok(())
}

#[cfg(feature = "tokio-regression")]
fn unwrap_after_line_comment() -> Result<(), std::io::Error> {
    let res: Result<(), std::io::Error> = Err(std::io::Error::other("control"));
    res. // why
        unwrap();
    Ok(())
}

#[cfg(feature = "tokio-regression")]
fn unwrap_before_commented_parens() -> Result<(), std::io::Error> {
    let res: Result<(), std::io::Error> = Err(std::io::Error::other("control"));
    res.unwrap /* odd */ ();
    Ok(())
}

#[cfg(feature = "tokio-regression")]
fn raw_expect_control() -> Result<(), std::io::Error> {
    let res: Result<(), std::io::Error> = Err(std::io::Error::other("control"));
    res.r#expect("msg");
    Ok(())
}

#[cfg(feature = "nested-proc-macro")]
#[nested_body_macro::two_closure_layers]
fn expect_two_closure_layers_down() -> Result<(), std::io::Error> {
    let result: Result<(), std::io::Error> = Err(std::io::Error::other("nested control"));
    result.expect("source expect two closure layers down");
    Ok(())
}
