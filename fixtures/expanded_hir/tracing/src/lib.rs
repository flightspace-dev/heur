//! Minimal external macro used to expose expanded-HIR traversal.

#[macro_export]
macro_rules! warn {
    ($($tokens:tt)*) => {{
        if true {
            if true {
                if true {
                    if true {
                        if true {
                            if true {
                                let _ = stringify!($($tokens)*);
                            }
                        }
                    }
                }
            }
        }
    }};
}
