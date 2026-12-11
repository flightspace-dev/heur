use super::*;

#[test]
fn test_low_idcd_mutations_zero_guards() {
    let src = r#"
        fn mutate_state(data: &mut Vec<i32>) {
            data.push(1);
            data.push(2);
            let mut x = 0;
            x = 10;
            x += 5;
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.name, "mutate_state");
    assert_eq!(f.mutations, 4); // 2 pushes + 1 assign + 1 compound assign
    assert_eq!(f.guards, 0);
    assert_eq!(f.assertions, 0);
    assert_eq!(f.typed_invariants, 0);
    // IDCD = (0 + 0 + 0) / denominator = 0.0
    assert_eq!(f.idcd, 0.0);
}

#[test]
fn test_high_idcd_preconditions_and_assertions() {
    let src = r#"
        fn process_items(items: &[i32]) -> Result<(), &'static str> {
            if items.is_empty() {
                return Err("empty items");
            }
            assert!(!items.is_empty());
            debug_assert_eq!(items.len(), items.len());
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.name, "process_items");
    assert_eq!(f.mutations, 0);
    assert_eq!(f.guards, 1); // 1 precondition check returning Err
    assert_eq!(f.assertions, 2); // assert! and debug_assert_eq!
    assert_eq!(f.typed_invariants, 0);
    // Numerator: 1 + 2 = 3.0. Stmts: 5. Denominator: 1.0 + 5 * 0.1 = 1.5. IDCD = 3.0 / 1.5 = 2.0
    assert_eq!(f.idcd, 2.0);
}

#[test]
fn test_typed_invariants() {
    let src = r#"
        use std::num::NonZeroU32;

        fn compute(ratio: NonZeroU32, limit: Option<NonZeroUsize>) -> u32 {
            ratio.get()
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.name, "compute");
    assert_eq!(f.mutations, 0);
    assert_eq!(f.guards, 0);
    assert_eq!(f.assertions, 0);
    assert_eq!(f.typed_invariants, 2); // ratio and limit
                                       // Numerator = 0.5 * 2 = 1.0. Stmts: 1. Denominator = 1.0 + 0.1 = 1.1
    let expected = 1.0 / 1.1;
    assert!((f.idcd - expected).abs() < 1e-9);
}

#[test]
fn test_precondition_guard_variants() {
    let src = r#"
        fn guard_panic(x: i32) {
            if x < 0 {
                panic!("x is negative");
            }
        }
        fn guard_none(s: &str) -> Option<usize> {
            if s.is_empty() {
                return None;
            }
            Some(s.len())
        }
        fn guard_bail(val: i32) -> Result<(), &'static str> {
            if val == 0 {
                bail!("val cannot be zero");
            }
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 3);
    assert_eq!(metrics.total_guards, 3);
    for f in &metrics.functions {
        assert_eq!(f.guards, 1);
    }
}

#[test]
fn test_assertion_macro_variants() {
    let src = r#"
        fn check_assertions(a: i32, b: i32) -> Result<(), &'static str> {
            assert!(a > 0);
            assert_eq!(a, a);
            assert_ne!(a, b);
            debug_assert!(b > 0);
            debug_assert_eq!(b, b);
            ensure!(a != b, "must differ");
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.assertions, 6);
}

#[test]
fn test_expanded_assertion_macros() {
    let src = r#"
        fn verify_all(x: i32) {
            check!(x > 0);
            claim!(x < 100);
            require!(x != 50);
            invariant!(x >= 1);
            precondition!(x > 5);
            postcondition!(x < 95);
            verify!(x != 42);
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.assertions, 7);
}

#[test]
fn test_mixed_defensive_function() {
    let src = r#"
        fn process_validated(id: ValidatedId, step: i32) -> Result<(), &'static str> {
            if step <= 0 {
                return Err("invalid step");
            }
            assert_ne!(step, 0);
            let mut count = 0;
            count += 1;
            let mut list = Vec::new();
            list.push(count);
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.typed_invariants, 1); // ValidatedId
    assert_eq!(f.guards, 1); // return Err
    assert_eq!(f.assertions, 1); // assert_ne!
    assert_eq!(f.mutations, 2); // += and .push()
                                // Numerator: 1 + 1 + 0.5 * 1 = 2.5
                                // Stmts: 8 (if, return Err, assert_ne, let count, count+=1, let list, list.push, Ok)
                                // Denominator: 1.0 + 8 * 0.1 + 2 * 0.05 = 1.0 + 0.8 + 0.1 = 1.9
    let expected = 2.5 / 1.9;
    assert!((f.idcd - expected).abs() < 1e-9);
}

#[test]
fn test_file_aggregation_and_hotspots() {
    let src = r#"
        fn clean(x: i32) -> i32 {
            assert!(x > 0);
            x * 2
        }
        fn deficient(v: &mut Vec<i32>) {
            v.push(1);
            v.push(2);
            v.push(3);
            v.clear();
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 2);
    assert_eq!(metrics.total_mutations, 4);
    assert_eq!(metrics.total_assertions, 1);
    // clean: numerator = 1.0, stmts = 2, denom = 1.2, idcd = 1.0 / 1.2
    // deficient: numerator = 0.0, idcd = 0.0
    let clean_idcd = 1.0 / 1.2;
    assert_eq!(metrics.min_idcd, 0.0);
    assert!((metrics.max_idcd - clean_idcd).abs() < 1e-9);
    assert!((metrics.mean_idcd - (clean_idcd / 2.0)).abs() < 1e-9);
}

#[test]
fn test_imperative_algorithm_healthy_idcd() {
    let src = r#"
        fn imperative_processing(buf: &mut [u8]) {
            assert!(!buf.is_empty());
            let mut cursor = 0;
            let mut checksum = 0u32;
            while cursor < buf.len() {
                let byte = buf[cursor];
                checksum += byte as u32;
                cursor += 1;
                buf[cursor - 1] = byte ^ 0xAA;
            }
            assert!(checksum > 0);
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    let f = &metrics.functions[0];
    assert_eq!(f.assertions, 2);
    assert!(f.idcd > 0.5, "Expected IDCD > 0.5, got {}", f.idcd);
}

#[test]
fn test_skip_test_modules_and_functions() {
    let src = r#"
        fn real_fn() {
            assert!(true);
        }

        #[test]
        fn test_something() {
            assert!(false);
        }

        #[cfg(test)]
        mod tests {
            #[test]
            fn nested_test() {
                assert!(1 == 1);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.functions[0].name, "real_fn");
}

#[test]
fn test_custom_config_macros_and_invariants() {
    let mut config = AssuranceConfig::default();
    config.assertion_macros.push("custom_check".to_string());
    config
        .typed_invariant_patterns
        .push("SpecialToken".to_string());
    let src = r#"
        use std::ptr::NonNull;
        use std::net::SocketAddr;

        fn handle(ptr: NonNull<u8>, addr: SocketAddr, tok: SpecialToken) {
            custom_check!(ptr != addr);
        }
    "#;
    let metrics = analyze_source_with_config("test.rs", src, &config).unwrap();
    assert_eq!(metrics.total_assertions, 1);
    assert_eq!(metrics.total_typed_invariants, 3); // NonNull, SocketAddr, SpecialToken
}
