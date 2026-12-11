use super::*;

#[test]
fn test_depth_zero_allocations() {
    let src = r#"
        fn depth_zero() {
            let v = Vec::new();
            let s = String::from("hello");
            let b = Box::new(42);
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.name, "depth_zero");
    assert_eq!(f.total_allocs, 3);
    assert_eq!(f.depth_0_allocs, 3);
    assert_eq!(f.depth_1_allocs, 0);
    assert_eq!(f.depth_2_plus_allocs, 0);
    assert_eq!(f.max_loop_depth, 0);
    // AIHER = 0.0 (Vec::new) + 1.0 (String::from) + 1.0 (Box::new) = 2.0
    assert_eq!(f.aiher, 2.0);
}

#[test]
fn test_depth_one_allocations() {
    let src = r#"
        fn depth_one() {
            for _ in 0..10 {
                let s = "test".to_string();
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.name, "depth_one");
    assert_eq!(f.total_allocs, 1);
    assert_eq!(f.depth_0_allocs, 0);
    assert_eq!(f.depth_1_allocs, 1);
    assert_eq!(f.depth_2_plus_allocs, 0);
    assert_eq!(f.max_loop_depth, 1);
    // AIHER = 4^1 * 1.0 = 4.0
    assert_eq!(f.aiher, 4.0);
}

#[test]
fn test_depth_two_nested_loops() {
    let src = r#"
        fn depth_two() {
            for _ in 0..10 {
                while true {
                    let v = vec![1, 2];
                }
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.name, "depth_two");
    assert_eq!(f.total_allocs, 1);
    assert_eq!(f.depth_0_allocs, 0);
    assert_eq!(f.depth_1_allocs, 0);
    assert_eq!(f.depth_2_plus_allocs, 1);
    assert_eq!(f.max_loop_depth, 2);
    // AIHER = 4^2 * 1.5 = 16.0 * 1.5 = 24.0
    assert_eq!(f.aiher, 24.0);
}

#[test]
fn test_alloc_types() {
    let src = r#"
        fn alloc_types(x: &str, v: &Vec<i32>) {
            let s = format!("hi {}", x);
            let list = vec![1, 2, 3];
            let str_val = x.to_string();
            let cloned = v.clone();
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.name, "alloc_types");
    assert_eq!(f.total_allocs, 4);
    assert_eq!(f.depth_0_allocs, 4);
    // AIHER = 1.5 (format!) + 1.5 (vec!) + 1.0 (.to_string()) + 1.0 (.clone()) = 5.0
    assert_eq!(f.aiher, 5.0);
}

#[test]
fn test_iterator_outside_loop_depth() {
    let src = r#"
        fn loop_iter() {
            for item in vec![1, 2, 3] {
                let s = item.to_string();
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.total_allocs, 2);
    assert_eq!(f.depth_0_allocs, 1); // vec! in iter expr is at depth 0
    assert_eq!(f.depth_1_allocs, 1); // .to_string() in body is at depth 1
                                     // AIHER = 1.5 * 1 + 1.0 * 4 = 5.5
    assert_eq!(f.aiher, 5.5);
}

#[test]
fn test_file_aggregation_and_hotspots() {
    let src = r#"
        fn cold_path() {
            let s = String::new();
        }
        fn hot_path() {
            loop {
                let s = format!("status");
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 2);
    assert_eq!(metrics.total_allocs, 2);
    assert_eq!(metrics.depth_0_allocs, 1);
    assert_eq!(metrics.depth_1_allocs, 1);
    // cold_path: 0.0 (String::new); hot_path: 1.5 * 4 = 6.0
    assert_eq!(metrics.max_aiher, 6.0);
    assert_eq!(metrics.mean_aiher, 3.0);
    assert_eq!(metrics.functions[1].name, "hot_path");
}

#[test]
fn test_const_constructors_and_arc_clone_zero_cost() {
    let src = r#"
        fn setup(handle: &std::sync::Arc<i32>) {
            let v = Vec::new();
            let s = String::new();
            let m = HashMap::new();
            let a = Arc::clone(handle);
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.total_allocs, 4);
    assert_eq!(f.aiher, 0.0);
    for finding in &metrics.findings {
        assert_eq!(finding.base_cost, 0.0);
        assert_eq!(finding.weight, 0.0);
    }
}

#[test]
fn test_cfg_test_excluded_from_allocation() {
    let src = r#"
        fn prod_code() {
            let s = String::from("prod");
        }

        #[cfg(test)]
        mod tests {
            #[test]
            fn test_alloc() {
                let s = String::from("test");
                let v = vec![1, 2, 3];
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.functions[0].name, "prod_code");
    assert_eq!(metrics.total_allocs, 1);
    assert_eq!(metrics.findings[0].detail, "String::from");
}

#[test]
fn test_custom_zero_cost_clones() {
    let mut config = AssuranceConfig::default();
    config.zero_cost_clones.push("MyHandle".to_string());
    config.zero_cost_clones.push("clone".to_string());
    let src = r#"
        fn run(h: &MyHandle, item: &Item) {
            let a = MyHandle::clone(h);
            let b = item.clone();
        }
    "#;
    let metrics = analyze_source_with_config("test.rs", src, &config).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.aiher, 0.0);
}
