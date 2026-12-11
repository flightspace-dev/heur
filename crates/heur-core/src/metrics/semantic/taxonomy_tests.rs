use super::*;
use crate::metrics::semantic::tokenize::{tokenize_file, tokenize_file_segments};
use crate::metrics::semantic::vector::IdfStats;

fn fixture_config() -> TaxonomyConfig {
    let toml = r#"
schema_version = 1

[taxonomy]
min_role_weight = 0.08
blend_advisory = 0.55
blend_strong = 0.70
mismatch_advisory = 0.55
mismatch_strong = 0.70
adapter_dampener = 0.4
adapter_globs = ["**/adapter/**", "**/router/**"]
test_globs = ["**/tests/**", "**/examples/**", "**/benches/**"]

[[taxonomy.roles]]
name = "authority"
terms = ["changeset", "transition", "overlay", "apply_changeset"]

[[taxonomy.roles]]
name = "ui"
terms = ["pane", "render", "keystroke", "selection"]

[[taxonomy.roles]]
name = "storage"
terms = ["sqlite", "row", "query", "column", "transaction"]

[[taxonomy.roles]]
name = "domain_model"
terms = ["workstream", "item", "view", "workspace", "datastream"]

[taxonomy.paths]
"src/tui/**" = ["ui", "domain_model"]
"src/store/**" = ["storage", "authority", "domain_model"]
"src/adapter/**" = ["domain_model"]
"src/cli/**" = ["domain_model"]
"#;
    let parsed: super::super::boundary::SemanticConfig =
        super::super::boundary::SemanticConfig::from_test_toml(toml).expect("config parses");
    parsed.taxonomy().clone()
}

#[test]
fn path_expectations_choose_specificity_independent_of_toml_order() {
    for paths in [
        "\"src/tui/**\" = [\"ui\"]\n\"src/**\" = [\"cli\"]",
        "\"src/**\" = [\"cli\"]\n\"src/tui/**\" = [\"ui\"]",
    ] {
        let text = format!(
            "schema_version = 1\n\
             [[taxonomy.roles]]\nname = \"ui\"\nterms = [\"render\"]\n\
             [[taxonomy.roles]]\nname = \"cli\"\nterms = [\"command\"]\n\
             [taxonomy.paths]\n{paths}\n"
        );
        let config = super::super::boundary::SemanticConfig::from_test_toml(&text).unwrap();
        let taxonomy = config.taxonomy();
        assert_eq!(
            taxonomy.expected_for_with_glob("src/tui/render.rs"),
            (vec!["ui".to_string()], Some("src/tui/**".to_string()))
        );
        assert_eq!(
            taxonomy.expected_for_with_glob("src/main.rs"),
            (vec!["cli".to_string()], Some("src/**".to_string()))
        );
    }
}

#[test]
fn path_expectation_single_star_stays_within_one_segment() {
    let text = "schema_version = 1\n\
        [[taxonomy.roles]]\nname = \"cli\"\nterms = [\"command\"]\n\
        [taxonomy.paths]\n\"src/*.rs\" = [\"cli\"]\n";
    let config = super::super::boundary::SemanticConfig::from_test_toml(text).unwrap();
    let taxonomy = config.taxonomy();
    assert_eq!(
        taxonomy.expected_for_with_glob("src/main.rs"),
        (vec!["cli".to_string()], Some("src/*.rs".to_string()))
    );
    assert_eq!(
        taxonomy.expected_for_with_glob("src/nested/view.rs"),
        (Vec::new(), None)
    );
}

#[test]
fn fixed_prefix_beats_a_recursive_wildcard_with_the_same_literal_segments() {
    let text = "schema_version = 1\n\
        [[taxonomy.roles]]\nname = \"ui\"\nterms = [\"render\"]\n\
        [[taxonomy.roles]]\nname = \"generic\"\nterms = [\"general\"]\n\
        [taxonomy.paths]\n\"src/**/tui/**\" = [\"generic\"]\n\"src/tui/**\" = [\"ui\"]\n";
    let config = super::super::boundary::SemanticConfig::from_test_toml(text).unwrap();
    let taxonomy = config.taxonomy();
    assert!(taxonomy
        .path_expectations
        .iter()
        .find(|expectation| expectation.source_glob == "src/**/tui/**")
        .unwrap()
        .set
        .is_match("src/tui/render.rs"));
    assert_eq!(
        taxonomy.expected_for_with_glob("src/tui/render.rs"),
        (vec!["ui".to_string()], Some("src/tui/**".to_string()))
    );
    assert_eq!(
        taxonomy.expected_for_with_glob("src/other/tui/render.rs"),
        (
            vec!["generic".to_string()],
            Some("src/**/tui/**".to_string())
        )
    );
}

#[test]
fn specificity_fixed_prefix_is_sole_decider_over_later_fixed_segments() {
    // Both patterns match "src/tui/render.rs":
    //   "src/tui/*" -> fixed_prefix = 2, fixed_segments = 2, recursive_wildcards = 0
    //   "src/*/render.rs" -> fixed_prefix = 1, fixed_segments = 2, recursive_wildcards = 0
    // Note: "src/*/render.rs" has MORE literal_bytes (14 vs 8) and takes first place
    // if fixed_prefix is zeroed out!
    let text = "schema_version = 1\n\
        [[taxonomy.roles]]\nname = \"ui\"\nterms = [\"render\"]\n\
        [[taxonomy.roles]]\nname = \"generic\"\nterms = [\"general\"]\n\
        [taxonomy.paths]\n\"src/*/render.rs\" = [\"generic\"]\n\"src/tui/*\" = [\"ui\"]\n";
    let config = super::super::boundary::SemanticConfig::from_test_toml(text).unwrap();
    let taxonomy = config.taxonomy();
    assert_eq!(
        taxonomy.expected_for_with_glob("src/tui/render.rs"),
        (vec!["ui".to_string()], Some("src/tui/*".to_string()))
    );
}

#[test]
fn specificity_fixed_segments_breaks_tie_when_fixed_prefix_is_equal() {
    // Both patterns match "src/xx/tui/a.rs" with fixed_prefix = 1 ("src"):
    //   "src/*/tui/*.rs" -> fixed_prefix = 1, fixed_segments = 2 ("src", "tui"), recursive_wildcards = 0, literal_bytes = 12
    //   "src/*xx*/tui*/*.rs" -> fixed_prefix = 1, fixed_segments = 1 ("src"), recursive_wildcards = 0, literal_bytes = 14
    // If fixed_segments is zeroed out, "src/*xx*/tui*/*.rs" wins via higher literal_bytes (14 > 12)!
    let text = "schema_version = 1\n\
        [[taxonomy.roles]]\nname = \"ui\"\nterms = [\"render\"]\n\
        [[taxonomy.roles]]\nname = \"generic\"\nterms = [\"general\"]\n\
        [taxonomy.paths]\n\"src/*xx*/tui*/*.rs\" = [\"generic\"]\n\"src/*/tui/*.rs\" = [\"ui\"]\n";
    let config = super::super::boundary::SemanticConfig::from_test_toml(text).unwrap();
    let taxonomy = config.taxonomy();
    assert_eq!(
        taxonomy.expected_for_with_glob("src/xx/tui/a.rs"),
        (vec!["ui".to_string()], Some("src/*/tui/*.rs".to_string()))
    );
}

#[test]
fn specificity_fewer_recursive_wildcards_breaks_tie_when_fixed_counts_equal() {
    // Both patterns match "src/tui/render.rs" with fixed_prefix = 1 ("src") and fixed_segments = 1:
    //   "src/*/*.rs" -> fixed_prefix = 1, fixed_segments = 1, recursive_wildcards = 0, literal_bytes = 8
    //   "src/**/*render*.rs" -> fixed_prefix = 1, fixed_segments = 1, recursive_wildcards = 1, literal_bytes = 14
    // If recursive_wildcards is zeroed out, "src/**/*render*.rs" wins via higher literal_bytes (14 > 8)!
    let text = "schema_version = 1\n\
        [[taxonomy.roles]]\nname = \"ui\"\nterms = [\"render\"]\n\
        [[taxonomy.roles]]\nname = \"generic\"\nterms = [\"general\"]\n\
        [taxonomy.paths]\n\"src/**/*render*.rs\" = [\"generic\"]\n\"src/*/*.rs\" = [\"ui\"]\n";
    let config = super::super::boundary::SemanticConfig::from_test_toml(text).unwrap();
    let taxonomy = config.taxonomy();
    assert_eq!(
        taxonomy.expected_for_with_glob("src/tui/render.rs"),
        (vec!["ui".to_string()], Some("src/*/*.rs".to_string()))
    );
}

#[test]
fn specificity_fewer_metacharacters_breaks_tie_when_all_preceding_components_equal() {
    // Both patterns match "src/abx.rs" with fixed_prefix = 1 ("src"), fixed_segments = 1 ("src"),
    // recursive_wildcards = 0, and literal_bytes = 9 ("src/ab.rs"):
    //   "src/ab?.rs"  -> metacharacters = 1 ('?')
    //   "src/*ab*.rs" -> metacharacters = 2 ('*', '*')
    // "src/*ab*.rs" sorts lexically BEFORE "src/ab?.rs" ('*' < 'a'), so if metacharacters
    // is zeroed out, the lexical tie-breaker picks "src/*ab*.rs"!
    let text = "schema_version = 1\n\
        [[taxonomy.roles]]\nname = \"ui\"\nterms = [\"render\"]\n\
        [[taxonomy.roles]]\nname = \"generic\"\nterms = [\"general\"]\n\
        [taxonomy.paths]\n\"src/*ab*.rs\" = [\"generic\"]\n\"src/ab?.rs\" = [\"ui\"]\n";
    let config = super::super::boundary::SemanticConfig::from_test_toml(text).unwrap();
    let taxonomy = config.taxonomy();
    assert_eq!(
        taxonomy.expected_for_with_glob("src/abx.rs"),
        (vec!["ui".to_string()], Some("src/ab?.rs".to_string()))
    );
}

fn idf_for(samples: &[&str]) -> IdfStats {
    let token_streams: Vec<Vec<String>> = samples.iter().map(|s| tokenize_file(s)).collect();
    let refs: Vec<&[String]> = token_streams.iter().map(|v| v.as_slice()).collect();
    IdfStats::build(&refs)
}

fn file_unit(path: &str, body: &str) -> FileUnit {
    FileUnit {
        path: path.into(),
        tokens: tokenize_file(body),
        concept_identifiers: crate::metrics::semantic::tokenize::tokenize_concept_identifiers(body),
        term_segments: tokenize_file_segments(body),
        line_count: body.lines().count() as u32,
        function_count: 0,
    }
}

#[test]
fn detects_inline_cfg_test_module() {
    let src = r#"
fn production_thing() {
do_real_work();
}

#[cfg(test)]
mod tests {
fn test_thing() {
    leaked_test_token();
}
}

fn after_tests() { trailing(); }
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 1);
    let (s, e) = map.byte_ranges[0];
    let chunk = &src[s..e];
    assert!(chunk.contains("leaked_test_token"));
    assert!(!chunk.contains("production_thing"));
    assert!(!chunk.contains("after_tests"));
}

#[test]
fn detects_attributed_cfg_test_function_without_covering_adjacent_production() {
    let src = r#"#[cfg(test)]
#[test]
#[should_panic]
fn test_byte_offset() {
    panic!("expected");
}
fn production_after_test() {
    do_real_work();
}
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 1);
    let (start, end) = map.byte_ranges[0];
    let chunk = &src[start..end];
    assert!(chunk.contains("test_byte_offset"));
    assert!(!chunk.contains("production_after_test"));
    assert!(map.covers_function(4, 6));
    assert!(!map.covers_function(7, 9));
}

#[test]
fn detects_qualified_and_generic_cfg_test_functions() {
    let src = r#"#[cfg(test)]
pub async fn async_generic_test<T: Clone>(value: T) -> T {
    value
}

#[cfg(test)]
unsafe fn unsafe_test() {
    touch_raw_state();
}

#[cfg(test)]
pub(crate) fn const_generic_test<const N: usize>() -> usize {
    N
}
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 3);
    let chunks: Vec<&str> = map
        .byte_ranges
        .iter()
        .map(|&(start, end)| &src[start..end])
        .collect();
    assert!(chunks[0].contains("async_generic_test"));
    assert!(chunks[1].contains("unsafe_test"));
    assert!(chunks[2].contains("const_generic_test"));
}

#[test]
fn detects_cfg_test_inherent_and_trait_impls() {
    let src = r#"#[cfg(test)]
/// Test-only helpers.
#[allow(dead_code)]
impl Widget<u8> {
    fn helper() {}
}

#[cfg(test)]
impl TestTrait for Widget<u8> {
    fn exercise(&self) {}
}
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 2);
    let first = &src[map.byte_ranges[0].0..map.byte_ranges[0].1];
    let second = &src[map.byte_ranges[1].0..map.byte_ranges[1].1];
    assert!(first.contains("impl Widget<u8>"));
    assert!(!first.contains("impl TestTrait"));
    assert!(second.contains("impl TestTrait for Widget<u8>"));
}

#[test]
fn cfg_test_non_braced_items_do_not_swallow_following_function() {
    // Twice-vacuous before this version, and the reason is worth keeping written down.
    // The first version asserted an empty range map, which pre-HE1006 code satisfied for
    // anything without a `mod`. The second put a `#[cfg(test)] fn` immediately after the
    // `use`: if the `use` wrongly swallowed that fn, the resulting single range looked
    // exactly like the correct one, because the fn belonged in a test range anyway.
    //
    // The discriminator is a *production* function directly after the non-braced item,
    // with no test attribute of its own. Only an over-greedy `use` range can cover it.
    let src = r#"#[cfg(test)]
use crate::test_support;
fn production_directly_after_use() {
    do_real_work();
}
#[cfg(test)]
fn test_after_use() {
    exercise_test_support();
}
fn production_after_test_items() {
    do_real_work();
}
"#;
    let map = extract_test_chunk_ranges(src);
    // HE1076 also records the gated import itself for structural rules.
    assert_eq!(map.byte_ranges.len(), 2, "got {:?}", map.byte_ranges);
    let import = &src[map.byte_ranges[0].0..map.byte_ranges[0].1];
    assert!(import.ends_with("use crate::test_support;"));
    let chunk = &src[map.byte_ranges[1].0..map.byte_ranges[1].1];
    assert!(chunk.contains("test_after_use"));
    // The load-bearing assertion: neither production function may be inside a range.
    assert!(
        !chunk.contains("production_directly_after_use"),
        "the cfg-test `use` swallowed the production function that follows it"
    );
    assert!(!chunk.contains("production_after_test_items"));
    assert!(
        !map.covers_function(3, 5),
        "production fn after the `use` is covered"
    );
    assert!(map.covers_function(7, 9), "the cfg-test fn is not covered");
    assert!(!map.covers_function(10, 12));
}

#[test]
fn cfg_test_static_range_stops_before_adjacent_production() {
    let src = r#"#[cfg(test)]
static mut TEST_STATE: [u32; 2] = {
    let seed = 1;
    [seed, seed + 1]
};
fn production_directly_after_static() {
    do_real_work();
}
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 1, "got {:?}", map.byte_ranges);
    let chunk = &src[map.byte_ranges[0].0..map.byte_ranges[0].1];
    assert!(chunk.contains("TEST_STATE"));
    assert!(chunk.contains("let seed = 1;"));
    assert!(!chunk.contains("production_directly_after_static"));
    assert!(map.covers_function(2, 5));
    assert!(!map.covers_function(6, 8));
}

// Synthetic compile-time witness: the repository has no production foreign
// static declaration. This keeps the source shape below represented as a real
// Rust item instead of validating it only through the taxonomy scanner.
#[cfg(test)]
#[allow(dead_code)]
extern "C" {
    static mut CFG_TEST_FOREIGN_STATIC_IS_VALID_RUST: u32;
}

#[test]
fn cfg_test_foreign_static_block_is_bounded_before_production() {
    let src = r#"#[cfg(test)]
extern "C" {
    static mut FOREIGN_TEST_STATE: u32;
}
fn production_directly_after_foreign_block() {
    do_real_work();
}
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 1, "got {:?}", map.byte_ranges);
    let chunk = &src[map.byte_ranges[0].0..map.byte_ranges[0].1];
    assert!(chunk.contains("FOREIGN_TEST_STATE"));
    assert!(!chunk.contains("production_directly_after_foreign_block"));
    assert!(map.covers_function(2, 4));
    assert!(!map.covers_function(5, 7));
}

#[test]
fn cfg_test_predicate_does_not_match_production_attributes() {
    let src = r#"#[cfg_attr(test, derive(Debug))]
fn prod_one() { real_work(); }

#[cfg(not(test))]
fn prod_only() { real_work(); }

#[cfg(feature = "test")]
fn prod_feature() { real_work(); }

#[cfg(feature = "test-util")]
fn prod_test_util_feature() { real_work(); }

#[cfg(any(test, feature = "extra"))]
fn prod_any_test() { real_work(); }

#[cfg(all(test, feature = "x"))]
fn conjunctive_test() { test_work(); }
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 1);
    let chunk = &src[map.byte_ranges[0].0..map.byte_ranges[0].1];
    assert!(chunk.contains("conjunctive_test"));
    assert!(!chunk.contains("prod_one"));
    assert!(!chunk.contains("prod_only"));
    assert!(!chunk.contains("prod_feature"));
    assert!(!chunk.contains("prod_test_util_feature"));
    assert!(!chunk.contains("prod_any_test"));
}

#[test]
fn cfg_test_const_generic_comparison_does_not_swallow_production() {
    let src = r#"#[cfg(test)]
fn test_const<T>() where T: Trait<{ N < 1 }> {
    test_work();
}

fn prod_worker() -> Result<(), ()> {
    real_work();
}
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 1, "got {:?}", map.byte_ranges);
    let chunk = &src[map.byte_ranges[0].0..map.byte_ranges[0].1];
    assert!(chunk.contains("test_const"));
    assert!(chunk.contains("test_work"));
    assert!(!chunk.contains("prod_worker"));
    assert!(!chunk.contains("real_work"));
    assert!(map.covers_function(2, 4));
    assert!(!map.covers_function(6, 8));
}

#[test]
fn detects_cfg_test_trait_and_other_braced_item_kinds() {
    let src = r#"#[cfg(test)]
trait TestHelper {
    fn exercise(&self) { run_test(); }
}

#[cfg(test)]
enum TestEvent { Started }

#[cfg(test)]
struct TestState { active: bool }

#[cfg(test)]
union TestBits { raw: u32 }
"#;
    let map = extract_test_chunk_ranges(src);
    assert_eq!(map.byte_ranges.len(), 4, "got {:?}", map.byte_ranges);
    let trait_chunk = &src[map.byte_ranges[0].0..map.byte_ranges[0].1];
    assert!(trait_chunk.contains("trait TestHelper"));
    assert!(trait_chunk.contains("run_test"));
    assert!(map.covers_function(3, 3));
}

#[test]
fn role_weights_normalize_to_one() {
    let cfg = fixture_config();
    let body = "fn r() { changeset(); transition(); overlay(); pane(); render(); keystroke(); }";
    let f = file_unit("src/cli/foo.rs", body);
    let idf = idf_for(&[body]);
    let entry = score_file(
        &f.path,
        f.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        &cfg,
    );
    let total: f64 = entry.observed_roles.iter().map(|r| r.weight).sum();
    // Domains not configured for terms in body still get 0
    // weight; total of present roles should sum to ~1.0.
    assert!(
        (total - 1.0).abs() < 1e-9 || total == 0.0,
        "weights sum {total}"
    );
}

#[test]
fn compound_taxonomy_term_contributes_role_mass() {
    let cfg = fixture_config();
    let body = "fn apply_changeset() { apply_changeset(); }";
    let f = file_unit("src/other.rs", body);
    let idf = idf_for(&[body, "fn unrelated() { neutral(); }"]);
    let entry = score_file(
        &f.path,
        f.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        &cfg,
    );
    assert_eq!(entry.observed_roles[0].role, "authority");
    assert!(entry.observed_roles[0].weight > 0.0);
}

#[test]
fn camel_case_taxonomy_term_uses_source_tokenization() {
    let parsed = super::super::boundary::SemanticConfig::from_test_toml(
        r#"schema_version = 1
[taxonomy]
min_role_weight = 0.01
[[taxonomy.roles]]
name = "authority"
terms = ["ApplyChangeset"]
"#,
    )
    .unwrap();
    let body = "fn ApplyChangeset() { ApplyChangeset(); }";
    let f = file_unit("src/other.rs", body);
    let idf = idf_for(&[body, "fn unrelated() { neutral(); }"]);
    let entry = score_file(
        &f.path,
        f.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        parsed.taxonomy(),
    );
    assert_eq!(entry.observed_roles[0].role, "authority");
    assert!(entry.observed_roles[0].weight > 0.0);
}

#[test]
fn ui_path_with_authority_vocab_fires_mismatch() {
    let cfg = fixture_config();
    let leaky = "fn keystroke_handler() { let cs = changeset(); transition(); overlay(); apply_changeset(); pane.render(); }";
    let f = file_unit("src/tui/keys/create.rs", leaky);
    let idf = idf_for(&[leaky, "fn other() { unrelated(); }"]);
    let entry = score_file(
        &f.path,
        f.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        &cfg,
    );
    assert!(entry.expected_roles.contains(&"ui".to_string()));
    assert!(
        entry.taxonomy_role_mismatch >= cfg.mismatch_advisory(),
        "got {}",
        entry.taxonomy_role_mismatch
    );
    assert!(
        entry
            .conflict_terms
            .iter()
            .any(|t| t.contains("authority terms")),
        "got {:?}",
        entry.conflict_terms
    );
    assert!(entry.review_risk_delta > 0.0);
}

#[test]
fn store_path_with_ui_vocab_fires_mismatch() {
    let cfg = fixture_config();
    let body = "fn schema_table() { row(); query(); column(); transaction(); pane(); render(); keystroke(); selection(); }";
    let f = file_unit("src/store/foo.rs", body);
    let idf = idf_for(&[body, "fn other() { unrelated(); }"]);
    let entry = score_file(
        &f.path,
        f.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        &cfg,
    );
    assert!(entry.taxonomy_role_mismatch > 0.0);
    assert!(
        entry.conflict_terms.iter().any(|t| t.contains("ui terms")),
        "got {:?}",
        entry.conflict_terms
    );
}

#[test]
fn clean_ui_file_emits_no_delta() {
    let cfg = fixture_config();
    let body =
        "fn render_pane() { pane(); render(); keystroke(); selection(); workstream(); item(); }";
    let f = file_unit("src/tui/clean.rs", body);
    let idf = idf_for(&[body, "fn other() { unrelated(); }"]);
    let entry = score_file(
        &f.path,
        f.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        &cfg,
    );
    assert!(entry.expected_roles.contains(&"ui".to_string()));
    // Conflict terms should be empty since all observed roles
    // are in the expected set.
    assert!(
        entry.conflict_terms.is_empty(),
        "got {:?}",
        entry.conflict_terms
    );
    assert_eq!(entry.review_risk_delta, 0.0);
}

#[test]
fn adapter_path_dampens_delta() {
    let cfg = fixture_config();
    let body = "fn hub() { changeset(); transition(); overlay(); pane(); render(); keystroke(); row(); query(); column(); }";
    let normal = file_unit("src/cli/leak.rs", body);
    let adapter = file_unit("src/adapter/leak.rs", body);
    let idf = idf_for(&[body, "fn other() { unrelated(); }"]);
    let normal_entry = score_file(
        &normal.path,
        normal.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        &cfg,
    );
    let adapter_entry = score_file(
        &adapter.path,
        adapter.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        &cfg,
    );
    assert!(adapter_entry.adapter_dampened);
    assert!(
        adapter_entry.review_risk_delta < normal_entry.review_risk_delta,
        "normal={} adapter={}",
        normal_entry.review_risk_delta,
        adapter_entry.review_risk_delta
    );
}

#[test]
fn test_path_zeroes_delta() {
    let cfg = fixture_config();
    let body = "fn t() { changeset(); transition(); overlay(); pane(); render(); keystroke(); }";
    let f = file_unit("src/tests/replay.rs", body);
    let idf = idf_for(&[body, "fn other() { unrelated(); }"]);
    let entry = score_file(
        &f.path,
        f.tokens.clone(),
        &TestChunkMap::default(),
        &idf,
        &cfg,
    );
    assert!(entry.test_path);
    assert_eq!(entry.review_risk_delta, 0.0);
    assert!(entry.caps_applied.iter().any(|c| c == "test_path_zeroed"));
}

#[test]
fn config_rejects_unknown_role_in_path_expectation() {
    let bad = r#"
schema_version = 1

[taxonomy]

[[taxonomy.roles]]
name = "ui"
terms = ["pane", "render"]

[taxonomy.paths]
"src/**" = ["nonexistent_role"]
"#;
    let err = super::super::boundary::SemanticConfig::from_test_toml(bad).unwrap_err();
    assert!(matches!(
        err,
        super::super::boundary::SemanticConfigError::EmptyTermList(_)
    ));
}

#[test]
fn cfg_predicate_table_pins_the_safe_direction_for_every_shape() {
    // Promoted from a throwaway probe used while diagnosing HE1006, so the shapes are
    // checked unattended rather than by hand next time.
    //
    // The asymmetry is the whole point: treating a production item as test DELETES it
    // from every semantic metric, while treating a test item as production merely adds
    // noise to one. So every ambiguous shape must fail toward "not test".
    let cases: &[(&str, bool, &str)] = &[
        ("#[cfg(test)]", true, "the bare flag"),
        ("#[cfg(all(test))]", true, "single conjunct"),
        ("#[cfg(all(test, feature = \"x\"))]", true, "test first"),
        ("#[cfg(all(feature = \"x\", test))]", true, "test second"),
        (
            "#[cfg(all(feature = \"x\", all(test, unix)))]",
            true,
            "nested all",
        ),
        // Everything below must NOT be test. Each one deleted production code before
        // the predicate parse replaced substring matching.
        (
            "#[cfg_attr(test, derive(Debug))]",
            false,
            "cfg_attr is not a gate",
        ),
        (
            "#[cfg_attr(test, allow(dead_code))]",
            false,
            "seen 2x in tokio",
        ),
        ("#[cfg(not(test))]", false, "production-ONLY code"),
        (
            "#[cfg(feature = \"test\")]",
            false,
            "a feature name is not the test flag",
        ),
        (
            "#[cfg(feature = \"test-util\")]",
            false,
            "seen 18x in tokio",
        ),
        (
            "#[cfg(not(feature = \"test-util\"))]",
            false,
            "seen 4x in tokio",
        ),
        (
            "#[cfg(feature = \"unstable-shell-tests\")]",
            false,
            "seen 62x in clap",
        ),
        ("#[cfg(any(test, unix))]", false, "true without test"),
        ("#[cfg(all())]", false, "vacuously true, not test-only"),
        ("#[cfg(test = \"x\")]", false, "key-value, not the flag"),
        (
            "#[cfg(target_os = \"test\")]",
            false,
            "test inside a string literal",
        ),
        (
            "#[cfg(not(all(test, loom)))]",
            false,
            "seen in tokio's loom/mod.rs",
        ),
        // Logically test, but reported as not-test. Deliberately pinned as-is: the
        // error leaks a test function rather than deleting a production one, which is
        // the direction that costs least, and nobody writes this.
        (
            "#[cfg(not(not(test)))]",
            false,
            "double negation, unhandled but safe",
        ),
    ];
    for (attr, want_test, why) in cases {
        let src = format!("{attr}\nfn subject() {{ work(); }}\n");
        let map = extract_test_chunk_ranges(&src);
        assert_eq!(
            map.covers_function(2, 2),
            *want_test,
            "{attr} should {} be treated as test ({why})",
            if *want_test { "" } else { "NOT" }
        );
    }
}

#[test]
fn test_item_header_scan_never_overshoots_into_production_code() {
    // Also promoted from a probe. An overshoot is the dangerous failure, so these pin
    // that a following production function stays outside the range even when the test
    // item's header is awkward to parse. Where the header cannot be parsed the scanner
    // must emit no range rather than guess an end.
    let cases: &[(&str, &str)] = &[
        (
            "const generic containing a comparison",
            "#[cfg(test)]\nfn test_const<T>() where T: Trait<{ N < 1 }> {\n    w();\n}\n\nfn prod() {\n    r();\n}\n",
        ),
        (
            "body's first brace inside a string literal",
            "#[cfg(test)]\nfn test_str() { let s = \"{\"; w(); }\n\nfn prod() {\n    r();\n}\n",
        ),
        (
            "nested generics closing with >>",
            "#[cfg(test)]\nfn test_gen<T: Into<Vec<u8>>>() {\n    w();\n}\n\nfn prod() {\n    r();\n}\n",
        ),
        (
            "unbalanced delimiter in the attribute",
            "#[cfg(all(test]\nfn test_broken() {\n    w();\n}\n\nfn prod() {\n    r();\n}\n",
        ),
    ];
    for (name, src) in cases {
        let map = extract_test_chunk_ranges(src);
        let prod_line = src
            .lines()
            .position(|l| l.contains("fn prod("))
            .expect("fixture must contain a production fn") as u32
            + 1;
        assert!(
            !map.covers_function(prod_line, prod_line + 2),
            "{name}: the range overshot into production code ({:?})",
            map.byte_ranges
        );
    }
}

#[test]
fn test_automated_path_expectations_inference() {
    use super::TaxonomyConfig;

    let expectations = [
        ("src/model/user.rs", Some(("authority", "model"))),
        ("core/domain/invoice.rs", Some(("authority", "domain"))),
        ("src/store/cache.rs", Some(("storage", "store"))),
        ("crates/db/connection.rs", Some(("storage", "db"))),
        ("src/migrate/v1.rs", Some(("storage", "migrate"))),
        ("src/tui/render/board.rs", Some(("ui", "tui"))),
        ("frontend/ui/view.rs", Some(("ui", "ui"))),
        ("app/presentation/cli.rs", Some(("ui", "presentation"))),
        ("src/mcp/handler.rs", Some(("protocol", "mcp"))),
        ("crates/rpc/client.rs", Some(("protocol", "rpc"))),
        ("src/api/v2.rs", Some(("protocol", "api"))),
        ("src/comms/channel.rs", Some(("comms", "comms"))),
        ("src/mirror/state.rs", Some(("mirror_projection", "mirror"))),
        (
            "crates/projection/view.rs",
            Some(("mirror_projection", "projection")),
        ),
        (
            "src/markdown/format.rs",
            Some(("mirror_projection", "markdown")),
        ),
        ("src/util/helper.rs", None),
    ];

    for (path, expected) in expectations {
        let inferred = TaxonomyConfig::infer_role_from_path(path);
        assert_eq!(
            inferred, expected,
            "Path {path} did not infer expected role"
        );
    }

    let cfg = TaxonomyConfig::default();
    let (roles, source) = cfg.expected_for_with_glob("src/model/account.rs");
    assert_eq!(roles, vec!["authority"]);
    assert_eq!(source.as_deref(), Some("auto:/model/"));
}

#[test]
fn test_statement_range_cannot_hide_a_production_function_sharing_its_line() {
    let src = "fn production() { #[cfg(test)] if true { test_only(); } real_work(); }\n";
    let map = extract_test_chunk_ranges(src);
    let test_site = src.find("test_only()").unwrap();
    assert!(map.covers_bytes(test_site, test_site + "test_only()".len()));
    assert!(!map.covers_function(1, 1));

    let src = "#[cfg(test)] fn helper() {} fn production() {}\n";
    let map = extract_test_chunk_ranges(src);
    assert!(!map.covers_function(1, 1));
}
