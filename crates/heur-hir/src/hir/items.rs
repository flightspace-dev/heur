//! Item-level metadata.
//!
//! Predicates about the HIR `Item` or `ImplItem` under inspection — test
//! context, Drop impl membership. Item-centric rather
//! than expression-centric: each function takes a def id or an `Item` and
//! answers a yes/no about its shape.
//!
//! Visibility resolution for enclosing functions and methods lives here with
//! the other item-level metadata predicates.

use heur_core::cfg::is_test_module_name;
use heur_core::wire::finding::VisibilityKind;
#[cfg(test)]
use rustc_ast::{MetaItemInner, MetaItemKind};
#[cfg(test)]
use rustc_attr_ir::CfgEntry;
use rustc_attr_ir::{find_attr, HasAttrs};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{ItemKind, Node};
use rustc_lint::LateContext;
use rustc_middle::ty::TyCtxt;
use rustc_session::config::Input;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

thread_local! {
    static MODULE_TEST_CACHE: RefCell<BTreeMap<PathBuf, heur_core::cfg::TestContextIndex>> = RefCell::new(BTreeMap::new());
    /// Late lint passes query test context repeatedly for definitions in the
    /// same source. Cache HE1006's parsed test chunks per source file.
    static TEST_CHUNK_CACHE: RefCell<BTreeMap<(String, usize), heur_core::metrics::semantic::taxonomy::TestChunkMap>> =
        RefCell::new(BTreeMap::new());
}

/// Return true if this definition is compiled only in test context —
/// `#[test]` or `#[cfg(test)]`.
///
/// Narrower than the "any `#[cfg(..)]`" heuristic: only `cfg(test)` counts as
/// test context; `#[cfg(target_os = "linux")]` and friends do not.
///
/// Walks the parent chain so a function inside `#[cfg(test)] mod tests {
/// ... }` (the conventional shape) is also recognised. Because `cfg`
/// attributes are usually consumed during macro expansion, the HE1006
/// source predicate parser supplies the same conservative recognition for
/// `cfg(all(test, ...))`. Out-of-line files inherit gates from their module
/// declarations, including `#[path]` and transitive children. In `--test`
/// builds, a module-name fallback also
/// recognises `test`, `tests`, and names ending in `_tests`. Integration-test
/// crate roots are recognised independently by their source path
/// (`tests/*.rs`, `tests/*/main.rs`, or explicit `[[test]]` targets). Without
/// `--test`, the name/path fallbacks are not applied —
/// production code in a similarly named module is still linted.
pub fn is_test_context(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    // `cfg` attributes are normally consumed before late lint passes. Reuse
    // the source parser that powers the semantic tier so compound predicates
    // retain exactly its conservative semantics.
    if span_is_in_test_context(tcx, tcx.def_span(def_id)) {
        return true;
    }
    // 1. Walk the parent chain looking for `#[test]` /
    //    `#[rustc_test_marker]` / `#[cfg(test)]` attrs that survived
    //    expansion. Stops at the crate root.
    let mut current = def_id;
    loop {
        if attrs_require_test(current.get_attrs(&tcx)) {
            return true;
        }
        // In `--test` builds, recognise enclosing modules by name. Inspect
        // HIR module items rather than arbitrary def-path segments so a
        // function or crate whose own name ends in `_tests` is not enough.
        if tcx.sess.opts.test && is_named_test_module(tcx, current) {
            return true;
        }
        let parent = tcx.opt_parent(current);
        match parent {
            Some(p) if p != current => current = p,
            _ => break,
        }
    }
    // 2. An integration test is its own crate: there is no enclosing test
    //    module in its HIR. Cargo supplies a crate root below a `tests`
    //    directory and compiles it with `--test`, so both facts are needed.
    tcx.sess.opts.test && input_is_integration_test(&tcx.sess.io.input)
}

fn is_named_test_module(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    let Some(local) = def_id.as_local() else {
        return false;
    };
    matches!(
        tcx.hir_node_by_def_id(local),
        Node::Item(item) if matches!(item.kind, ItemKind::Mod(..))
    ) && is_test_module_name(tcx.item_name(def_id).as_str())
}

/// Site-level version of the definition predicate. Source containment survives
/// cfg stripping, and HIR ancestry also covers attributes retained by expansion.
pub fn is_test_context_at(
    tcx: TyCtxt<'_>,
    hir_id: rustc_hir::HirId,
    span: rustc_span::Span,
) -> bool {
    if span_is_in_test_context(tcx, span) || is_test_context(tcx, hir_id.owner.def_id.to_def_id()) {
        return true;
    }
    std::iter::once(hir_id)
        .chain(tcx.hir_parent_iter(hir_id).map(|(id, _)| id))
        .any(|id| attrs_require_test(tcx.hir_attrs(id)))
}

pub(crate) fn file_is_in_test_context(tcx: TyCtxt<'_>, name: &rustc_span::FileName) -> bool {
    if let (Input::File(root), rustc_span::FileName::Real(real)) = (&tcx.sess.io.input, name) {
        if let Some(path) = real.local_path() {
            if MODULE_TEST_CACHE.with(|cache| {
                cache
                    .borrow_mut()
                    .entry(root.clone())
                    .or_insert_with(|| {
                        let filter = crate::hir_config::production_filter();
                        heur_core::cfg::TestContextIndex::from_root_with_filter(root, &filter)
                    })
                    .is_test(&heur_core::path_identity::normalize(
                        &if path.is_absolute() {
                            path.to_path_buf()
                        } else {
                            std::env::current_dir().unwrap_or_default().join(path)
                        }
                        .to_string_lossy(),
                    ))
            }) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn span_is_in_test_context(tcx: TyCtxt<'_>, span: rustc_span::Span) -> bool {
    let span = span.source_callsite();
    if file_is_in_test_context(
        tcx,
        &tcx.sess.source_map().lookup_source_file(span.lo()).name,
    ) {
        return true;
    }
    let source_map = tcx.sess.source_map();
    let lo = source_map.lookup_char_pos(span.lo());
    let hi = source_map.lookup_char_pos(span.hi());
    if lo.file.start_pos != hi.file.start_pos {
        return false;
    }
    let Some(src) = lo.file.src.as_ref() else {
        return false;
    };
    let start = (span.lo().0 - lo.file.start_pos.0) as usize;
    let end = (span.hi().0 - lo.file.start_pos.0) as usize;
    let key = (format!("{:?}", lo.file.name), src.len());
    TEST_CHUNK_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let chunks = cache.entry(key).or_insert_with(|| {
            let filter = crate::hir_config::production_filter();
            heur_core::metrics::semantic::taxonomy::extract_test_chunk_ranges_with_filter(
                src, &filter,
            )
        });
        chunks.covers_bytes(start, end)
    })
}

fn attrs_require_test(attrs: &[rustc_attr_ir::Attribute]) -> bool {
    // A cfg synthesized by cfg_attr is conditional, so it cannot establish
    // that this source is absent from production. rustc preserves both traces;
    // exclude only cfg entries whose source attribute lies within cfg_attr.
    let conditional =
        find_attr!(attrs, CfgAttrTrace(entries) => entries.as_slice()).unwrap_or_default();
    // A conditional #[test] marker does not prove absence from production
    // either. Explicit test attributes were already recognized in source.
    if conditional.is_empty() && find_attr!(attrs, RustcTestMarker(_)) {
        return true;
    }
    let filter = crate::hir_config::production_filter();
    find_attr!(attrs, CfgTrace(entries) if entries.iter().any(|(entry, span)| {
        crate::cfg_hir::cfg_entry_is_dev_only(&filter, entry)
            && !conditional.iter().any(|(_, outer)| outer.contains(*span))
    }))
}

#[cfg(test)]
fn cfg_entry_requires_test(entry: &CfgEntry) -> bool {
    crate::cfg_hir::cfg_entry_is_dev_only(&heur_core::cfg::ProductionFilter::default(), entry)
}

#[cfg(test)]
fn cfg_meta_requires_test(item: &MetaItemInner) -> bool {
    use heur_core::cfg::{predicate_requires_test, PredicateForm};

    let MetaItemInner::MetaItem(meta) = item else {
        return false;
    };
    let name = meta
        .path
        .segments
        .last()
        .map(|segment| segment.ident.as_str())
        .unwrap_or_default();
    match &meta.kind {
        MetaItemKind::Word => predicate_requires_test(name, PredicateForm::Word, false),
        MetaItemKind::NameValue(..) => {
            predicate_requires_test(name, PredicateForm::NameValue, false)
        }
        MetaItemKind::List(items) => predicate_requires_test(
            name,
            PredicateForm::List,
            items.iter().any(cfg_meta_requires_test),
        ),
    }
}

fn input_is_integration_test(input: &Input) -> bool {
    match input {
        Input::File(path) => {
            let manifest_dir = cargo_manifest_dir_from_env();
            path_is_integration_test_with_manifest(path, manifest_dir.as_deref())
        }
        Input::Str { .. } | Input::DocTestStr { .. } => false,
    }
}

fn cargo_manifest_dir_from_env() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("CARGO_MANIFEST_DIR") {
        let dir = PathBuf::from(dir);
        if !dir.as_os_str().is_empty() {
            return Some(dir);
        }
    }
    std::env::var_os("CARGO_MANIFEST_PATH")
        .and_then(|p| PathBuf::from(p).parent().map(Path::to_path_buf))
        .filter(|dir| !dir.as_os_str().is_empty())
}

fn path_is_integration_test_with_manifest(path: &Path, manifest_dir: Option<&Path>) -> bool {
    if let Some(manifest_dir) = manifest_dir {
        if let Some(rel) = relative_to_manifest_dir(path, manifest_dir) {
            return relative_path_is_integration_test(&rel)
                || manifest_declares_test_target(manifest_dir, &rel);
        }
    }
    path_is_integration_test(path)
}

fn relative_to_manifest_dir(path: &Path, manifest_dir: &Path) -> Option<PathBuf> {
    let norm_path = lexical_normalize_portable(path);
    let norm_manifest = lexical_normalize_portable(manifest_dir);
    if let Ok(rel) = norm_path.strip_prefix(&norm_manifest) {
        if !rel.as_os_str().is_empty() {
            return Some(rel.to_path_buf());
        }
    }
    if norm_path.is_relative() != norm_manifest.is_relative() {
        if let Some(rel) = relative_via_cwd(&norm_path, &norm_manifest) {
            return Some(rel);
        }
    }
    if norm_path.is_relative() {
        return relative_via_suffix_overlap(&norm_path, &norm_manifest);
    }
    None
}

fn anchor_to_cwd<'a>(p: &'a Path, norm_cwd: &Path) -> std::borrow::Cow<'a, Path> {
    if p.is_absolute() {
        std::borrow::Cow::Borrowed(p)
    } else {
        std::borrow::Cow::Owned(lexical_normalize_portable(&norm_cwd.join(p)))
    }
}

fn relative_via_cwd(norm_path: &Path, norm_manifest: &Path) -> Option<PathBuf> {
    let norm_cwd = lexical_normalize_portable(&std::env::current_dir().ok()?);
    let abs_path = anchor_to_cwd(norm_path, &norm_cwd);
    let abs_manifest = anchor_to_cwd(norm_manifest, &norm_cwd);
    let rel = abs_path.strip_prefix(abs_manifest.as_ref()).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    let valid = abs_manifest.as_ref() != norm_cwd.as_path()
        || rel_starts_with_standard_cargo_dir(rel)
        || abs_path.exists()
        || manifest_declares_test_target(&abs_manifest, rel);
    valid.then(|| rel.to_path_buf())
}

fn relative_via_suffix_overlap(norm_path: &Path, norm_manifest: &Path) -> Option<PathBuf> {
    let mut prefix = norm_path.parent();
    while let Some(dir) = prefix {
        if let Some(rel) = matched_overlap_rel(norm_path, norm_manifest, dir) {
            return Some(rel);
        }
        prefix = dir.parent();
    }
    if rel_starts_with_standard_cargo_dir(norm_path)
        || manifest_declares_test_target(norm_manifest, norm_path)
        || norm_manifest.join(norm_path).exists()
    {
        return Some(norm_path.to_path_buf());
    }
    None
}

fn matched_overlap_rel(norm_path: &Path, norm_manifest: &Path, dir: &Path) -> Option<PathBuf> {
    if dir.as_os_str().is_empty() || !norm_manifest.ends_with(dir) {
        return None;
    }
    let rel = norm_path.strip_prefix(dir).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    let valid = rel_starts_with_standard_cargo_dir(rel)
        || manifest_declares_test_target(norm_manifest, rel)
        || norm_manifest.join(rel).exists()
        || !rel_starts_with_standard_cargo_dir(norm_path);
    valid.then(|| rel.to_path_buf())
}

fn rel_starts_with_standard_cargo_dir(rel: &Path) -> bool {
    rel.components().next().is_some_and(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some("src" | "tests" | "benches" | "examples")
        )
    })
}

fn relative_path_is_integration_test(rel: &Path) -> bool {
    let Some(parent) = rel.parent() else {
        return false;
    };
    let mut components = parent.components();
    matches!(components.next(), Some(Component::Normal(first)) if first == "tests")
}

fn manifest_declares_test_target(manifest_dir: &Path, rel: &Path) -> bool {
    let manifest_path = manifest_dir.join("Cargo.toml");
    let Ok(text) = std::fs::read_to_string(manifest_path) else {
        return false;
    };
    let Ok(manifest) = toml::from_str::<toml::Value>(&text) else {
        return false;
    };
    manifest
        .get("test")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|target| target.get("path"))
        .filter_map(toml::Value::as_str)
        .any(|target_path| lexical_normalize_portable(Path::new(target_path)) == rel)
}

fn path_is_integration_test(path: &Path) -> bool {
    let norm = lexical_normalize_portable(path);
    let Some(parent) = norm.parent() else {
        return false;
    };
    let is_main_rs = norm.file_name().and_then(|n| n.to_str()) == Some("main.rs");
    let normal_parts: Vec<&str> = parent
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => p.to_str(),
            _ => None,
        })
        .collect();
    for (idx, &name) in normal_parts.iter().enumerate().rev() {
        if is_non_test_target_dir(name) {
            // A multi-file integration test named `src`, `benches`, or `examples`
            // (`tests/src/main.rs`) has `tests` as its immediate parent and `main.rs`
            // as its crate root, whereas `<pkg>/src/main.rs` under a `/tmp/tests/<pkg>`
            // checkout has `<pkg>` between `tests` and `src`.
            let is_multifile_test_subdir = idx + 1 == normal_parts.len()
                && is_main_rs
                && idx > 0
                && normal_parts[idx - 1] == "tests"
                && (idx < 2 || !is_non_test_target_dir(normal_parts[idx - 2]));
            return is_multifile_test_subdir;
        }
        if name == "tests" {
            let immediate_parent_is_non_test =
                idx > 0 && is_non_test_target_dir(normal_parts[idx - 1]);
            return !immediate_parent_is_non_test;
        }
    }
    false
}

fn is_non_test_target_dir(name: &str) -> bool {
    matches!(name, "src" | "benches" | "examples")
}

fn lexical_normalize_portable(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.contains('\\') {
        let portable = raw.replace('\\', "/");
        heur_core::path_identity::lexical_normalize(Path::new(&portable))
    } else {
        heur_core::path_identity::lexical_normalize(path)
    }
}

/// Return true when `impl_item_def_id` is the body of a `Drop::drop` method.
///
/// Resolves via the associated-item table rather than `impl_of_assoc` +
/// `impl_trait_ref`: if the assoc item has a `trait_item_def_id`, it is
/// implementing a trait method; the trait itself is that item's parent.
pub fn is_drop_impl_method<'tcx>(cx: &LateContext<'tcx>, impl_item_def_id: LocalDefId) -> bool {
    let tcx = cx.tcx;
    // `tcx.associated_item` panics on anything that is not a trait/impl item.
    // `check_fn` fires for free fns and closures too, so gate on HIR node
    // kind first.
    if !matches!(
        tcx.hir_node_by_def_id(impl_item_def_id),
        rustc_hir::Node::ImplItem(_) | rustc_hir::Node::TraitItem(_)
    ) {
        return false;
    }
    let assoc = tcx.associated_item(impl_item_def_id.to_def_id());
    let Some(trait_item_def_id) = assoc.trait_item_def_id() else {
        return false;
    };
    let trait_def_id = tcx.parent(trait_item_def_id);
    Some(trait_def_id) == tcx.lang_items().drop_trait()
}

/// Classify the visibility of a fn / method owner. Used by the enclosing
/// owner resolver to weight lints against public API surface.
///
/// Current rustc exposes per-item `tcx.visibility(def_id)` which returns a
/// `ty::Visibility<DefId>` — `Public`, `Restricted(def_id)`, or module-
/// private. We collapse the `Restricted` case into `PubCrate` when the
/// restriction is the crate root, and `Private` otherwise.
pub fn enclosing_fn_visibility<'tcx>(cx: &LateContext<'tcx>, def_id: LocalDefId) -> VisibilityKind {
    use rustc_middle::ty::Visibility;
    // `tcx.visibility` is only meaningful for items / impl-items / trait-items.
    // Closures, anonymous consts, etc. don't have a direct visibility — return
    // Unknown so callers can fall back to their owner's visibility.
    if !matches!(
        cx.tcx.hir_node_by_def_id(def_id),
        Node::Item(_) | Node::ImplItem(_) | Node::TraitItem(_)
    ) {
        return VisibilityKind::Unknown;
    }
    match cx.tcx.visibility(def_id.to_def_id()) {
        Visibility::Public => VisibilityKind::Public,
        Visibility::Restricted(restricted_to) => {
            if restricted_to.is_crate_root() {
                VisibilityKind::PubCrate
            } else {
                VisibilityKind::Private
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        cfg_meta_requires_test, is_test_module_name, path_is_integration_test,
        path_is_integration_test_with_manifest,
    };
    use rustc_parse::lexer::StripTokens;
    use rustc_session::parse::ParseSess;
    use rustc_span::{symbol::sym, FileName};
    use std::path::Path;

    // Synthetic compile-time witness: this repository has no production
    // cfg_attr site. Keep the exact Rust attribute form used by the tier
    // fixture present as a real item, so a helper-only parse cannot conceal
    // an invalid attribute/predicate combination.
    #[cfg_attr(test, allow(dead_code))]
    static mut CFG_ATTR_IS_NOT_A_TEST_GATE: u32 = 0;

    fn both_cfg_tiers_require_test(attribute: &str) -> (bool, bool) {
        let src = format!("{attribute}\nstatic mut PROBE: u32 = 0;\n");

        // Source-text tier: parse the complete attributed item and ask whether
        // the static's line is covered by a test-only chunk.
        let source_requires_test =
            heur_core::metrics::semantic::taxonomy::extract_test_chunk_ranges(&src)
                .covers_function(2, 2);

        // Structural tier: independently parse the same source through rustc's
        // AST parser, then reduce the cfg payload with the shared policy.
        let psess = ParseSess::new();
        let mut parser =
            rustc_parse::unwrap_or_emit_fatal(rustc_parse::new_parser_from_source_str(
                &psess,
                FileName::Custom("cfg-tier-probe.rs".into()),
                src,
                StripTokens::Nothing,
            ));
        let krate = match parser.parse_crate_mod() {
            Ok(krate) => krate,
            Err(diag) => {
                diag.cancel();
                panic!("valid cfg tier probe did not parse");
            }
        };
        let attr = &krate.items[0].attrs[0];
        let structural_requires_test = attr.has_name(sym::cfg)
            && attr
                .meta_item_list()
                .is_some_and(|items| items.iter().any(cfg_meta_requires_test));

        (source_requires_test, structural_requires_test)
    }

    #[test]
    fn parsed_cfg_trace_requires_test_conservatively() {
        use rustc_attr_ir::CfgEntry;
        use rustc_span::DUMMY_SP;

        rustc_span::create_default_session_globals_then(|| {
            let test = CfgEntry::NameValue {
                name: sym::test,
                value: None,
                span: DUMMY_SP,
            };
            let feature = CfgEntry::NameValue {
                name: sym::feature,
                value: Some(sym::test),
                span: DUMMY_SP,
            };
            let all = CfgEntry::All(vec![feature.clone(), test.clone()].into(), DUMMY_SP);
            let any = CfgEntry::Any(vec![feature.clone(), test.clone()].into(), DUMMY_SP);
            let not = CfgEntry::Not(Box::new(test.clone()), DUMMY_SP);
            for (entry, expected) in [
                (test, true),
                (feature, false),
                (all, true),
                (any, false),
                (not, false),
                (CfgEntry::Bool(true, DUMMY_SP), false),
                (CfgEntry::Version(None, DUMMY_SP), false),
            ] {
                assert_eq!(
                    super::cfg_entry_requires_test(&entry),
                    expected,
                    "{entry:?}"
                );
            }
        });
    }

    #[test]
    fn conservative_cfg_reduction_is_shared_by_both_tiers() {
        rustc_span::create_default_session_globals_then(|| {
            for (attribute, expected) in [
                ("#[cfg(test)]", true),
                ("#[cfg(all(test, feature = \"extra\"))]", true),
                ("#[cfg_attr(test, allow(dead_code))]", false),
                ("#[cfg(not(test))]", false),
                ("#[cfg(any(test, feature = \"extra\"))]", false),
                ("#[cfg(feature = \"test\")]", false),
            ] {
                let (source, structural) = both_cfg_tiers_require_test(attribute);
                assert_eq!(source, expected, "source tier disagreed for {attribute}");
                assert_eq!(
                    structural, expected,
                    "structural tier disagreed for {attribute}"
                );
                assert_eq!(source, structural, "tiers diverged for {attribute}");
            }
        });
    }

    #[test]
    fn test_module_names_are_boundary_aware() {
        for name in [
            "test",
            "tests",
            "outline_tests",
            "snapshot_tests",
            "participant_patch_tests",
        ] {
            assert!(is_test_module_name(name), "{name} should be test context");
        }
        for name in [
            "testing_infrastructure",
            "contest",
            "test_support",
            "latest",
        ] {
            assert!(!is_test_module_name(name), "{name} is production context");
        }
    }

    #[test]
    fn integration_test_paths_require_tests_as_the_parent_directory() {
        for (path, expected) in [
            ("tests/api.rs", true),
            ("project/tests/api.rs", true),
            ("tests/it/main.rs", true),
            ("tests/src/main.rs", true),
            ("project/tests/src/main.rs", true),
            ("project/tests/it/main.rs", true),
            ("project/tests/it/sub/main.rs", true),
            ("/workspace/dev/src/my_pkg/tests/it/main.rs", true),
            ("crates/src/member_cli/tests/it/main.rs", true),
            ("src/lib.rs", false),
            ("src/main.rs", false),
            ("src/tests.rs", false),
            ("src/tests/mod.rs", false),
            ("project/src/tests.rs", false),
            ("project/src/tests/main.rs", false),
            ("/tmp/tests/my_pkg/src/lib.rs", false),
            ("/tmp/tests/my_pkg/src/main.rs", false),
            ("benches/tests/main.rs", false),
            ("examples/tests/main.rs", false),
            ("contest/api.rs", false),
            ("project/contest/api.rs", false),
        ] {
            assert_eq!(
                path_is_integration_test(Path::new(path)),
                expected,
                "unexpected integration-test classification for {path}"
            );
        }
    }

    #[test]
    fn integration_test_paths_respect_manifest_dir_and_explicit_test_targets() {
        let manifest_dir = Path::new("/tmp/tests/my_pkg");
        assert!(!path_is_integration_test_with_manifest(
            Path::new("/tmp/tests/my_pkg/src/lib.rs"),
            Some(manifest_dir),
        ));
        assert!(!path_is_integration_test_with_manifest(
            Path::new("/tmp/tests/my_pkg/custom_lib.rs"),
            Some(manifest_dir),
        ));
        assert!(!path_is_integration_test_with_manifest(
            Path::new("/tmp/tests/my_pkg/src/tests/mod.rs"),
            Some(manifest_dir),
        ));
        assert!(path_is_integration_test_with_manifest(
            Path::new("/tmp/tests/my_pkg/tests/api.rs"),
            Some(manifest_dir),
        ));
        assert!(path_is_integration_test_with_manifest(
            Path::new("/tmp/tests/my_pkg/tests/it/main.rs"),
            Some(manifest_dir),
        ));
        assert!(path_is_integration_test_with_manifest(
            Path::new("/tmp/tests/my_pkg/tests/src/main.rs"),
            Some(manifest_dir),
        ));

        // Workspace-relative rustc input paired with an absolute member CARGO_MANIFEST_DIR.
        assert!(path_is_integration_test_with_manifest(
            Path::new("crates/member-cli/tests/it/main.rs"),
            Some(Path::new("/abs/workspace/crates/member-cli")),
        ));
        assert!(path_is_integration_test_with_manifest(
            Path::new(r"crates\member-cli\tests\it\main.rs"),
            Some(Path::new(r"C:\workspace\crates\member-cli")),
        ));
        assert!(path_is_integration_test_with_manifest(
            Path::new("crates/src/member-cli/tests/it/main.rs"),
            Some(Path::new("/abs/workspace/crates/src/member-cli")),
        ));
        assert!(!path_is_integration_test_with_manifest(
            Path::new("crates/member-cli/src/lib.rs"),
            Some(Path::new("/tmp/tests/workspace/crates/member-cli")),
        ));
        assert!(!path_is_integration_test_with_manifest(
            Path::new("crates/tests/member-cli/custom_lib.rs"),
            Some(Path::new("/abs/workspace/crates/tests/member-cli")),
        ));

        let temp = tempfile::tempdir().expect("create tempdir");
        let member_dir = temp.path().join("crates/demo");
        std::fs::create_dir_all(&member_dir).expect("create member dir");
        let manifest_toml = r#"
[package]
name = "demo"
version = "0.1.0"
edition = "2021"

[[test]]
name = "custom_suite"
path = "custom_tests/suite.rs"
"#;
        std::fs::write(temp.path().join("Cargo.toml"), manifest_toml).expect("write Cargo.toml");
        std::fs::write(member_dir.join("Cargo.toml"), manifest_toml)
            .expect("write member Cargo.toml");

        assert!(path_is_integration_test_with_manifest(
            &temp.path().join("custom_tests/suite.rs"),
            Some(temp.path()),
        ));
        assert!(path_is_integration_test_with_manifest(
            Path::new("custom_tests/suite.rs"),
            Some(temp.path()),
        ));
        assert!(path_is_integration_test_with_manifest(
            Path::new("crates/demo/custom_tests/suite.rs"),
            Some(&member_dir),
        ));
        assert!(!path_is_integration_test_with_manifest(
            &temp.path().join("custom_tests/not_a_test.rs"),
            Some(temp.path()),
        ));
    }
}
