use super::ProductionFilter;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredicateForm {
    Word,
    NameValue,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MaskScope {
    TestAndDevFeatures,
    DevFeaturesOnly,
}

/// Three-valued evaluation of a `#[cfg(...)]` predicate under production builds,
/// where `test` is always false, every configured `dev_only_feature` is always
/// false, and all other predicates (`unix`, `windows`, other features, etc.)
/// may be true or false.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProdEval {
    AlwaysFalse,
    AlwaysTrue,
    Maybe,
}

impl ProdEval {
    fn all(items: impl IntoIterator<Item = Self>) -> Self {
        let mut all_true = true;
        for item in items {
            match item {
                Self::AlwaysFalse => return Self::AlwaysFalse,
                Self::AlwaysTrue => {}
                Self::Maybe => all_true = false,
            }
        }
        if all_true {
            Self::AlwaysTrue
        } else {
            Self::Maybe
        }
    }

    fn any(items: impl IntoIterator<Item = Self>) -> Self {
        let mut saw_any = false;
        let mut all_false = true;
        for item in items {
            saw_any = true;
            match item {
                Self::AlwaysTrue => return Self::AlwaysTrue,
                Self::AlwaysFalse => {}
                Self::Maybe => all_false = false,
            }
        }
        if saw_any && all_false {
            Self::AlwaysFalse
        } else {
            Self::Maybe
        }
    }
}

pub(super) fn eval_meta(
    dev_only_features: &BTreeSet<String>,
    meta: &syn::Meta,
    scope: MaskScope,
) -> ProdEval {
    use syn::parse::Parser;
    let Some(ident) = meta.path().get_ident() else {
        return ProdEval::Maybe;
    };
    let name = ident.to_string();
    match meta {
        syn::Meta::Path(_) => {
            if matches!(scope, MaskScope::TestAndDevFeatures) && name == "test" {
                ProdEval::AlwaysFalse
            } else {
                ProdEval::Maybe
            }
        }
        syn::Meta::NameValue(nv) => {
            if name == "feature" {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                {
                    if dev_only_features.contains(&s.value()) {
                        return ProdEval::AlwaysFalse;
                    }
                }
            }
            ProdEval::Maybe
        }
        syn::Meta::List(list) => {
            let Ok(children) =
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated
                    .parse2(list.tokens.clone())
            else {
                return ProdEval::Maybe;
            };
            match name.as_str() {
                "all" => ProdEval::all(
                    children
                        .iter()
                        .map(|c| eval_meta(dev_only_features, c, scope)),
                ),
                "any" => ProdEval::any(
                    children
                        .iter()
                        .map(|c| eval_meta(dev_only_features, c, scope)),
                ),
                // Conservatively retain `not(...)` as production-capable
                // (preserves `#[cfg(not(test))]` and `#[cfg(not(not(test)))]`).
                "not" => ProdEval::Maybe,
                _ => ProdEval::Maybe,
            }
        }
    }
}

/// A bare `test` predicate requires test mode. An `all(...)` predicate does
/// when at least one conjunct recursively requires it. Every other form is
/// conservatively retained as production-capable.
pub fn predicate_requires_test(name: &str, form: PredicateForm, child_requires_test: bool) -> bool {
    match form {
        PredicateForm::Word => name == "test",
        PredicateForm::List => name == "all" && child_requires_test,
        PredicateForm::NameValue => false,
    }
}

pub fn is_test_attribute(attr: &syn::Attribute) -> bool {
    attr.path().segments.last().is_some_and(|segment| {
        matches!(
            segment.ident.to_string().as_str(),
            "test" | "rstest" | "test_case" | "quickcheck"
        )
    })
}

/// `cfg_attr` changes attributes; it never gates its subject itself.
pub fn attribute_requires_test(attr: &syn::Attribute) -> bool {
    ProductionFilter::default().cfg_attr_is_dev_only(attr)
}
