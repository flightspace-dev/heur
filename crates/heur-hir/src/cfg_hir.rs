//! `rustc_attr_ir::CfgEntry` bridge split out of `heur_core::cfg` so `heur-core`
//! remains 100% stable Rust.

use heur_core::cfg::ProductionFilter;
use rustc_attr_ir::CfgEntry;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProdEval {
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

/// Evaluate a rustc HIR/AST [`CfgEntry`] with conservative production
/// satisfiability semantics matching [`ProductionFilter`].
pub fn cfg_entry_is_dev_only(filter: &ProductionFilter, entry: &CfgEntry) -> bool {
    eval_cfg_entry(filter.dev_only_features(), entry) == ProdEval::AlwaysFalse
}

fn eval_cfg_entry(dev_only_features: &BTreeSet<String>, entry: &CfgEntry) -> ProdEval {
    match entry {
        CfgEntry::NameValue { name, value, .. } => {
            let name = name.as_str();
            if value.is_none() {
                if name == "test" {
                    ProdEval::AlwaysFalse
                } else {
                    ProdEval::Maybe
                }
            } else if name == "feature"
                && value.is_some_and(|v| dev_only_features.contains(v.as_str()))
            {
                ProdEval::AlwaysFalse
            } else {
                ProdEval::Maybe
            }
        }
        CfgEntry::All(entries, _) => {
            ProdEval::all(entries.iter().map(|e| eval_cfg_entry(dev_only_features, e)))
        }
        CfgEntry::Any(entries, _) => {
            ProdEval::any(entries.iter().map(|e| eval_cfg_entry(dev_only_features, e)))
        }
        CfgEntry::Not(..) | CfgEntry::Bool(..) | CfgEntry::Version(..) => ProdEval::Maybe,
    }
}
