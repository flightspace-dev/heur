//! 100% canonical [`PolicySnapshot`] and set-inclusion [`PolicyDiff`] partial order
//! (`[[HE1109]]` Part I §4.4 & Part II §3).
//!
//! Every single field of `.heur/policy.toml` is canonicalized into [`PolicySnapshot`]
//! with zero ungated carve-outs. Comparing a baseline snapshot against a current
//! snapshot classifies the transition as:
//! - [`PolicyDiff::Unchanged`] — canonical snapshots are identical.
//! - [`PolicyDiff::Tightened`] — one or more strengthenings and zero relaxations.
//! - [`PolicyDiff::Relaxed`] — at least one relaxation (even when paired with
//!   tightenings in other fields).

use super::policy::{PolicyConfig, SuppressionGateMode};
use crate::catalog::{DetectorCatalog, Tier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Canonicalized `[tiers]` section stored inside [`PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalTierStages {
    pub fast: BTreeSet<Tier>,
    pub full: BTreeSet<Tier>,
}

/// Canonicalized `[gate]` section stored inside [`PolicySnapshot`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalGatePolicy {
    pub fail_on_new_denies: bool,
    pub fail_on_new_hazards: bool,
    pub fail_on_new_anti_gaming: bool,
    pub fail_on_expired_exemptions: bool,
    pub suppression_gate: SuppressionGateMode,
    pub coverage_floor: f64,
}

/// Canonicalized `[clippy_ingest]` section stored inside [`PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalClippyIngest {
    pub use_defaults: bool,
    pub lints: BTreeSet<String>,
}

/// Canonicalized `[exclusions]` section stored inside [`PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalExclusions {
    pub dev_only_features: BTreeSet<String>,
    pub justification_comment_markers: BTreeSet<String>,
}

/// Canonicalized `[trigger_lists]` section stored inside [`PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalTriggerLists {
    pub durability_hints: BTreeSet<String>,
    pub blocking_callees: BTreeSet<String>,
    pub unbounded_channel_paths: BTreeSet<String>,
    pub application_libraries: BTreeSet<String>,
}

/// 100% canonicalized snapshot of `.heur/policy.toml` persisted in `.heur/baseline.json`.
///
/// Every policy field is represented with deterministic ordering (`BTreeSet`s) and
/// zero ungated carve-outs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySnapshot {
    pub schema_version: u32,
    pub tiers: CanonicalTierStages,
    pub gate: CanonicalGatePolicy,
    pub clippy_ingest: CanonicalClippyIngest,
    pub exclusions: CanonicalExclusions,
    pub trigger_lists: CanonicalTriggerLists,
}

/// Single policy relaxation detected between a baseline and current [`PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicyRelaxation {
    SchemaVersionChanged {
        baseline: u32,
        current: u32,
    },
    TierRemoved {
        stage: String,
        tier: Tier,
    },
    GateSwitchDisabled {
        field: String,
    },
    SuppressionGateWeakened {
        baseline: SuppressionGateMode,
        current: SuppressionGateMode,
    },
    CoverageFloorLowered {
        baseline: f64,
        current: f64,
    },
    ClippyDefaultsDisabled,
    ClippyLintRemoved {
        lint: String,
    },
    ExclusionAdded {
        field: String,
        entry: String,
    },
    TriggerEntryRemoved {
        field: String,
        entry: String,
    },
}

impl fmt::Display for PolicyRelaxation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SchemaVersionChanged { baseline, current } => write!(
                f,
                "policy schema_version changed from {baseline} to {current}"
            ),
            Self::TierRemoved { stage, tier } => {
                write!(f, "removed tier `{tier}` from `tiers.{stage}`")
            }
            Self::GateSwitchDisabled { field } => {
                write!(f, "disabled gate switch `gate.{field}` (true -> false)")
            }
            Self::SuppressionGateWeakened { baseline, current } => write!(
                f,
                "weakened `gate.suppression_gate` ({baseline} -> {current})"
            ),
            Self::CoverageFloorLowered { baseline, current } => {
                write!(f, "lowered `gate.coverage_floor` ({baseline} -> {current})")
            }
            Self::ClippyDefaultsDisabled => {
                write!(f, "disabled `clippy_ingest.use_defaults` (true -> false)")
            }
            Self::ClippyLintRemoved { lint } => {
                write!(f, "removed lint `{lint}` from `clippy_ingest.lints`")
            }
            Self::ExclusionAdded { field, entry } => {
                write!(f, "added exclusion `{entry}` to `{field}`")
            }
            Self::TriggerEntryRemoved { field, entry } => {
                write!(f, "removed trigger entry `{entry}` from `{field}`")
            }
        }
    }
}

/// Single policy tightening detected between a baseline and current [`PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicyTightening {
    TierAdded {
        stage: String,
        tier: Tier,
    },
    GateSwitchEnabled {
        field: String,
    },
    SuppressionGateStrengthened {
        baseline: SuppressionGateMode,
        current: SuppressionGateMode,
    },
    CoverageFloorRaised {
        baseline: f64,
        current: f64,
    },
    ClippyDefaultsEnabled,
    ClippyLintAdded {
        lint: String,
    },
    ExclusionRemoved {
        field: String,
        entry: String,
    },
    TriggerEntryAdded {
        field: String,
        entry: String,
    },
}

impl fmt::Display for PolicyTightening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TierAdded { stage, tier } => {
                write!(f, "added tier `{tier}` to `tiers.{stage}`")
            }
            Self::GateSwitchEnabled { field } => {
                write!(f, "enabled gate switch `gate.{field}` (false -> true)")
            }
            Self::SuppressionGateStrengthened { baseline, current } => write!(
                f,
                "strengthened `gate.suppression_gate` ({baseline} -> {current})"
            ),
            Self::CoverageFloorRaised { baseline, current } => {
                write!(f, "raised `gate.coverage_floor` ({baseline} -> {current})")
            }
            Self::ClippyDefaultsEnabled => {
                write!(f, "enabled `clippy_ingest.use_defaults` (false -> true)")
            }
            Self::ClippyLintAdded { lint } => {
                write!(f, "added lint `{lint}` to `clippy_ingest.lints`")
            }
            Self::ExclusionRemoved { field, entry } => {
                write!(f, "removed exclusion `{entry}` from `{field}`")
            }
            Self::TriggerEntryAdded { field, entry } => {
                write!(f, "added trigger entry `{entry}` to `{field}`")
            }
        }
    }
}

/// Monotonic partial-order verdict comparing a baseline [`PolicySnapshot`] against
/// a current [`PolicySnapshot`].
///
/// Any mixed edit containing both tightenings and at least one relaxation evaluates
/// strictly as [`PolicyDiff::Relaxed`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", content = "changes", rename_all = "snake_case")]
pub enum PolicyDiff {
    Unchanged,
    Tightened(Vec<PolicyTightening>),
    Relaxed(Vec<PolicyRelaxation>),
}

impl PolicyDiff {
    /// Compare `baseline` against `current` under the monotonic policy partial order.
    pub fn compare(baseline: &PolicySnapshot, current: &PolicySnapshot) -> Self {
        baseline.diff(current)
    }

    pub const fn is_unchanged(&self) -> bool {
        matches!(self, Self::Unchanged)
    }

    pub const fn is_tightened(&self) -> bool {
        matches!(self, Self::Tightened(_))
    }

    pub const fn is_relaxed(&self) -> bool {
        matches!(self, Self::Relaxed(_))
    }

    pub fn relaxations(&self) -> &[PolicyRelaxation] {
        match self {
            Self::Relaxed(items) => items.as_slice(),
            Self::Unchanged | Self::Tightened(_) => &[],
        }
    }

    pub fn tightenings(&self) -> &[PolicyTightening] {
        match self {
            Self::Tightened(items) => items.as_slice(),
            Self::Unchanged | Self::Relaxed(_) => &[],
        }
    }
}

impl PolicySnapshot {
    /// Canonicalize a [`PolicyConfig`] into a deterministic [`PolicySnapshot`].
    pub fn from_policy(policy: &PolicyConfig) -> Self {
        let catalog = DetectorCatalog::global();
        let canonical_lints = policy
            .clippy_ingest
            .lints
            .iter()
            .map(|lint| {
                catalog
                    .validate_clippy_ingest_lint(lint)
                    .unwrap_or_else(|_| lint.trim().to_owned())
            })
            .collect();

        let coverage_floor = if policy.gate.coverage_floor == 0.0 {
            0.0
        } else {
            policy.gate.coverage_floor
        };

        Self {
            schema_version: policy.schema_version,
            tiers: CanonicalTierStages {
                fast: policy.tiers.fast.iter().copied().collect(),
                full: policy.tiers.full.iter().copied().collect(),
            },
            gate: CanonicalGatePolicy {
                fail_on_new_denies: policy.gate.fail_on_new_denies,
                fail_on_new_hazards: policy.gate.fail_on_new_hazards,
                fail_on_new_anti_gaming: policy.gate.fail_on_new_anti_gaming,
                fail_on_expired_exemptions: policy.gate.fail_on_expired_exemptions,
                suppression_gate: policy.gate.suppression_gate,
                coverage_floor,
            },
            clippy_ingest: CanonicalClippyIngest {
                use_defaults: policy.clippy_ingest.use_defaults,
                lints: canonical_lints,
            },
            exclusions: CanonicalExclusions {
                dev_only_features: policy
                    .exclusions
                    .dev_only_features
                    .iter()
                    .cloned()
                    .collect(),
                justification_comment_markers: policy
                    .exclusions
                    .justification_comment_markers
                    .iter()
                    .cloned()
                    .collect(),
            },
            trigger_lists: CanonicalTriggerLists {
                durability_hints: if policy.trigger_lists.durability_hints.is_empty() {
                    crate::lint_contracts::DEFAULT_DURABILITY_HINTS
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect()
                } else {
                    policy
                        .trigger_lists
                        .durability_hints
                        .iter()
                        .cloned()
                        .collect()
                },
                blocking_callees: policy
                    .trigger_lists
                    .blocking_callees
                    .iter()
                    .cloned()
                    .collect(),
                unbounded_channel_paths: policy
                    .trigger_lists
                    .unbounded_channel_paths
                    .iter()
                    .cloned()
                    .collect(),
                application_libraries: policy
                    .trigger_lists
                    .application_libraries
                    .iter()
                    .cloned()
                    .collect(),
            },
        }
    }

    /// Compare `self` (the baseline snapshot) against `current` using 100%
    /// set-inclusion monotonic rules (`[[HE1109]]` Part II §3).
    ///
    /// Mixed edits (tightening at least one field while relaxing at least one field)
    /// always return [`PolicyDiff::Relaxed`].
    pub fn diff(&self, current: &Self) -> PolicyDiff {
        let mut relaxations = Vec::new();
        let mut tightenings = Vec::new();

        if self.schema_version != current.schema_version {
            relaxations.push(PolicyRelaxation::SchemaVersionChanged {
                baseline: self.schema_version,
                current: current.schema_version,
            });
        }

        // 1. [tiers]: removing any tier is a relaxation; adding is a tightening.
        diff_tier_stage(
            "fast",
            &self.tiers.fast,
            &current.tiers.fast,
            &mut relaxations,
            &mut tightenings,
        );
        diff_tier_stage(
            "full",
            &self.tiers.full,
            &current.tiers.full,
            &mut relaxations,
            &mut tightenings,
        );

        // 2. [gate]: disabling any fail_on_* boolean is a relaxation.
        diff_gate_switch(
            "fail_on_new_denies",
            self.gate.fail_on_new_denies,
            current.gate.fail_on_new_denies,
            &mut relaxations,
            &mut tightenings,
        );
        diff_gate_switch(
            "fail_on_new_hazards",
            self.gate.fail_on_new_hazards,
            current.gate.fail_on_new_hazards,
            &mut relaxations,
            &mut tightenings,
        );
        diff_gate_switch(
            "fail_on_new_anti_gaming",
            self.gate.fail_on_new_anti_gaming,
            current.gate.fail_on_new_anti_gaming,
            &mut relaxations,
            &mut tightenings,
        );
        diff_gate_switch(
            "fail_on_expired_exemptions",
            self.gate.fail_on_expired_exemptions,
            current.gate.fail_on_expired_exemptions,
            &mut relaxations,
            &mut tightenings,
        );

        // 3. [gate].suppression_gate: Off < HazardOnly < All.
        match current
            .gate
            .suppression_gate
            .cmp(&self.gate.suppression_gate)
        {
            std::cmp::Ordering::Less => {
                relaxations.push(PolicyRelaxation::SuppressionGateWeakened {
                    baseline: self.gate.suppression_gate,
                    current: current.gate.suppression_gate,
                });
            }
            std::cmp::Ordering::Greater => {
                tightenings.push(PolicyTightening::SuppressionGateStrengthened {
                    baseline: self.gate.suppression_gate,
                    current: current.gate.suppression_gate,
                });
            }
            std::cmp::Ordering::Equal => {}
        }

        // 4. [gate].coverage_floor: lowering (or non-finite) is a relaxation.
        let base_floor = self.gate.coverage_floor;
        let curr_floor = current.gate.coverage_floor;
        if !base_floor.is_finite() || !curr_floor.is_finite() || curr_floor < base_floor {
            relaxations.push(PolicyRelaxation::CoverageFloorLowered {
                baseline: base_floor,
                current: curr_floor,
            });
        } else if curr_floor > base_floor {
            tightenings.push(PolicyTightening::CoverageFloorRaised {
                baseline: base_floor,
                current: curr_floor,
            });
        }

        // 5. [clippy_ingest]: disabling use_defaults or removing a lint is a relaxation.
        match (
            self.clippy_ingest.use_defaults,
            current.clippy_ingest.use_defaults,
        ) {
            (true, false) => relaxations.push(PolicyRelaxation::ClippyDefaultsDisabled),
            (false, true) => tightenings.push(PolicyTightening::ClippyDefaultsEnabled),
            _ => {}
        }
        for removed in self
            .clippy_ingest
            .lints
            .difference(&current.clippy_ingest.lints)
        {
            relaxations.push(PolicyRelaxation::ClippyLintRemoved {
                lint: removed.clone(),
            });
        }
        for added in current
            .clippy_ingest
            .lints
            .difference(&self.clippy_ingest.lints)
        {
            tightenings.push(PolicyTightening::ClippyLintAdded {
                lint: added.clone(),
            });
        }

        // 6. [exclusions] & application_libraries: adding any entry is a relaxation.
        diff_exclusion_set(
            "exclusions.dev_only_features",
            &self.exclusions.dev_only_features,
            &current.exclusions.dev_only_features,
            &mut relaxations,
            &mut tightenings,
        );
        diff_exclusion_set(
            "exclusions.justification_comment_markers",
            &self.exclusions.justification_comment_markers,
            &current.exclusions.justification_comment_markers,
            &mut relaxations,
            &mut tightenings,
        );
        diff_exclusion_set(
            "trigger_lists.application_libraries",
            &self.trigger_lists.application_libraries,
            &current.trigger_lists.application_libraries,
            &mut relaxations,
            &mut tightenings,
        );

        // 7. [trigger_lists] (detectors): removing any entry is a relaxation.
        //    Expand empty `durability_hints` to `DEFAULT_DURABILITY_HINTS` defense-in-depth
        //    on both sides so even pre-fix or hand-edited snapshots with `[]` detect
        //    `[] -> ["zzz"]` as Relaxed.
        let baseline_durability = canonical_durability_hints(&self.trigger_lists.durability_hints);
        let current_durability =
            canonical_durability_hints(&current.trigger_lists.durability_hints);
        diff_trigger_set(
            "trigger_lists.durability_hints",
            &baseline_durability,
            &current_durability,
            &mut relaxations,
            &mut tightenings,
        );
        diff_trigger_set(
            "trigger_lists.blocking_callees",
            &self.trigger_lists.blocking_callees,
            &current.trigger_lists.blocking_callees,
            &mut relaxations,
            &mut tightenings,
        );
        diff_trigger_set(
            "trigger_lists.unbounded_channel_paths",
            &self.trigger_lists.unbounded_channel_paths,
            &current.trigger_lists.unbounded_channel_paths,
            &mut relaxations,
            &mut tightenings,
        );

        if !relaxations.is_empty() {
            PolicyDiff::Relaxed(relaxations)
        } else if !tightenings.is_empty() {
            PolicyDiff::Tightened(tightenings)
        } else {
            PolicyDiff::Unchanged
        }
    }
}

fn canonical_durability_hints(hints: &BTreeSet<String>) -> BTreeSet<String> {
    if hints.is_empty() {
        crate::lint_contracts::DEFAULT_DURABILITY_HINTS
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    } else {
        hints.clone()
    }
}

fn diff_tier_stage(
    stage: &str,
    baseline: &BTreeSet<Tier>,
    current: &BTreeSet<Tier>,
    relaxations: &mut Vec<PolicyRelaxation>,
    tightenings: &mut Vec<PolicyTightening>,
) {
    for &tier in baseline.difference(current) {
        relaxations.push(PolicyRelaxation::TierRemoved {
            stage: stage.to_owned(),
            tier,
        });
    }
    for &tier in current.difference(baseline) {
        tightenings.push(PolicyTightening::TierAdded {
            stage: stage.to_owned(),
            tier,
        });
    }
}

fn diff_gate_switch(
    field: &str,
    baseline: bool,
    current: bool,
    relaxations: &mut Vec<PolicyRelaxation>,
    tightenings: &mut Vec<PolicyTightening>,
) {
    match (baseline, current) {
        (true, false) => relaxations.push(PolicyRelaxation::GateSwitchDisabled {
            field: field.to_owned(),
        }),
        (false, true) => tightenings.push(PolicyTightening::GateSwitchEnabled {
            field: field.to_owned(),
        }),
        _ => {}
    }
}

fn diff_exclusion_set(
    field: &str,
    baseline: &BTreeSet<String>,
    current: &BTreeSet<String>,
    relaxations: &mut Vec<PolicyRelaxation>,
    tightenings: &mut Vec<PolicyTightening>,
) {
    for added in current.difference(baseline) {
        relaxations.push(PolicyRelaxation::ExclusionAdded {
            field: field.to_owned(),
            entry: added.clone(),
        });
    }
    for removed in baseline.difference(current) {
        tightenings.push(PolicyTightening::ExclusionRemoved {
            field: field.to_owned(),
            entry: removed.clone(),
        });
    }
}

fn diff_trigger_set(
    field: &str,
    baseline: &BTreeSet<String>,
    current: &BTreeSet<String>,
    relaxations: &mut Vec<PolicyRelaxation>,
    tightenings: &mut Vec<PolicyTightening>,
) {
    for removed in baseline.difference(current) {
        relaxations.push(PolicyRelaxation::TriggerEntryRemoved {
            field: field.to_owned(),
            entry: removed.clone(),
        });
    }
    for added in current.difference(baseline) {
        tightenings.push(PolicyTightening::TriggerEntryAdded {
            field: field.to_owned(),
            entry: added.clone(),
        });
    }
}
