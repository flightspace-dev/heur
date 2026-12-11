//! Wire projection of per-file raw lane values into `MetricLane` maps.

use super::{
    FileLaneRaw, OptionalLane, LANE_BOUNDARY_FRICTION, LANE_CHANGE_AMPLIFICATION,
    LANE_COMMENT_CONTRACT_RISK, LANE_COMPRESSION, LANE_CONTROL_FLOW, LANE_DURABILITY_RISK,
    LANE_ERROR_CONTRACT, LANE_FFI_SAFETY, LANE_INVARIANT_DENSITY, LANE_RUNTIME_RISK,
    LANE_STRUCTURAL,
};
use crate::metrics::triage::{LaneEvidence, MetricLane};
use std::collections::BTreeMap;

fn available_lane(
    raw: f64,
    percentile_global: Option<f64>,
    percentile_peer: Option<f64>,
    evidence: &[LaneEvidence],
) -> MetricLane {
    MetricLane {
        raw: Some(raw),
        percentile_global,
        percentile_peer,
        available: true,
        evidence: evidence.to_vec(),
    }
}

fn optional_lane(
    available: bool,
    raw: f64,
    percentile_global: Option<f64>,
    percentile_peer: Option<f64>,
    evidence: &[LaneEvidence],
) -> MetricLane {
    MetricLane {
        raw: available.then_some(raw),
        percentile_global: percentile_global.filter(|_| available),
        percentile_peer: percentile_peer.filter(|_| available),
        available,
        evidence: evidence.to_vec(),
    }
}

fn insert_always_lanes(
    out: &mut BTreeMap<String, MetricLane>,
    raw: &FileLaneRaw,
    pcts: &crate::metrics::triage::aggregate::FilePercentiles,
) {
    let entries: [(&str, f64, Option<f64>, Option<f64>, &[LaneEvidence]); 7] = [
        (
            LANE_STRUCTURAL,
            raw.structural_pressure,
            pcts.structural,
            None,
            &[],
        ),
        (
            LANE_CONTROL_FLOW,
            raw.control_flow_burden,
            pcts.control_flow,
            None,
            &raw.control_flow_evidence,
        ),
        (
            LANE_ERROR_CONTRACT,
            raw.error_contract_friction,
            pcts.error_contract,
            None,
            &raw.error_contract_evidence,
        ),
        (
            LANE_COMPRESSION,
            raw.compression_opportunity,
            pcts.compression,
            pcts.compression_peer,
            &raw.compression_evidence,
        ),
        (
            LANE_RUNTIME_RISK,
            raw.runtime_risk,
            pcts.runtime_risk,
            None,
            &raw.runtime_risk_evidence,
        ),
        (
            LANE_FFI_SAFETY,
            raw.ffi_safety,
            pcts.ffi_safety,
            None,
            &raw.ffi_safety_evidence,
        ),
        (
            LANE_DURABILITY_RISK,
            raw.durability_risk,
            pcts.durability_risk,
            None,
            &raw.durability_risk_evidence,
        ),
    ];
    for (name, val, pg, pp, ev) in entries {
        out.insert(name.to_string(), available_lane(val, pg, pp, ev));
    }
}

fn insert_optional_lanes(
    out: &mut BTreeMap<String, MetricLane>,
    raw: &FileLaneRaw,
    pcts: &crate::metrics::triage::aggregate::FilePercentiles,
) {
    let entries: [(
        &str,
        OptionalLane,
        f64,
        Option<f64>,
        Option<f64>,
        &[LaneEvidence],
    ); 4] = [
        (
            LANE_BOUNDARY_FRICTION,
            OptionalLane::Boundary,
            raw.boundary_friction,
            pcts.boundary_friction,
            pcts.boundary_peer,
            &raw.boundary_evidence,
        ),
        (
            LANE_INVARIANT_DENSITY,
            OptionalLane::Invariant,
            raw.invariant_density,
            pcts.invariant_density,
            None,
            &raw.invariant_evidence,
        ),
        (
            LANE_CHANGE_AMPLIFICATION,
            OptionalLane::ChangeAmplification,
            raw.change_amplification,
            pcts.change_amplification,
            None,
            &raw.change_amplification_evidence,
        ),
        (
            LANE_COMMENT_CONTRACT_RISK,
            OptionalLane::Comment,
            raw.comment_contract_risk,
            pcts.comment_contract_risk,
            None,
            &raw.comment_contract_evidence,
        ),
    ];
    for (name, opt, val, pg, pp, ev) in entries {
        let avail = raw.available_lanes.contains(opt);
        out.insert(name.to_string(), optional_lane(avail, val, pg, pp, ev));
    }
}

/// Project the per-lane raw value bundle for one file into the wire
/// `MetricLane` shape, including the unavailable lanes the score
/// aggregator must renormalise around.
pub fn project_lanes_for_file(
    raw: &FileLaneRaw,
    pcts: &crate::metrics::triage::aggregate::FilePercentiles,
) -> BTreeMap<String, MetricLane> {
    let mut out = BTreeMap::new();
    insert_always_lanes(&mut out, raw, pcts);
    insert_optional_lanes(&mut out, raw, pcts);
    out
}
