//! Pure lowering into the existing V2 candidate format, never a commit or ticket.
use super::G4Error;
use savana_continuation_core::planning::CompiledPlan;
use savana_kernel_protocol::v2::{
    encode_planner_plan_v2, ActionTemplateIdV2, ArgumentNameV2, Digest32V2, PlannerEnvelopeV2,
    PlannerPlanV2, PlannerSlotRefV2, PlannerStepV2, ToolClassIdV2, UnixMillisV2,
};
use std::collections::{BTreeMap, BTreeSet};

/// Host-private lowering without fabricating public tool handles. The caller
/// must obtain these pairs from its live role-filtered descriptor registry and
/// still resolve the exact descriptor at G4. This function issues no authority.
pub fn lower_fused_plan_with_tools_v04(
    compiled: &CompiledPlan,
    expected_policy: Digest32V2,
    envelope: &PlannerEnvelopeV2,
    slot_bindings: &[([u8; 16], PlannerSlotRefV2)],
    active_tools: &[(ToolClassIdV2, ActionTemplateIdV2)],
    now: UnixMillisV2,
) -> Result<PlannerPlanV2, G4Error> {
    let limits = envelope.effective_limits();
    if compiled.policy() != *expected_policy.as_bytes()
        || now.get() >= envelope.expires_at().get()
        || compiled.operations().len() > usize::from(limits.maximum_steps())
        || slot_bindings.len() > 256
        || active_tools.len() > 4096
    {
        return Err(G4Error::StateConflict);
    }
    let mut slots = BTreeMap::new();
    let mut actual_slots = BTreeSet::new();
    for (local, actual) in slot_bindings {
        if *local == [0; 16]
            || !envelope.slots().iter().any(|s| s.reference() == *actual)
            || slots.insert(*local, *actual).is_some()
            || !actual_slots.insert(*actual.as_bytes())
        {
            return Err(G4Error::StateConflict);
        }
    }
    let required_slots: BTreeSet<_> = compiled
        .operations()
        .iter()
        .flat_map(|o| o.bindings.iter().map(|b| b.slot))
        .collect();
    if slots.keys().copied().collect::<BTreeSet<_>>() != required_slots {
        return Err(G4Error::StateConflict);
    }
    let positions: BTreeMap<_, _> = compiled
        .operations()
        .iter()
        .enumerate()
        .map(|(i, o)| (o.id, (i + 1) as u16))
        .collect();
    let mut steps = Vec::new();
    for operation in compiled.operations() {
        let action = ActionTemplateIdV2::new(u32::from(operation.action_template));
        let class = ToolClassIdV2::new(u32::from(operation.tool_class));
        if !envelope.allowed_action_templates().contains(&action)
            || active_tools
                .iter()
                .filter(|(c, a)| *a == action && *c == class)
                .count()
                != 1
            || operation.after.len() > usize::from(limits.maximum_dependencies_per_step())
            || operation.bindings.len() > usize::from(limits.maximum_arguments_per_step())
        {
            return Err(G4Error::StateConflict);
        }
        let bindings = operation
            .bindings
            .iter()
            .map(|b| {
                Ok((
                    ArgumentNameV2::new(b.argument.clone()).map_err(|_| G4Error::StateConflict)?,
                    *slots.get(&b.slot).ok_or(G4Error::StateConflict)?,
                ))
            })
            .collect::<Result<Vec<_>, G4Error>>()?;
        let mut deps = operation
            .after
            .iter()
            .map(|id| positions.get(id).copied().ok_or(G4Error::StateConflict))
            .collect::<Result<Vec<_>, _>>()?;
        deps.sort_unstable();
        steps.push(
            PlannerStepV2::new(positions[&operation.id], action, class, bindings, deps)
                .map_err(|_| G4Error::StateConflict)?,
        );
    }
    let plan =
        PlannerPlanV2::new(envelope.envelope_nonce(), steps).map_err(|_| G4Error::StateConflict)?;
    if encode_planner_plan_v2(&plan)
        .map_err(|_| G4Error::StateConflict)?
        .len()
        > limits.maximum_encoded_plan_bytes() as usize
    {
        return Err(G4Error::StateConflict);
    }
    Ok(plan)
}
