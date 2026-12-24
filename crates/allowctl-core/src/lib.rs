pub mod discovery;
pub mod error;
pub mod fsutil;
pub mod id;
pub mod jsonc;
pub mod models;
pub mod others;
pub mod redact;
pub mod state;

pub use error::{Error, Result};

use std::collections::BTreeMap;

use models::{AgentId, PermissionRule, RiskChange, ScanDiff, ScanReport};

/// Compare the agents both scans covered. An agent that only one scan covered was
/// not looked at in the other, which says nothing about its permissions.
pub fn diff_scans(from: &ScanReport, to: &ScanReport) -> ScanDiff {
    let covers =
        |report: &ScanReport, agent: AgentId| report.agents.iter().any(|scan| scan.agent == agent);
    let (compared, not_compared): (Vec<AgentId>, Vec<AgentId>) = AgentId::ALL
        .into_iter()
        .filter(|agent| covers(from, *agent) || covers(to, *agent))
        .partition(|agent| covers(from, *agent) && covers(to, *agent));

    let from_grants: BTreeMap<&str, &PermissionRule> = from
        .grants()
        .filter(|rule| compared.contains(&rule.agent))
        .map(|rule| (rule.id.as_str(), rule))
        .collect();
    let to_grants: BTreeMap<&str, &PermissionRule> = to
        .grants()
        .filter(|rule| compared.contains(&rule.agent))
        .map(|rule| (rule.id.as_str(), rule))
        .collect();

    let mut added = Vec::new();
    for (id, rule) in &to_grants {
        if !from_grants.contains_key(id) {
            added.push((*rule).clone());
        }
    }

    let mut removed = Vec::new();
    for (id, rule) in &from_grants {
        if !to_grants.contains_key(id) {
            removed.push((*rule).clone());
        }
    }

    let mut changed_risk = Vec::new();
    for (id, before) in &from_grants {
        if let Some(after) = to_grants.get(id) {
            if before.risk.level != after.risk.level {
                changed_risk.push(RiskChange {
                    id: (*id).to_string(),
                    display: after.display.clone(),
                    before: before.risk.level,
                    after: after.risk.level,
                });
            }
        }
    }

    added.sort_by(|a, b| a.id.cmp(&b.id));
    removed.sort_by(|a, b| a.id.cmp(&b.id));
    changed_risk.sort_by(|a, b| a.id.cmp(&b.id));

    ScanDiff {
        from: from.id.clone(),
        to: to.id.clone(),
        added,
        removed,
        changed_risk,
        compared,
        not_compared,
    }
}
