//! Aerospace-inspired Multi-Agent Parallel Consensus Arbiter (`consensus.rs`).
//!
//! Aggregates blind-isolated proposals by `group_id`, enforces heterogeneous
//! `open_source` + `closed_source` model diversity, compares canonical `params_hash`,
//! and emits `Verified`, `Diverged` (-32005), or `QuorumFailed` (-32006).

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::{ConsensusMeta, ConsensusStatus, FerrunError, ModelFamily};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::policy::{compute_params_hash, ConsensusConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DivergenceEntry {
    pub agent_id: String,
    pub model_id: String,
    pub model_family: ModelFamily,
    pub tool: String,
    pub params_hash: String,
    pub args: Value,
    pub reason: String,
    #[serde(default)]
    pub abstained: bool,
}

#[derive(Debug, Clone)]
pub struct ConsensusProposal {
    pub task_id: String,
    pub meta: ConsensusMeta,
    pub tool: String,
    pub args: Value,
    pub reason: String,
    pub params_hash: String,
}

#[derive(Debug, Clone)]
pub enum ConsensusOutcome {
    PendingQuorum {
        received: usize,
        required: usize,
    },
    Verified {
        tool: String,
        args: Value,
        params_hash: String,
        proposals: Vec<ConsensusProposal>,
    },
    Diverged {
        divergence_diff: Vec<DivergenceEntry>,
        proposals: Vec<ConsensusProposal>,
    },
    QuorumFailed {
        reason: String,
    },
}

impl ConsensusOutcome {
    pub fn status(&self) -> ConsensusStatus {
        match self {
            Self::PendingQuorum { .. } => ConsensusStatus::PendingQuorum,
            Self::Verified { .. } => ConsensusStatus::Verified,
            Self::Diverged { .. } => ConsensusStatus::Diverged,
            Self::QuorumFailed { .. } => ConsensusStatus::QuorumFailed,
        }
    }
}

struct ConsensusGroup {
    created_at: Instant,
    quorum_size: usize,
    proposals: Vec<ConsensusProposal>,
}

/// Deterministic consensus arbiter owned by `ferrun-core`.
pub struct ConsensusArbiter {
    config: ConsensusConfig,
    groups: HashMap<String, ConsensusGroup>,
}

impl ConsensusArbiter {
    pub fn new(config: ConsensusConfig) -> Self {
        Self {
            config,
            groups: HashMap::new(),
        }
    }

    /// Submits an individual agent's blind proposal and evaluates the group state.
    pub fn submit(
        &mut self,
        task_id: String,
        meta: ConsensusMeta,
        tool: String,
        args: Value,
        reason: String,
    ) -> Result<ConsensusOutcome, FerrunError> {
        if self.config.blind_isolation && !meta.blind_isolated {
            return Err(FerrunError::ConsensusQuorumFailed(
                "proposal rejected: blind_isolated must be true".to_string(),
            ));
        }

        let required_quorum = usize::from(meta.quorum_size.max(self.config.quorum_size));
        if required_quorum > usize::from(self.config.max_agents) {
            return Err(FerrunError::ConsensusQuorumFailed(format!(
                "requested quorum_size {} exceeds max_agents {}",
                required_quorum, self.config.max_agents
            )));
        }

        let group_id = meta.group_id.clone();
        let timeout = Duration::from_secs(self.config.timeout_seconds);

        let group = self
            .groups
            .entry(group_id.clone())
            .or_insert_with(|| ConsensusGroup {
                created_at: Instant::now(),
                quorum_size: required_quorum,
                proposals: Vec::new(),
            });

        if group.created_at.elapsed() > timeout {
            self.groups.remove(&group_id);
            return Ok(ConsensusOutcome::QuorumFailed {
                reason: format!(
                    "consensus group '{group_id}' timed out after {}s",
                    self.config.timeout_seconds
                ),
            });
        }

        if group
            .proposals
            .iter()
            .any(|p| p.meta.agent_id == meta.agent_id)
        {
            return Err(FerrunError::ConsensusQuorumFailed(format!(
                "duplicate vote from agent_id '{}' in group '{group_id}'",
                meta.agent_id
            )));
        }

        let params_hash = compute_params_hash(&tool, &args);
        group.proposals.push(ConsensusProposal {
            task_id,
            meta,
            tool,
            args,
            reason,
            params_hash,
        });

        if group.proposals.len() < group.quorum_size {
            return Ok(ConsensusOutcome::PendingQuorum {
                received: group.proposals.len(),
                required: group.quorum_size,
            });
        }

        // Quorum reached: remove group and evaluate heterogeneity + agreement.
        let completed = self.groups.remove(&group_id).expect("group exists");
        Ok(self.evaluate_completed_group(completed.proposals))
    }

    /// Reaps any expired consensus groups and returns their group IDs.
    pub fn expire_timed_out(&mut self) -> Vec<String> {
        let timeout = Duration::from_secs(self.config.timeout_seconds);
        let expired: Vec<String> = self
            .groups
            .iter()
            .filter(|(_, g)| g.created_at.elapsed() > timeout)
            .map(|(k, _)| k.clone())
            .collect();
        for key in &expired {
            self.groups.remove(key);
        }
        expired
    }

    fn evaluate_completed_group(&self, proposals: Vec<ConsensusProposal>) -> ConsensusOutcome {
        if self.config.require_heterogeneous_families {
            let present: HashSet<ModelFamily> =
                proposals.iter().map(|p| p.meta.model_family).collect();
            for req in &self.config.required_families {
                if !present.contains(req) {
                    return ConsensusOutcome::QuorumFailed {
                        reason: format!(
                            "heterogeneous model diversity not satisfied: missing {req:?}"
                        ),
                    };
                }
            }
        }

        let first = &proposals[0];
        let all_match = proposals
            .iter()
            .all(|p| p.tool == first.tool && p.params_hash == first.params_hash);

        if all_match {
            ConsensusOutcome::Verified {
                tool: first.tool.clone(),
                args: first.args.clone(),
                params_hash: first.params_hash.clone(),
                proposals,
            }
        } else {
            let divergence_diff = proposals
                .iter()
                .map(|p| DivergenceEntry {
                    agent_id: p.meta.agent_id.clone(),
                    model_id: p.meta.model_id.clone(),
                    model_family: p.meta.model_family,
                    tool: p.tool.clone(),
                    params_hash: p.params_hash.clone(),
                    args: p.args.clone(),
                    reason: p.reason.clone(),
                    abstained: false,
                })
                .collect();
            ConsensusOutcome::Diverged {
                divergence_diff,
                proposals,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_config() -> ConsensusConfig {
        ConsensusConfig {
            enabled: true,
            trigger_on_risk_levels: vec![crate::RiskLevel::L2],
            allow_manual_verify_flag: true,
            quorum_size: 2,
            max_agents: 3,
            timeout_seconds: 45,
            require_heterogeneous_families: true,
            required_families: vec![ModelFamily::OpenSource, ModelFamily::ClosedSource],
            blind_isolation: true,
        }
    }

    fn meta(group: &str, agent: &str, family: ModelFamily) -> ConsensusMeta {
        ConsensusMeta {
            group_id: group.to_string(),
            agent_id: agent.to_string(),
            model_id: format!("{agent}-model"),
            model_family: family,
            quorum_size: 2,
            blind_isolated: true,
        }
    }

    #[test]
    fn test_heterogeneous_agreement_marks_verified() {
        let mut arbiter = ConsensusArbiter::new(test_config());
        let args = json!({"paths": ["~/ferrun-workspace/tmp.log"]});

        let r1 = arbiter
            .submit(
                "task-1".into(),
                meta("grp-1", "agent-open", ModelFamily::OpenSource),
                "fs.delete".into(),
                args.clone(),
                "cleanup temp log".into(),
            )
            .unwrap();
        assert_eq!(r1.status(), ConsensusStatus::PendingQuorum);

        let r2 = arbiter
            .submit(
                "task-1".into(),
                meta("grp-1", "agent-closed", ModelFamily::ClosedSource),
                "fs.delete".into(),
                args,
                "remove old temp log".into(),
            )
            .unwrap();
        assert_eq!(r2.status(), ConsensusStatus::Verified);
    }

    #[test]
    fn test_heterogeneous_divergence_returns_diff() {
        let mut arbiter = ConsensusArbiter::new(test_config());

        arbiter
            .submit(
                "task-2".into(),
                meta("grp-2", "agent-open", ModelFamily::OpenSource),
                "fs.delete".into(),
                json!({"paths": ["~/ferrun-workspace/a.log"]}),
                "delete a.log".into(),
            )
            .unwrap();

        let r2 = arbiter
            .submit(
                "task-2".into(),
                meta("grp-2", "agent-closed", ModelFamily::ClosedSource),
                "fs.delete".into(),
                json!({"paths": ["~/ferrun-workspace/a.log", "~/ferrun-workspace/b.log"]}),
                "delete a.log and b.log".into(),
            )
            .unwrap();

        match r2 {
            ConsensusOutcome::Diverged { divergence_diff, .. } => {
                assert_eq!(divergence_diff.len(), 2);
                assert_ne!(divergence_diff[0].params_hash, divergence_diff[1].params_hash);
            }
            other => panic!("expected Diverged, got {other:?}"),
        }
    }

    #[test]
    fn test_homogeneous_models_fail_quorum() {
        let mut arbiter = ConsensusArbiter::new(test_config());
        let args = json!({"paths": ["~/ferrun-workspace/a.log"]});

        arbiter
            .submit(
                "task-3".into(),
                meta("grp-3", "open-1", ModelFamily::OpenSource),
                "fs.delete".into(),
                args.clone(),
                "r1".into(),
            )
            .unwrap();

        let r2 = arbiter
            .submit(
                "task-3".into(),
                meta("grp-3", "open-2", ModelFamily::OpenSource),
                "fs.delete".into(),
                args,
                "r2".into(),
            )
            .unwrap();
        assert_eq!(r2.status(), ConsensusStatus::QuorumFailed);
    }
}
