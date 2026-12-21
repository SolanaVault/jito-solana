//! Bounded lookahead with a baseline comparison and profitable one-for-two swaps.
use {super::super::transaction_priority_id::TransactionPriorityId, std::cmp::Ordering};

#[derive(Clone, Debug)]
pub(super) struct Candidate {
    pub id: TransactionPriorityId,
    pub reward: u64,
    pub priority_fee: u64,
    pub requested_cost: u64,
    pub expected_cost: u64,
    pub execution_us: u64,
    pub shadow_execution_us: Option<u64>,
    pub bytes: u64,
    pub profile: u64,
    pub learned: bool,
}

impl Candidate {
    pub fn shadow_time(&self) -> u64 {
        self.shadow_execution_us.unwrap_or(self.execution_us)
    }

    pub fn density_cmp(&self, other: &Self, tail: bool) -> Ordering {
        let cost = if tail {
            self.execution_us
        } else {
            self.expected_cost
        };
        let other_cost = if tail {
            other.execution_us
        } else {
            other.expected_cost
        };
        (u128::from(self.reward) * u128::from(other_cost.max(1)))
            .cmp(&(u128::from(other.reward) * u128::from(cost.max(1))))
            .then_with(|| self.id.cmp(&other.id))
    }
}

#[derive(Clone, Copy)]
pub(super) struct PlanLimits {
    pub cost: u64,
    pub bytes: u64,
    pub execution_us: u64,
}

#[derive(Default)]
pub(super) struct Plan {
    pub indices: Vec<usize>,
    pub reward: u128,
    pub cost: u64,
    pub bytes: u64,
    pub execution_us: u64,
    pub swaps: usize,
}

impl Plan {
    fn fits(&self, candidate: &Candidate, limits: PlanLimits) -> bool {
        candidate.requested_cost <= limits.cost.saturating_sub(self.cost)
            && candidate.bytes <= limits.bytes.saturating_sub(self.bytes)
            && candidate.execution_us <= limits.execution_us.saturating_sub(self.execution_us)
    }
    fn add(&mut self, index: usize, c: &Candidate) {
        self.indices.push(index);
        self.reward += u128::from(c.reward);
        self.cost += c.requested_cost;
        self.bytes += c.bytes;
        self.execution_us += c.execution_us;
    }
}

pub(super) fn plan(candidates: &[Candidate], limits: PlanLimits, tail: bool) -> Plan {
    let mut by_density: Vec<_> = (0..candidates.len()).collect();
    by_density.sort_unstable_by(|&a, &b| candidates[b].density_cmp(&candidates[a], tail));
    let mut by_priority: Vec<_> = (0..candidates.len()).collect();
    by_priority.sort_unstable_by_key(|&i| std::cmp::Reverse(candidates[i].id));
    let greedy = |order: &[usize]| {
        let mut result = Plan::default();
        for &i in order {
            if result.fits(&candidates[i], limits) {
                result.add(i, &candidates[i]);
            }
        }
        result
    };
    let mut result = greedy(&by_density);
    let baseline = greedy(&by_priority);
    if baseline.reward > result.reward
        || (baseline.reward == result.reward && baseline.indices.len() > result.indices.len())
    {
        result = baseline;
    }
    // At most 16 x 16 x 16 comparisons, independent of ingress volume.
    // The scheduler rechecks locks and authoritative reservations after planning.
    let mut selected = vec![false; candidates.len()];
    for &i in &result.indices {
        selected[i] = true;
    }
    for position in 0..result.indices.len().min(16) {
        let old_index = result.indices[position];
        let old = &candidates[old_index];
        let residual = PlanLimits {
            cost: limits.cost - result.cost + old.requested_cost,
            bytes: limits.bytes - result.bytes + old.bytes,
            execution_us: limits.execution_us - result.execution_us + old.execution_us,
        };
        let alternatives: Vec<_> = by_density
            .iter()
            .copied()
            .filter(|&i| !selected[i])
            .take(16)
            .collect();
        let mut replacement = None;
        for (offset, &a) in alternatives.iter().enumerate() {
            for &b in &alternatives[offset + 1..] {
                let ca = &candidates[a];
                let cb = &candidates[b];
                let reward = u128::from(ca.reward) + u128::from(cb.reward);
                if reward < u128::from(old.reward) {
                    continue;
                }
                if ca.requested_cost <= residual.cost
                    && cb.requested_cost <= residual.cost - ca.requested_cost
                    && ca.bytes <= residual.bytes
                    && cb.bytes <= residual.bytes - ca.bytes
                    && ca.execution_us <= residual.execution_us
                    && cb.execution_us <= residual.execution_us - ca.execution_us
                    && replacement.is_none_or(|(_, _, best)| reward > best)
                {
                    replacement = Some((a, b, reward));
                }
            }
        }
        if let Some((a, b, reward)) = replacement {
            selected[old_index] = false;
            selected[a] = true;
            selected[b] = true;
            result.indices[position] = a;
            result.indices.push(b);
            result.reward = result.reward - u128::from(old.reward) + reward;
            result.cost = result.cost - old.requested_cost
                + candidates[a].requested_cost
                + candidates[b].requested_cost;
            result.bytes = result.bytes - old.bytes + candidates[a].bytes + candidates[b].bytes;
            result.execution_us = result.execution_us - old.execution_us
                + candidates[a].execution_us
                + candidates[b].execution_us;
            result.swaps += 1;
        }
    }
    result
        .indices
        .sort_unstable_by(|&a, &b| candidates[b].density_cmp(&candidates[a], tail));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn candidate(id: usize, fee: u64, cost: u64) -> Candidate {
        Candidate {
            id: TransactionPriorityId::new(fee * 1000 / cost.max(1), id as u64, id),
            reward: fee,
            priority_fee: fee,
            requested_cost: cost,
            expected_cost: cost,
            execution_us: cost,
            shadow_execution_us: None,
            bytes: cost,
            profile: id as u64,
            learned: false,
        }
    }
    fn limits(value: u64) -> PlanLimits {
        PlanLimits {
            cost: value,
            bytes: value,
            execution_us: value,
        }
    }

    #[test]
    fn replaces_a_dense_large_transaction_with_a_more_valuable_pair() {
        let candidates = [
            candidate(0, 100, 60),
            candidate(1, 80, 50),
            candidate(2, 80, 50),
        ];
        let p = plan(&candidates, limits(100), false);
        assert_eq!(p.reward, 160);
        assert_eq!(p.cost, 100);
        assert_eq!(p.indices, [1, 2]);
        assert_eq!(p.swaps, 1);
    }

    #[test]
    fn respects_bytes_time_and_requested_cost_independently() {
        let mut candidates = [candidate(0, 100, 60), candidate(1, 80, 40)];
        candidates[0].expected_cost = 1;
        assert_eq!(plan(&candidates, limits(50), false).indices, [1]);
        candidates[0].requested_cost = 1;
        assert_eq!(plan(&candidates, limits(50), false).indices, [1]);
        candidates[0].bytes = 1;
        assert_eq!(plan(&candidates, limits(50), false).indices, [1]);
        candidates[0].execution_us = 1;
        assert_eq!(plan(&candidates, limits(50), false).indices, [0, 1]);
    }

    #[test]
    fn equal_fees_preserve_fifo_and_empty_budget_is_safe() {
        let candidates = [candidate(0, 10, 10), candidate(1, 10, 10)];
        assert_eq!(plan(&candidates, limits(10), false).indices, [0]);
        assert!(plan(&candidates, limits(0), true).indices.is_empty());
        assert!(plan(&[], limits(u64::MAX), false).indices.is_empty());
    }

    #[test]
    fn tail_uses_execution_time_but_does_not_sacrifice_baseline_fees() {
        let mut candidates = [candidate(0, 100, 90), candidate(1, 80, 80)];
        candidates[0].execution_us = 1;
        assert_eq!(plan(&candidates, limits(90), true).indices, [0]);
        candidates[0].execution_us = 100;
        assert_eq!(plan(&candidates, limits(90), true).indices, [1]);
    }

    #[test]
    fn varied_plans_are_unique_bounded_and_at_least_as_valuable_as_the_baseline() {
        let mut seed = 17u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed >> 32
        };
        for _ in 0..200 {
            let candidates: Vec<_> = (0..32)
                .map(|id| {
                    let mut c = candidate(id, next() % 1000, next() % 200 + 1);
                    c.expected_cost = next() % c.requested_cost + 1;
                    c.bytes = next() % 200 + 1;
                    c.execution_us = next() % 200 + 1;
                    c
                })
                .collect();
            let limits = PlanLimits {
                cost: next() % 1000,
                bytes: next() % 1000,
                execution_us: next() % 1000,
            };
            let mut baseline = Plan::default();
            let mut priority: Vec<_> = (0..candidates.len()).collect();
            priority.sort_unstable_by_key(|&i| std::cmp::Reverse(candidates[i].id));
            for i in priority {
                if baseline.fits(&candidates[i], limits) {
                    baseline.add(i, &candidates[i]);
                }
            }
            for tail in [true, false] {
                let p = plan(&candidates, limits, tail);
                let unique: std::collections::HashSet<_> = p.indices.iter().collect();
                assert_eq!(unique.len(), p.indices.len());
                assert!(
                    p.cost <= limits.cost
                        && p.bytes <= limits.bytes
                        && p.execution_us <= limits.execution_us
                );
                assert!(p.reward >= baseline.reward);
                assert_eq!(
                    p.reward,
                    p.indices
                        .iter()
                        .map(|&i| u128::from(candidates[i].reward))
                        .sum()
                );
            }
        }
    }
}
