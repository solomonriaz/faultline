//! Exact Wing-Gong linearizability checker with per-key independent decomposition,
//! quiescent segment splitting (with multi-state backtracking across segment boundaries),
//! memoized DFS search, and an explicit exploration budget guard.
//!
//! Because every KV operation (`Put`, `Get`, `Delete`, `Cas`) touches exactly one key,
//! partitioning the history by key is 100% mathematically exact (not an approximation).

use std::collections::{BTreeMap, HashSet};

/// Single-key KV operation kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationKind {
    Put {
        value: String,
    },
    Get,
    Delete,
    Cas {
        expected: Option<String>,
        new_value: String,
    },
}

impl OperationKind {
    pub fn is_read(&self) -> bool {
        matches!(self, Self::Get)
    }

    pub fn short_label(&self) -> String {
        match self {
            Self::Put { value } => format!("PUT({value})"),
            Self::Get => "GET".to_string(),
            Self::Delete => "DEL".to_string(),
            Self::Cas {
                expected,
                new_value,
            } => format!(
                "CAS({}->{new_value})",
                expected.as_deref().unwrap_or("NONE")
            ),
        }
    }
}

/// Observed outcome of a completed KV operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationResult {
    PutOk,
    GetValue(Option<String>),
    DeleteOk,
    CasOutcome {
        swapped: bool,
        current: Option<String>,
    },
}

impl OperationResult {
    pub fn short_label(&self) -> String {
        match self {
            Self::PutOk => "ok".to_string(),
            Self::GetValue(Some(v)) => format!("\"{v}\""),
            Self::GetValue(None) => "NONE".to_string(),
            Self::DeleteOk => "ok".to_string(),
            Self::CasOutcome { swapped, current } => {
                let c = current.as_deref().unwrap_or("NONE");
                format!("swapped={swapped}({c})")
            }
        }
    }
}

/// Recorded client operation interval for linearizability checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryOp {
    pub id: usize,
    pub client_id: u64,
    pub key: String,
    pub invoke_time: u64,
    /// `None` denotes an indeterminate/timed-out operation whose outcome is unknown.
    pub complete_time: Option<u64>,
    pub kind: OperationKind,
    /// `None` denotes an indeterminate write (may execute 0 or 1 times) or unfinished read.
    pub result: Option<OperationResult>,
}

/// Concrete witness assigning a linearization timestamp inside `[invoke_time, complete_time]`.
#[derive(Debug, Clone, PartialEq)]
pub struct LinearizationPoint {
    pub op_id: usize,
    pub key: String,
    pub order_index: usize,
    pub linearization_time: f64,
}

/// Outcome of linearizability verification.
#[derive(Debug, Clone, PartialEq)]
pub enum LinearizabilityResult {
    Linearizable {
        witness: Vec<LinearizationPoint>,
    },
    NonLinearizable {
        key: String,
        reason: String,
        operations: Vec<HistoryOp>,
    },
    BudgetExceeded {
        key: String,
        steps: usize,
    },
}

impl LinearizabilityResult {
    pub fn is_linearizable(&self) -> bool {
        matches!(self, Self::Linearizable { .. })
    }
}

/// Default exploration budget guarding against pathological adversarial histories.
pub const DEFAULT_MAX_STEPS: usize = 250_000;

/// Checks linearizability of `history` using the default exploration budget.
pub fn check_linearizability(history: &[HistoryOp]) -> LinearizabilityResult {
    check_linearizability_with_budget(history, DEFAULT_MAX_STEPS)
}

/// Checks linearizability of `history` with an explicit Wing-Gong DFS step budget per key.
pub fn check_linearizability_with_budget(
    history: &[HistoryOp],
    max_steps: usize,
) -> LinearizabilityResult {
    let mut by_key: BTreeMap<String, Vec<HistoryOp>> = BTreeMap::new();
    for op in history {
        // Unfinished/indeterminate read-only operations have no side effect and no observation.
        if op.kind.is_read() && (op.result.is_none() || op.complete_time.is_none()) {
            continue;
        }
        by_key.entry(op.key.clone()).or_default().push(op.clone());
    }

    let mut all_witness = Vec::new();
    for (key, mut ops) in by_key {
        ops.sort_by_key(|o| (o.invoke_time, o.complete_time.unwrap_or(u64::MAX), o.id));
        match check_single_key(&key, &ops, max_steps) {
            KeyCheck::Linearizable(mut pts) => all_witness.append(&mut pts),
            KeyCheck::NonLinearizable { reason, segment } => {
                return LinearizabilityResult::NonLinearizable {
                    key,
                    reason,
                    operations: segment,
                };
            }
            KeyCheck::BudgetExceeded(steps) => {
                return LinearizabilityResult::BudgetExceeded { key, steps };
            }
        }
    }

    all_witness.sort_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then_with(|| a.order_index.cmp(&b.order_index))
    });
    LinearizabilityResult::Linearizable {
        witness: all_witness,
    }
}

enum KeyCheck {
    Linearizable(Vec<LinearizationPoint>),
    NonLinearizable {
        reason: String,
        segment: Vec<HistoryOp>,
    },
    BudgetExceeded(usize),
}

/// Compact arbitrary-width bitset representing the linearized subset within a segment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(bits: usize) -> Self {
        Self {
            words: vec![0u64; bits.div_ceil(64)],
        }
    }

    #[inline]
    fn contains(&self, bit: usize) -> bool {
        (self.words[bit / 64] & (1u64 << (bit % 64))) != 0
    }

    #[inline]
    fn set(&mut self, bit: usize) {
        self.words[bit / 64] |= 1u64 << (bit % 64);
    }

    #[inline]
    fn clear(&mut self, bit: usize) {
        self.words[bit / 64] &= !(1u64 << (bit % 64));
    }
}

fn split_quiescent_segments(ops: &[HistoryOp]) -> Vec<Vec<HistoryOp>> {
    if ops.is_empty() {
        return Vec::new();
    }
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut max_end: Option<u64> = Some(0);
    let mut has_open = false;

    for (i, op) in ops.iter().enumerate() {
        if i > start && !has_open {
            if let Some(end) = max_end {
                if op.invoke_time > end {
                    segments.push(ops[start..i].to_vec());
                    start = i;
                    max_end = Some(0);
                }
            }
        }
        match op.complete_time {
            Some(c) if op.result.is_some() => {
                max_end = max_end.map(|m| m.max(c));
            }
            _ => {
                has_open = true;
            }
        }
    }
    segments.push(ops[start..].to_vec());
    segments
}

fn check_single_key(key: &str, ops: &[HistoryOp], max_steps: usize) -> KeyCheck {
    let segments = split_quiescent_segments(ops);
    let max_time = ops
        .iter()
        .flat_map(|o| [Some(o.invoke_time), o.complete_time])
        .flatten()
        .max()
        .unwrap_or(0);

    let mut steps = 0usize;
    let mut failed_seg_states: HashSet<(usize, Option<String>)> = HashSet::new();
    let mut full_order: Vec<HistoryOp> = Vec::new();

    match solve_segments(
        &segments,
        0,
        None,
        &mut steps,
        max_steps,
        &mut failed_seg_states,
        &mut full_order,
    ) {
        SegSolveOutcome::Ok => {
            let pts = assign_witness_timestamps(key, &full_order, max_time);
            KeyCheck::Linearizable(pts)
        }
        SegSolveOutcome::BudgetExceeded => KeyCheck::BudgetExceeded(steps),
        SegSolveOutcome::Fail => {
            // Identify the first segment that fails starting from the reachable states
            // of the preceding segments for a focused, readable counterexample.
            let failing_seg = find_failing_segment(&segments, max_steps);
            let reason = describe_failure(key, &failing_seg);
            KeyCheck::NonLinearizable {
                reason,
                segment: failing_seg,
            }
        }
    }
}

enum SegSolveOutcome {
    Ok,
    Fail,
    BudgetExceeded,
}

fn solve_segments(
    segments: &[Vec<HistoryOp>],
    seg_idx: usize,
    initial_state: Option<String>,
    steps: &mut usize,
    max_steps: usize,
    failed_seg_states: &mut HashSet<(usize, Option<String>)>,
    out_order: &mut Vec<HistoryOp>,
) -> SegSolveOutcome {
    if seg_idx >= segments.len() {
        return SegSolveOutcome::Ok;
    }
    if failed_seg_states.contains(&(seg_idx, initial_state.clone())) {
        return SegSolveOutcome::Fail;
    }

    let seg = &segments[seg_idx];
    let mut memo_failed: HashSet<(BitSet, Option<String>)> = HashSet::new();
    let mut used = BitSet::new(seg.len());
    let mut local_order: Vec<usize> = Vec::with_capacity(seg.len());
    let required_count = seg
        .iter()
        .filter(|o| o.complete_time.is_some() && o.result.is_some())
        .count();

    // Order candidate exploration by earliest completion time for fast backtracking.
    let mut candidates: Vec<usize> = (0..seg.len()).collect();
    candidates.sort_by_key(|&i| {
        (
            seg[i].complete_time.unwrap_or(u64::MAX),
            seg[i].invoke_time,
            seg[i].id,
        )
    });

    // Gather all valid endings only if needed for subsequent segments.
    let mut tried_endings: HashSet<Option<String>> = HashSet::new();
    let saved_len = out_order.len();

    let res = wing_gong_dfs(
        seg,
        &candidates,
        &mut used,
        0,
        required_count,
        initial_state.clone(),
        &mut local_order,
        steps,
        max_steps,
        &mut memo_failed,
        &mut |end_state, order_indices, steps| {
            if seg_idx + 1 == segments.len() {
                for &idx in order_indices {
                    out_order.push(seg[idx].clone());
                }
                return SegSolveOutcome::Ok;
            }
            if !tried_endings.insert(end_state.clone()) {
                return SegSolveOutcome::Fail;
            }
            let prev = out_order.len();
            for &idx in order_indices {
                out_order.push(seg[idx].clone());
            }
            match solve_segments(
                segments,
                seg_idx + 1,
                end_state,
                steps,
                max_steps,
                failed_seg_states,
                out_order,
            ) {
                SegSolveOutcome::Ok => SegSolveOutcome::Ok,
                SegSolveOutcome::BudgetExceeded => SegSolveOutcome::BudgetExceeded,
                SegSolveOutcome::Fail => {
                    out_order.truncate(prev);
                    SegSolveOutcome::Fail
                }
            }
        },
    );

    match res {
        SegSolveOutcome::Ok => SegSolveOutcome::Ok,
        SegSolveOutcome::BudgetExceeded => SegSolveOutcome::BudgetExceeded,
        SegSolveOutcome::Fail => {
            out_order.truncate(saved_len);
            failed_seg_states.insert((seg_idx, initial_state));
            SegSolveOutcome::Fail
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn wing_gong_dfs<F>(
    seg: &[HistoryOp],
    candidates: &[usize],
    used: &mut BitSet,
    completed_done: usize,
    required_count: usize,
    state: Option<String>,
    local_order: &mut Vec<usize>,
    steps: &mut usize,
    max_steps: usize,
    memo_failed: &mut HashSet<(BitSet, Option<String>)>,
    on_solution: &mut F,
) -> SegSolveOutcome
where
    F: FnMut(Option<String>, &[usize], &mut usize) -> SegSolveOutcome,
{
    *steps += 1;
    if *steps > max_steps {
        return SegSolveOutcome::BudgetExceeded;
    }

    if completed_done == required_count {
        return on_solution(state, local_order, steps);
    }

    let memo_key = (used.clone(), state.clone());
    if memo_failed.contains(&memo_key) {
        return SegSolveOutcome::Fail;
    }

    // Wing-Gong minimal-element constraint: next linearized op must start on or before
    // the earliest completion time among all remaining completed operations.
    let min_complete = seg
        .iter()
        .enumerate()
        .filter(|(i, o)| !used.contains(*i) && o.complete_time.is_some() && o.result.is_some())
        .map(|(_, o)| o.complete_time.unwrap())
        .min()
        .unwrap_or(u64::MAX);

    for &idx in candidates {
        if used.contains(idx) {
            continue;
        }
        let op = &seg[idx];
        if op.invoke_time > min_complete {
            continue;
        }
        let is_required = op.complete_time.is_some() && op.result.is_some();

        let next_state = match apply_and_check(&state, op) {
            Some(ns) => ns,
            None => continue,
        };

        // An indeterminate write that leaves state unchanged cannot unlock any future read/CAS.
        if !is_required && next_state == state {
            continue;
        }

        used.set(idx);
        local_order.push(idx);
        let outcome = wing_gong_dfs(
            seg,
            candidates,
            used,
            completed_done + usize::from(is_required),
            required_count,
            next_state,
            local_order,
            steps,
            max_steps,
            memo_failed,
            on_solution,
        );
        local_order.pop();
        used.clear(idx);

        match outcome {
            SegSolveOutcome::Ok => return SegSolveOutcome::Ok,
            SegSolveOutcome::BudgetExceeded => return SegSolveOutcome::BudgetExceeded,
            SegSolveOutcome::Fail => {}
        }
    }

    memo_failed.insert(memo_key);
    SegSolveOutcome::Fail
}

fn apply_and_check(state: &Option<String>, op: &HistoryOp) -> Option<Option<String>> {
    match (&op.kind, &op.result) {
        (OperationKind::Put { value }, Some(OperationResult::PutOk))
        | (OperationKind::Put { value }, None) => Some(Some(value.clone())),

        (OperationKind::Get, Some(OperationResult::GetValue(observed))) => {
            if state == observed {
                Some(state.clone())
            } else {
                None
            }
        }
        (OperationKind::Get, None) => Some(state.clone()),

        (OperationKind::Delete, Some(OperationResult::DeleteOk))
        | (OperationKind::Delete, None) => Some(None),

        (
            OperationKind::Cas {
                expected,
                new_value,
            },
            Some(OperationResult::CasOutcome { swapped, current }),
        ) => {
            let should_swap = state == expected;
            let expected_after = if should_swap {
                Some(new_value.clone())
            } else {
                state.clone()
            };
            if should_swap == *swapped && &expected_after == current {
                Some(expected_after)
            } else {
                None
            }
        }
        (
            OperationKind::Cas {
                expected,
                new_value,
            },
            None,
        ) => {
            if state == expected {
                Some(Some(new_value.clone()))
            } else {
                Some(state.clone())
            }
        }

        // Mismatched operation kind / result variant.
        _ => None,
    }
}

fn assign_witness_timestamps(
    key: &str,
    ordered: &[HistoryOp],
    max_time: u64,
) -> Vec<LinearizationPoint> {
    let m = ordered.len();
    if m == 0 {
        return Vec::new();
    }

    let mut lo = vec![0.0f64; m];
    let mut hi = vec![0.0f64; m];

    for i in 0..m {
        let inv = ordered[i].invoke_time as f64;
        lo[i] = if i == 0 { inv } else { lo[i - 1].max(inv) };
    }
    for i in (0..m).rev() {
        let cmp = ordered[i].complete_time.unwrap_or(max_time) as f64;
        hi[i] = if i + 1 == m { cmp } else { hi[i + 1].min(cmp) };
    }

    let mut pts = Vec::with_capacity(m);
    let mut prev = f64::NEG_INFINITY;
    for i in 0..m {
        let op = &ordered[i];
        let inv = op.invoke_time as f64;
        let cmp = op.complete_time.unwrap_or(max_time) as f64;
        let left = lo[i].max(prev);
        let right = hi[i].max(left);

        // Spread consecutive ops smoothly when multiple share an upper bound.
        let mut run = 1usize;
        while i + run < m && (hi[i + run] - right).abs() < 1e-9 {
            run += 1;
        }
        let chosen = if right > left {
            left + (right - left) / (run as f64 + 1.0)
        } else {
            left
        };
        let clamped = chosen.clamp(inv, cmp);
        prev = clamped;

        pts.push(LinearizationPoint {
            op_id: op.id,
            key: key.to_string(),
            order_index: i,
            linearization_time: clamped,
        });
    }
    pts
}

fn find_failing_segment(segments: &[Vec<HistoryOp>], max_steps: usize) -> Vec<HistoryOp> {
    if segments.len() <= 1 {
        return segments.first().cloned().unwrap_or_default();
    }
    let mut steps = 0usize;
    let mut failed = HashSet::new();
    let mut out = Vec::new();
    for end in 1..=segments.len() {
        failed.clear();
        out.clear();
        if !matches!(
            solve_segments(
                &segments[..end],
                0,
                None,
                &mut steps,
                max_steps,
                &mut failed,
                &mut out
            ),
            SegSolveOutcome::Ok
        ) {
            return segments[..end]
                .iter()
                .rev()
                .take(3)
                .rev()
                .flatten()
                .cloned()
                .collect();
        }
    }
    segments.iter().flatten().cloned().collect()
}

fn describe_failure(key: &str, segment: &[HistoryOp]) -> String {
    let summary: Vec<String> = segment
        .iter()
        .take(8)
        .map(|o| {
            let res = o
                .result
                .as_ref()
                .map(|r| r.short_label())
                .unwrap_or_else(|| "?".to_string());
            let end = o
                .complete_time
                .map(|t| t.to_string())
                .unwrap_or_else(|| "open".to_string());
            format!(
                "#{} C{} {}->{} [{},{}]",
                o.id,
                o.client_id,
                o.kind.short_label(),
                res,
                o.invoke_time,
                end
            )
        })
        .collect();
    format!(
        "no valid sequential linearization for key \"{key}\" across {} ops: {}",
        segment.len(),
        summary.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(
        id: usize,
        client_id: u64,
        key: &str,
        invoke: u64,
        complete: Option<u64>,
        kind: OperationKind,
        result: Option<OperationResult>,
    ) -> HistoryOp {
        HistoryOp {
            id,
            client_id,
            key: key.to_string(),
            invoke_time: invoke,
            complete_time: complete,
            kind,
            result,
        }
    }

    #[test]
    fn accepts_valid_concurrent_history_and_assigns_witness() {
        let hist = vec![
            op(
                1,
                1,
                "x",
                0,
                Some(20),
                OperationKind::Put {
                    value: "a".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                2,
                2,
                "x",
                5,
                Some(25),
                OperationKind::Put {
                    value: "b".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                3,
                3,
                "x",
                10,
                Some(30),
                OperationKind::Get,
                Some(OperationResult::GetValue(Some("a".to_string()))),
            ),
            op(
                4,
                4,
                "x",
                35,
                Some(45),
                OperationKind::Get,
                Some(OperationResult::GetValue(Some("b".to_string()))),
            ),
        ];

        match check_linearizability(&hist) {
            LinearizabilityResult::Linearizable { witness } => {
                assert_eq!(witness.len(), 4);
                for pt in &witness {
                    let h = hist.iter().find(|o| o.id == pt.op_id).unwrap();
                    assert!(pt.linearization_time >= h.invoke_time as f64);
                    assert!(pt.linearization_time <= h.complete_time.unwrap() as f64);
                }
            }
            other => panic!("expected Linearizable, got {other:?}"),
        }
    }

    #[test]
    fn catches_stale_read() {
        let hist = vec![
            op(
                1,
                1,
                "x",
                0,
                Some(10),
                OperationKind::Put {
                    value: "v1".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                2,
                1,
                "x",
                15,
                Some(25),
                OperationKind::Put {
                    value: "v2".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                3,
                2,
                "x",
                30,
                Some(40),
                OperationKind::Get,
                Some(OperationResult::GetValue(Some("v1".to_string()))),
            ),
        ];
        assert!(matches!(
            check_linearizability(&hist),
            LinearizabilityResult::NonLinearizable { ref key, .. } if key == "x"
        ));
    }

    #[test]
    fn catches_lost_write() {
        let hist = vec![
            op(
                1,
                1,
                "k",
                0,
                Some(10),
                OperationKind::Put {
                    value: "alive".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                2,
                2,
                "k",
                12,
                Some(20),
                OperationKind::Get,
                Some(OperationResult::GetValue(None)),
            ),
        ];
        assert!(matches!(
            check_linearizability(&hist),
            LinearizabilityResult::NonLinearizable { .. }
        ));
    }

    #[test]
    fn catches_non_linearizable_cas_interleaving() {
        // Put("0") -> Cas("0"->"1") succeeds, Get()->"1", Put("0"), Get()->"1" impossible!
        let hist = vec![
            op(
                1,
                1,
                "x",
                0,
                Some(5),
                OperationKind::Put {
                    value: "0".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                2,
                2,
                "x",
                10,
                Some(60),
                OperationKind::Cas {
                    expected: Some("0".to_string()),
                    new_value: "1".to_string(),
                },
                Some(OperationResult::CasOutcome {
                    swapped: true,
                    current: Some("1".to_string()),
                }),
            ),
            op(
                3,
                3,
                "x",
                20,
                Some(30),
                OperationKind::Get,
                Some(OperationResult::GetValue(Some("1".to_string()))),
            ),
            op(
                4,
                4,
                "x",
                35,
                Some(45),
                OperationKind::Put {
                    value: "0".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                5,
                5,
                "x",
                50,
                Some(55),
                OperationKind::Get,
                Some(OperationResult::GetValue(Some("1".to_string()))),
            ),
        ];
        assert!(matches!(
            check_linearizability(&hist),
            LinearizabilityResult::NonLinearizable { .. }
        ));
    }

    #[test]
    fn handles_multi_state_quiescent_boundary_without_false_positive() {
        // Segment 1: concurrent Put("a") and Put("b") — ending state is ambiguous ("a" or "b").
        // Segment 2: Get() returns "a" (forces Put("a") to linearize second!).
        let hist = vec![
            op(
                1,
                1,
                "k",
                0,
                Some(10),
                OperationKind::Put {
                    value: "a".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                2,
                2,
                "k",
                0,
                Some(10),
                OperationKind::Put {
                    value: "b".to_string(),
                },
                Some(OperationResult::PutOk),
            ),
            op(
                3,
                3,
                "k",
                20,
                Some(30),
                OperationKind::Get,
                Some(OperationResult::GetValue(Some("a".to_string()))),
            ),
        ];
        assert!(check_linearizability(&hist).is_linearizable());
    }

    #[test]
    fn enforces_step_budget_guard() {
        // 12 overlapping identical Puts followed by an impossible Get triggers search limit quickly if budget=5.
        let mut hist = Vec::new();
        for i in 0..12 {
            hist.push(op(
                i,
                i as u64,
                "hot",
                0,
                Some(100),
                OperationKind::Put {
                    value: format!("v{i}"),
                },
                Some(OperationResult::PutOk),
            ));
        }
        hist.push(op(
            99,
            99,
            "hot",
            105,
            Some(110),
            OperationKind::Get,
            Some(OperationResult::GetValue(Some("impossible".to_string()))),
        ));
        assert!(matches!(
            check_linearizability_with_budget(&hist, 5),
            LinearizabilityResult::BudgetExceeded { .. }
        ));
    }
}
