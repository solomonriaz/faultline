use faultline::linearizability::{
    check_linearizability, HistoryOp, LinearizabilityResult, OperationKind, OperationResult,
};
use faultline::sim::{run_demo_scenarios, run_simulation, FaultProfile, SimConfig};

#[test]
fn exact_replay_determinism_produces_byte_identical_trace_hash() {
    for (seed, faults) in [
        (42u64, FaultProfile::Light),
        (1337u64, FaultProfile::Heavy),
        (9001u64, FaultProfile::Extreme),
    ] {
        let mut cfg = SimConfig::new(seed, 5, 700, faults);
        cfg.pre_vote = seed % 2 == 0;
        let run1 = run_simulation(&cfg);
        let run2 = run_simulation(&cfg);

        assert_eq!(
            run1.trace_hash, run2.trace_hash,
            "trace hash diverged for seed {seed}"
        );
        assert_eq!(run1.stats, run2.stats, "stats diverged for seed {seed}");
        assert_eq!(run1.trace.len(), run2.trace.len());
        assert_eq!(run1.history, run2.history);
        assert!(run1.passed(), "expected passing run for seed {seed}");
    }
}

#[test]
fn multi_seed_fuzz_passes_all_invariants_and_linearizability() {
    for offset in 0..30u64 {
        let seed = 3000 + offset;
        let profile = match offset % 3 {
            0 => FaultProfile::Light,
            1 => FaultProfile::Heavy,
            _ => FaultProfile::Extreme,
        };
        let nodes = if offset % 2 == 0 { 5 } else { 3 };
        let mut cfg = SimConfig::new(seed, nodes, 650, profile);
        cfg.pre_vote = offset % 2 == 1;
        cfg.record_trace = false;
        let res = run_simulation(&cfg);
        assert!(
            res.violation.is_none(),
            "invariant violation on seed={seed} ({profile}): {:?}",
            res.violation
        );
        assert!(
            res.linearizability.is_linearizable(),
            "linearizability failure on seed={seed} ({profile}): {:?}",
            res.linearizability
        );
    }
}

#[test]
fn demo_scenarios_all_pass_and_exercise_rich_faults() {
    let scenarios = run_demo_scenarios();
    assert_eq!(scenarios.len(), 3);
    for sc in &scenarios {
        assert!(
            sc.passed(),
            "demo scenario '{}' failed",
            sc.config.scenario_name
        );
    }
    assert!(
        scenarios[0].stats.partitions >= 1,
        "scenario 1 should include partitions"
    );
    assert!(
        scenarios[1].stats.crashes >= 1,
        "scenario 2 should include crashes"
    );
    assert!(
        scenarios[1].stats.torn_bytes_recovered > 0,
        "scenario 2 should demonstrate torn WAL recovery"
    );
    assert!(
        scenarios[2].stats.snapshots_taken >= 1,
        "scenario 3 should trigger snapshot compaction"
    );
}

#[test]
fn linearizability_accepts_indeterminate_write_that_took_effect() {
    let hist = vec![
        HistoryOp {
            id: 0,
            client_id: 1,
            key: "a".to_string(),
            invoke_time: 0,
            complete_time: None,
            kind: OperationKind::Put {
                value: "ghost".to_string(),
            },
            result: None,
        },
        HistoryOp {
            id: 1,
            client_id: 2,
            key: "a".to_string(),
            invoke_time: 10,
            complete_time: Some(20),
            kind: OperationKind::Get,
            result: Some(OperationResult::GetValue(Some("ghost".to_string()))),
        },
    ];
    assert!(check_linearizability(&hist).is_linearizable());
}

#[test]
fn linearizability_per_key_decomposition_isolates_failing_key() {
    let hist = vec![
        // Key "good" is valid.
        HistoryOp {
            id: 0,
            client_id: 1,
            key: "good".to_string(),
            invoke_time: 0,
            complete_time: Some(10),
            kind: OperationKind::Put {
                value: "ok".to_string(),
            },
            result: Some(OperationResult::PutOk),
        },
        HistoryOp {
            id: 1,
            client_id: 2,
            key: "good".to_string(),
            invoke_time: 12,
            complete_time: Some(20),
            kind: OperationKind::Get,
            result: Some(OperationResult::GetValue(Some("ok".to_string()))),
        },
        // Key "bad" reads a value never written!
        HistoryOp {
            id: 2,
            client_id: 3,
            key: "bad".to_string(),
            invoke_time: 5,
            complete_time: Some(15),
            kind: OperationKind::Get,
            result: Some(OperationResult::GetValue(Some("phantom".to_string()))),
        },
    ];
    match check_linearizability(&hist) {
        LinearizabilityResult::NonLinearizable { key, .. } => assert_eq!(key, "bad"),
        other => panic!("expected NonLinearizable on key 'bad', got {other:?}"),
    }
}
