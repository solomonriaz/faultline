use std::collections::VecDeque;

use faultline::prng::Rng;
use faultline::raft::{
    ClientOutcome, ClientRequest, Command, KvOp, KvResult, LogEntry, OutboundMessage, RaftConfig,
    RaftNode, Role, RpcPayload,
};
use faultline::sim::{run_ablation_duplicate_write, run_ablation_stale_read};

fn make_cluster(n: usize, pre_vote: bool, snapshot_threshold: usize) -> (Vec<RaftNode>, Rng) {
    let mut rng = Rng::new(777);
    let mut nodes = Vec::new();
    for id in 0..n {
        let mut cfg = RaftConfig::default_for(n);
        cfg.pre_vote = pre_vote;
        cfg.snapshot_threshold = snapshot_threshold;
        nodes.push(RaftNode::new(id, cfg, 0, &mut rng));
    }
    (nodes, rng)
}

fn deliver_all(
    nodes: &mut [RaftNode],
    rng: &mut Rng,
    queue: &mut VecDeque<OutboundMessage>,
    now: u64,
    blocked: &dyn Fn(usize, usize) -> bool,
) -> Vec<faultline::raft::ClientReply> {
    let mut replies = Vec::new();
    let mut guard = 0;
    while let Some(msg) = queue.pop_front() {
        guard += 1;
        assert!(guard < 5000, "message storm did not converge");
        if blocked(msg.from, msg.to) {
            continue;
        }
        let out = nodes[msg.to].handle_rpc(msg.from, msg.payload, now, rng);
        replies.extend(out.replies);
        for next in out.messages {
            queue.push_back(next);
        }
    }
    replies
}

fn elect_node_zero(nodes: &mut [RaftNode], rng: &mut Rng, now: u64) {
    let mut q = VecDeque::new();
    nodes[0].election_deadline = now;
    let out = nodes[0].tick(now, rng);
    q.extend(out.messages);
    deliver_all(nodes, rng, &mut q, now + 5, &|_, _| false);
    assert_eq!(nodes[0].role, Role::Leader);
}

#[test]
fn leader_election_and_prevote_prevent_partitioned_term_inflation() {
    let (mut nodes, mut rng) = make_cluster(3, true, 100);
    // Keep nodes 1 and 2 from starting elections before node 0 wins pre-vote + election.
    nodes[1].election_deadline = 5000;
    nodes[2].election_deadline = 5000;
    elect_node_zero(&mut nodes, &mut rng, 100);
    let leader_term = nodes[0].current_term;
    assert_eq!(leader_term, 1);

    // Isolate node 2 while leader 0 keeps heartbeating nodes 0 & 1.
    let mut q = VecDeque::new();
    nodes[2].election_deadline = 300;
    for _ in 0..4 {
        let out = nodes[2].tick(300, &mut rng);
        q.extend(out.messages);
        deliver_all(&mut nodes, &mut rng, &mut q, 305, &|a, b| a == 2 || b == 2);
    }
    // With PreVote enabled, isolated node 2 never bumped its own term past 1!
    assert_eq!(nodes[2].current_term, 1);
    assert_eq!(nodes[2].role, Role::Follower);

    // Heal node 2 after sending fresh heartbeat from leader 0 to node 1.
    let hb_at = nodes[0].heartbeat_deadline;
    let hb = nodes[0].tick(hb_at, &mut rng);
    q.extend(hb.messages);
    deliver_all(&mut nodes, &mut rng, &mut q, 320, &|_, _| false);

    // Even when node 2 now runs PreVote against the healthy cluster, leader 0 stays in term 1!
    nodes[2].election_deadline = 330;
    let pv = nodes[2].tick(330, &mut rng);
    q.extend(pv.messages);
    deliver_all(&mut nodes, &mut rng, &mut q, 335, &|_, _| false);
    assert_eq!(nodes[0].role, Role::Leader);
    assert_eq!(nodes[0].current_term, leader_term);
}

#[test]
fn fast_log_backup_uses_conflict_term_and_conflict_index() {
    let (mut nodes, mut rng) = make_cluster(3, false, 100);
    nodes[1].election_deadline = 5000;
    nodes[2].election_deadline = 5000;
    elect_node_zero(&mut nodes, &mut rng, 100);

    // Artificially give follower 2 ten stale conflicting entries in term 2 (above leader's noop@1).
    let mut stale_entries = Vec::new();
    for i in 2..=11 {
        stale_entries.push(LogEntry {
            index: i,
            term: 2,
            client_id: 99,
            seq: i,
            command: Command::Put {
                key: "stale".to_string(),
                value: format!("{i}"),
            },
        });
    }
    nodes[2].entries.extend(stale_entries);
    // Simulate a leader whose next_index for follower 2 points into the conflicting suffix.
    nodes[0].next_index[2] = 6;

    // Leader appends a valid entry at index 2 (term 1) and replicates to follower 2.
    let req = ClientRequest {
        req_id: 1,
        client_id: 1,
        seq: 1,
        op: KvOp::Put {
            key: "k".to_string(),
            value: "truth".to_string(),
        },
    };
    let out = nodes[0].handle_client_request(req, 120);
    let mut q = VecDeque::from(out.messages);
    // Track conflict response from node 2.
    let mut saw_conflict_jump = false;
    while let Some(msg) = q.pop_front() {
        if let RpcPayload::AppendEntriesResponse {
            follower_id: 2,
            success: false,
            conflict_term,
            conflict_index,
            ..
        } = msg.payload
        {
            assert_eq!(conflict_term, Some(2));
            assert_eq!(conflict_index, 2);
            saw_conflict_jump = true;
        }
        let step = nodes[msg.to].handle_rpc(msg.from, msg.payload, 125, &mut rng);
        q.extend(step.messages);
    }
    assert!(
        saw_conflict_jump,
        "expected conflict_term/conflict_index fast backup"
    );
    assert_eq!(nodes[2].kv.get("k").map(String::as_str), Some("truth"));
    assert_eq!(nodes[2].entries.len(), nodes[0].entries.len());
}

#[test]
fn install_snapshot_catches_up_lagging_follower_and_preserves_sessions() {
    let (mut nodes, mut rng) = make_cluster(3, false, 4);
    nodes[1].election_deadline = 5000;
    nodes[2].election_deadline = 5000;
    elect_node_zero(&mut nodes, &mut rng, 100);

    let mut q = VecDeque::new();
    // Isolate node 2 while nodes 0 & 1 commit enough writes to compact snapshot.
    for seq in 1..=8u64 {
        let out = nodes[0].handle_client_request(
            ClientRequest {
                req_id: seq,
                client_id: 42,
                seq,
                op: KvOp::Put {
                    key: format!("k{seq}"),
                    value: format!("v{seq}"),
                },
            },
            120 + seq * 10,
        );
        q.extend(out.messages);
        deliver_all(&mut nodes, &mut rng, &mut q, 125 + seq * 10, &|a, b| {
            a == 2 || b == 2
        });
    }
    assert!(
        nodes[0].snapshot_index >= 4,
        "expected leader snapshot compaction"
    );
    assert_eq!(nodes[2].snapshot_index, 0);

    // Heal node 2 and trigger heartbeat -> InstallSnapshot must fire.
    let hb_at = nodes[0].heartbeat_deadline;
    let hb = nodes[0].tick(hb_at, &mut rng);
    let mut saw_install_snapshot = false;
    q.extend(hb.messages);
    while let Some(msg) = q.pop_front() {
        if matches!(msg.payload, RpcPayload::InstallSnapshotRequest { .. }) && msg.to == 2 {
            saw_install_snapshot = true;
        }
        let step = nodes[msg.to].handle_rpc(msg.from, msg.payload, 300, &mut rng);
        q.extend(step.messages);
    }
    assert!(
        saw_install_snapshot,
        "expected InstallSnapshot RPC to lagging follower"
    );
    assert_eq!(nodes[2].snapshot_index, nodes[0].snapshot_index);
    // Follow-up heartbeat replicates entries committed after the snapshot boundary (e.g., k8).
    let hb2_at = nodes[0].heartbeat_deadline;
    let hb2 = nodes[0].tick(hb2_at, &mut rng);
    q.extend(hb2.messages);
    deliver_all(&mut nodes, &mut rng, &mut q, 320, &|_, _| false);
    assert_eq!(nodes[2].kv, nodes[0].kv);
    // Session entry for client 42 must survive snapshot installation.
    assert!(nodes[2].sessions.contains_key(&42));
}

#[test]
fn cas_and_idempotency_deduplicate_retries_and_survive_wal_restart() {
    let (mut nodes, mut rng) = make_cluster(3, false, 100);
    nodes[1].election_deadline = 5000;
    nodes[2].election_deadline = 5000;
    elect_node_zero(&mut nodes, &mut rng, 100);

    let mut q = VecDeque::new();
    // Put x = "0".
    let out = nodes[0].handle_client_request(
        ClientRequest {
            req_id: 1,
            client_id: 1,
            seq: 1,
            op: KvOp::Put {
                key: "x".to_string(),
                value: "0".to_string(),
            },
        },
        110,
    );
    q.extend(out.messages);
    deliver_all(&mut nodes, &mut rng, &mut q, 115, &|_, _| false);

    // CAS x: 0 -> 1 succeeds.
    let out2 = nodes[0].handle_client_request(
        ClientRequest {
            req_id: 2,
            client_id: 7,
            seq: 1,
            op: KvOp::Cas {
                key: "x".to_string(),
                expected: Some("0".to_string()),
                new_value: "1".to_string(),
            },
        },
        120,
    );
    q.extend(out2.messages);
    let reps = deliver_all(&mut nodes, &mut rng, &mut q, 125, &|_, _| false);
    assert!(matches!(
        reps[0].outcome,
        ClientOutcome::Applied(KvResult::CasResult { swapped: true, .. })
    ));

    // Reset x to "0" via a different client.
    let out3 = nodes[0].handle_client_request(
        ClientRequest {
            req_id: 3,
            client_id: 8,
            seq: 1,
            op: KvOp::Put {
                key: "x".to_string(),
                value: "0".to_string(),
            },
        },
        130,
    );
    q.extend(out3.messages);
    deliver_all(&mut nodes, &mut rng, &mut q, 135, &|_, _| false);

    // Retry client 7's exact (client_id=7, seq=1) CAS — must return cached swapped=true without mutating x!
    let retry = nodes[0].handle_client_request(
        ClientRequest {
            req_id: 4,
            client_id: 7,
            seq: 1,
            op: KvOp::Cas {
                key: "x".to_string(),
                expected: Some("0".to_string()),
                new_value: "1".to_string(),
            },
        },
        140,
    );
    assert!(matches!(
        retry.replies[0].outcome,
        ClientOutcome::Applied(KvResult::CasResult { swapped: true, .. })
    ));
    assert_eq!(nodes[0].kv.get("x").map(String::as_str), Some("0"));

    // ReadIndex confirms linearizable value "0".
    let read_out = nodes[0].handle_client_request(
        ClientRequest {
            req_id: 5,
            client_id: 9,
            seq: 1,
            op: KvOp::Get {
                key: "x".to_string(),
            },
        },
        150,
    );
    q.extend(read_out.messages);
    let read_reps = deliver_all(&mut nodes, &mut rng, &mut q, 155, &|_, _| false);
    assert!(matches!(
        read_reps[0].outcome,
        ClientOutcome::Applied(KvResult::Value(Some(ref v))) if v == "0"
    ));

    // Restart node 0 from WAL and confirm term & entries persisted.
    let old_term = nodes[0].current_term;
    let old_len = nodes[0].entries.len();
    let rec = nodes[0].recover_from_wal(200, &mut rng);
    assert_eq!(rec.truncated_bytes, 0);
    assert_eq!(nodes[0].current_term, old_term);
    assert_eq!(nodes[0].entries.len(), old_len);
}

#[test]
fn ablation_tests_prove_read_index_and_idempotency_prevent_real_bugs() {
    let stale = run_ablation_stale_read();
    assert!(stale.safe_result.linearizability.is_linearizable());
    assert!(!stale.buggy_result.linearizability.is_linearizable());

    let dup = run_ablation_duplicate_write();
    assert!(dup.safe_result.linearizability.is_linearizable());
    assert!(!dup.buggy_result.linearizability.is_linearizable());
}

#[test]
fn late_snapshot_does_not_undo_applied_writes() {
    let (mut nodes, mut rng) = make_cluster(3, false, 100);
    let node = &mut nodes[1];
    let entries: Vec<LogEntry> = (1..=3)
        .map(|i| LogEntry {
            index: i,
            term: 1,
            client_id: 42,
            seq: i,
            command: Command::Put {
                key: format!("k{i}"),
                value: format!("v{i}"),
            },
        })
        .collect();
    let append = RpcPayload::AppendEntriesRequest {
        term: 1,
        leader_id: 0,
        prev_log_index: 0,
        prev_log_term: 0,
        entries,
        leader_commit: 3,
    };
    node.handle_rpc(0, append, 10, &mut rng);
    assert_eq!(node.last_applied, 3);

    // A snapshot that was sent earlier, or whose follower was believed to lag, arrives now.
    let snapshot = RpcPayload::InstallSnapshotRequest {
        term: 1,
        leader_id: 0,
        last_included_index: 1,
        last_included_term: 1,
        kv_state: vec![("k1".to_string(), "v1".to_string())],
        sessions: vec![(42, 1, KvResult::PutOk)],
    };
    node.handle_rpc(0, snapshot, 20, &mut rng);
    assert_eq!(node.snapshot_index, 1);
    assert_eq!(node.last_applied, 3);
    assert_eq!(node.kv.len(), 3);
    assert_eq!(node.sessions[&42].last_seq, 3);

    // The disk holds the snapshot and the two entries after it.
    node.recover_from_wal(30, &mut rng);
    assert_eq!(node.kv.len(), 1);
    assert_eq!(node.entries.len(), 2);
}
