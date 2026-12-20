//! Deterministic discrete-event Raft cluster simulator with rich fault injection,
//! runtime safety invariant verification, structured trace recording, and reproducible
//! ablation scenarios demonstrating real linearizability bugs.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap};
use std::fmt;
use std::str::FromStr;

use crate::linearizability::{
    check_linearizability, HistoryOp, LinearizabilityResult, OperationKind, OperationResult,
};
use crate::prng::{derive_seed, Rng, TraceHasher};
use crate::raft::{
    ClientOutcome, ClientReply, ClientRequest, Command, KvOp, KvResult, LogIndex, NodeEvent,
    NodeId, OutboundMessage, RaftConfig, RaftNode, Role, RpcPayload, Term,
};
use crate::wal::{crc32_ieee, WalRecord};

/// Preset intensity levels for stochastic fault injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultProfile {
    None,
    Light,
    Heavy,
    Extreme,
}

impl FaultProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Light => "light",
            Self::Heavy => "heavy",
            Self::Extreme => "extreme",
        }
    }

    fn drop_bps(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Light => 300,    // 3%
            Self::Heavy => 900,    // 9%
            Self::Extreme => 1600, // 16%
        }
    }

    fn dup_bps(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Light => 200,
            Self::Heavy => 600,
            Self::Extreme => 1100,
        }
    }

    fn corrupt_bps(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Light => 80,
            Self::Heavy => 300,
            Self::Extreme => 600,
        }
    }

    fn fault_interval(self) -> Option<(u64, u64)> {
        match self {
            Self::None => None,
            Self::Light => Some((650, 1100)),
            Self::Heavy => Some((360, 680)),
            Self::Extreme => Some((220, 440)),
        }
    }

    fn max_delay(self) -> u64 {
        match self {
            Self::None => 18,
            Self::Light => 36,
            Self::Heavy => 72,
            Self::Extreme => 120,
        }
    }

    fn reorder_spike_bps(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Light => 400,
            Self::Heavy => 1000,
            Self::Extreme => 1800,
        }
    }

    fn clock_skew_range(self) -> (u64, u64) {
        match self {
            Self::None => (10_000, 10_000),
            Self::Light => (9_300, 10_700),
            Self::Heavy => (8_500, 11_500),
            Self::Extreme => (7_800, 12_200),
        }
    }
}

impl FromStr for FaultProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "light" => Ok(Self::Light),
            "heavy" => Ok(Self::Heavy),
            "extreme" => Ok(Self::Extreme),
            other => Err(format!(
                "invalid fault profile '{other}'; expected none|light|heavy|extreme"
            )),
        }
    }
}

impl fmt::Display for FaultProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete configuration for one deterministic simulation run.
#[derive(Debug, Clone)]
pub struct SimConfig {
    pub seed: u64,
    pub nodes: usize,
    pub steps: usize,
    pub faults: FaultProfile,
    pub pre_vote: bool,
    pub enable_read_index: bool,
    pub enable_idempotency: bool,
    pub snapshot_threshold: usize,
    pub client_count: usize,
    pub keys: Vec<String>,
    pub record_trace: bool,
    pub scenario_name: String,
    pub scenario_desc: String,
}

impl SimConfig {
    pub fn new(seed: u64, nodes: usize, steps: usize, faults: FaultProfile) -> Self {
        Self {
            seed,
            nodes: nodes.max(3),
            steps,
            faults,
            pre_vote: false,
            enable_read_index: true,
            enable_idempotency: true,
            snapshot_threshold: 18,
            client_count: 3,
            keys: vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()],
            record_trace: true,
            scenario_name: format!("seed-{seed}"),
            scenario_desc: format!(
                "{}-node cluster, {} faults, {} max events",
                nodes.max(3),
                faults,
                steps
            ),
        }
    }
}

/// The five continuous Raft & WAL safety invariants verified on every simulation event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InvariantKind {
    ElectionSafety,
    LogMatching,
    LeaderCompleteness,
    StateMachineSafety,
    WalIntegrity,
}

impl InvariantKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElectionSafety => "ElectionSafety",
            Self::LogMatching => "LogMatching",
            Self::LeaderCompleteness => "LeaderCompleteness",
            Self::StateMachineSafety => "StateMachineSafety",
            Self::WalIntegrity => "WalIntegrity",
        }
    }
}

/// Recorded safety invariant failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvariantViolation {
    pub kind: InvariantKind,
    pub time: u64,
    pub seq: u64,
    pub detail: String,
}

/// Lightweight per-node state snapshot captured for time-travel scrubbing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSnapshot {
    pub node: NodeId,
    pub alive: bool,
    pub role: Role,
    pub term: Term,
    pub commit_index: LogIndex,
    pub last_applied: LogIndex,
    pub log_len: usize,
    pub snapshot_index: LogIndex,
    pub voted_for: Option<NodeId>,
    pub leader_id: Option<NodeId>,
    pub gray_slow: bool,
    pub reachable_peers: Vec<NodeId>,
    pub kv: BTreeMap<String, String>,
}

/// Structured trace event emitted for HTML visualization, JSON export, and replay hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEvent {
    pub seq: u64,
    pub time: u64,
    pub kind: TraceEventKind,
    /// Optional cluster state snapshot captured after significant state transitions.
    pub cluster_state: Option<Vec<NodeSnapshot>>,
}

/// Payload variants of a [`TraceEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEventKind {
    RoleChange {
        node: NodeId,
        from: Role,
        to: Role,
        term: Term,
    },
    RpcSend {
        msg_id: u64,
        from: NodeId,
        to: NodeId,
        family: String,
        label: String,
        term: Term,
        is_heartbeat: bool,
        deliver_time: u64,
        status: String,
        summary: String,
        duplicated: bool,
    },
    RpcDeliver {
        msg_id: u64,
        from: NodeId,
        to: NodeId,
        family: String,
        label: String,
        term: Term,
        summary: String,
    },
    RpcDrop {
        msg_id: u64,
        from: NodeId,
        to: NodeId,
        family: String,
        label: String,
        term: Term,
        reason: String,
    },
    RpcDup {
        msg_id: u64,
        from: NodeId,
        to: NodeId,
        family: String,
        label: String,
        term: Term,
    },
    RpcCorrupt {
        msg_id: u64,
        from: NodeId,
        to: NodeId,
        family: String,
        label: String,
        term: Term,
        expected_crc: u32,
        actual_crc: u32,
    },
    PartitionStart {
        partition_id: u64,
        mode: String,
        group_a: Vec<NodeId>,
        group_b: Vec<NodeId>,
        duration: u64,
    },
    PartitionHeal {
        partition_id: u64,
        mode: String,
    },
    NodeCrash {
        node: NodeId,
        term: Term,
        unsynced_lost: usize,
        torn_bytes: usize,
    },
    NodeRestart {
        node: NodeId,
        term: Term,
        valid_records: usize,
        truncated_bytes: usize,
        snapshot_index: LogIndex,
        log_len: usize,
    },
    WalRecover {
        node: NodeId,
        truncated_bytes: usize,
        crc_errors: usize,
        valid_records: usize,
    },
    Snapshot {
        node: NodeId,
        installed: bool,
        last_included_index: LogIndex,
        last_included_term: Term,
        key_count: usize,
    },
    GrayFailureStart {
        node: NodeId,
        multiplier: u64,
        duration: u64,
    },
    GrayFailureEnd {
        node: NodeId,
    },
    ClientInvoke {
        op_id: usize,
        client_id: u64,
        target: NodeId,
        key: String,
        label: String,
    },
    ClientComplete {
        op_id: usize,
        client_id: u64,
        from: NodeId,
        key: String,
        label: String,
        result: String,
    },
    CommitAdvance {
        node: NodeId,
        term: Term,
        commit_index: LogIndex,
    },
    InvariantCheck {
        passed: usize,
        total: usize,
        ok: bool,
    },
}

/// Summary counters collected during a simulation run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimStats {
    pub events_processed: usize,
    pub virtual_duration: u64,
    pub elections: usize,
    pub leader_changes: usize,
    pub rpcs_sent: usize,
    pub rpcs_delivered: usize,
    pub rpcs_dropped: usize,
    pub rpcs_duplicated: usize,
    pub rpcs_corrupted: usize,
    pub partitions: usize,
    pub crashes: usize,
    pub restarts: usize,
    pub torn_bytes_recovered: usize,
    pub snapshots_taken: usize,
    pub snapshots_installed: usize,
    pub gray_failures: usize,
    pub client_ops_invoked: usize,
    pub client_ops_completed: usize,
    pub max_term: Term,
    pub max_commit_index: LogIndex,
    pub invariant_checks: usize,
    pub stale_reads_served: usize,
}

/// Complete result produced by [`run_simulation`].
#[derive(Debug, Clone)]
pub struct SimResult {
    pub config: SimConfig,
    pub stats: SimStats,
    pub trace: Vec<TraceEvent>,
    pub history: Vec<HistoryOp>,
    pub linearizability: LinearizabilityResult,
    pub violation: Option<InvariantViolation>,
    pub trace_hash: String,
    pub final_snapshots: Vec<NodeSnapshot>,
}

impl SimResult {
    /// Returns `true` iff zero invariant violations occurred AND history is linearizable.
    pub fn passed(&self) -> bool {
        self.violation.is_none() && self.linearizability.is_linearizable()
    }
}

/// Result comparing a safe configuration against an intentionally ablated one.
#[derive(Debug, Clone)]
pub struct AblationReport {
    pub name: String,
    pub description: String,
    pub safe_result: SimResult,
    pub buggy_result: SimResult,
}

// ---------- Priority Queue Event Types ----------

#[derive(Debug, Clone)]
struct ScheduledEvent {
    time: u64,
    seq: u64,
    payload: SimEvent,
}

impl PartialEq for ScheduledEvent {
    fn eq(&self, other: &Self) -> bool {
        self.time == other.time && self.seq == other.seq
    }
}

impl Eq for ScheduledEvent {}

impl PartialOrd for ScheduledEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap ordering by virtual time, then deterministic sequence tie-breaker.
        other
            .time
            .cmp(&self.time)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

#[derive(Debug, Clone)]
enum SimEvent {
    NodeTick {
        node: NodeId,
        generation: u64,
    },
    DeliverRpc {
        msg_id: u64,
        from: NodeId,
        to: NodeId,
        payload: RpcPayload,
        expected_crc: u32,
        actual_crc: u32,
    },
    ClientTick {
        client_idx: usize,
    },
    DeliverClientReply {
        client_idx: usize,
        op_id: usize,
        reply: ClientReply,
    },
    ClientTimeout {
        client_idx: usize,
        op_id: usize,
        req_id: u64,
    },
    FaultTick,
    HealPartition {
        partition_id: u64,
        mode: String,
        edges: Vec<(NodeId, NodeId)>,
    },
    RestartNode {
        node: NodeId,
    },
    EndGrayFailure {
        node: NodeId,
    },
    // Scripted hooks for curated demos and ablation verification.
    ScriptPartition {
        partition_id: u64,
        mode: String,
        group_a: Vec<NodeId>,
        group_b: Vec<NodeId>,
        duration: u64,
    },
    ScriptCrash {
        node: NodeId,
        down_duration: u64,
        inject_torn_wal: bool,
    },
    ScriptGrayFailure {
        node: NodeId,
        multiplier: u64,
        duration: u64,
    },
    ScriptBurstWrites {
        count: usize,
        key: String,
    },
}

#[derive(Debug, Clone)]
struct InFlightOp {
    op_id: usize,
    req_id: u64,
    op: KvOp,
    retries: usize,
    indeterminate: bool,
}

#[derive(Debug, Clone)]
struct SimClient {
    client_id: u64,
    seq: u64,
    leader_hint: Option<NodeId>,
    in_flight: Option<InFlightOp>,
}

struct Simulator {
    config: SimConfig,
    rng: Rng,
    nodes: Vec<RaftNode>,
    alive: Vec<bool>,
    node_gen: Vec<u64>,
    slow_mult: Vec<u64>,
    /// Directed edge blockage matrix: `blocked[from][to]` = true drops messages from -> to.
    blocked_edges: Vec<Vec<usize>>,
    queue: BinaryHeap<ScheduledEvent>,
    next_seq: u64,
    next_msg_id: u64,
    next_req_id: u64,
    next_client_id: u64,
    next_partition_id: u64,
    now: u64,

    clients: Vec<SimClient>,
    history: Vec<HistoryOp>,
    trace: Vec<TraceEvent>,
    stats: SimStats,
    hasher: TraceHasher,

    // Invariant tracking across entire run.
    elected_leaders: BTreeMap<Term, NodeId>,
    committed_entries: BTreeMap<LogIndex, (Term, Command)>,
    applied_entries: BTreeMap<LogIndex, (Term, Command)>,
    violation: Option<InvariantViolation>,
}

impl Simulator {
    fn new(config: SimConfig) -> Self {
        let mut rng = Rng::new(config.seed);
        let (skew_min, skew_max) = config.faults.clock_skew_range();

        let mut nodes = Vec::with_capacity(config.nodes);
        for id in 0..config.nodes {
            let mut rc = RaftConfig::default_for(config.nodes);
            rc.pre_vote = config.pre_vote;
            rc.enable_read_index = config.enable_read_index;
            rc.enable_idempotency = config.enable_idempotency;
            rc.snapshot_threshold = config.snapshot_threshold;
            let mut node_rng = Rng::new(derive_seed(config.seed, 0x1000 + id as u64));
            let mut node = RaftNode::new(id, rc, 0, &mut node_rng);
            node.clock_skew_bps = rng.gen_range_u64(skew_min, skew_max) as u32;
            node.reset_election_deadline(0, &mut node_rng);
            nodes.push(node);
        }

        let mut clients = Vec::with_capacity(config.client_count);
        for idx in 0..config.client_count {
            clients.push(SimClient {
                client_id: (idx + 1) as u64,
                seq: 1,
                leader_hint: Some(0),
                in_flight: None,
            });
        }

        let n = config.nodes;
        let next_client_id = (config.client_count + 1) as u64;
        Self {
            config,
            rng,
            nodes,
            alive: vec![true; n],
            node_gen: vec![0; n],
            slow_mult: vec![1; n],
            blocked_edges: vec![vec![0; n]; n],
            queue: BinaryHeap::new(),
            next_seq: 1,
            next_msg_id: 1,
            next_req_id: 1,
            next_client_id,
            next_partition_id: 1,
            now: 0,
            clients,
            history: Vec::new(),
            trace: Vec::new(),
            stats: SimStats::default(),
            hasher: TraceHasher::new(),
            elected_leaders: BTreeMap::new(),
            committed_entries: BTreeMap::new(),
            applied_entries: BTreeMap::new(),
            violation: None,
        }
    }

    fn push_event(&mut self, time: u64, payload: SimEvent) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.queue.push(ScheduledEvent { time, seq, payload });
    }

    fn is_blocked(&self, from: NodeId, to: NodeId) -> bool {
        self.blocked_edges[from][to] > 0
    }

    fn snapshot_cluster(&self) -> Vec<NodeSnapshot> {
        let n = self.config.nodes;
        let mut snaps = Vec::with_capacity(n);
        for id in 0..n {
            let node = &self.nodes[id];
            let mut reachable_peers = Vec::new();
            if self.alive[id] {
                for peer in 0..n {
                    if peer == id
                        || (self.alive[peer]
                            && !self.is_blocked(id, peer)
                            && !self.is_blocked(peer, id))
                    {
                        reachable_peers.push(peer);
                    }
                }
            }
            snaps.push(NodeSnapshot {
                node: id,
                alive: self.alive[id],
                role: node.role,
                term: node.current_term,
                commit_index: node.commit_index,
                last_applied: node.last_applied,
                log_len: node.entries.len(),
                snapshot_index: node.snapshot_index,
                voted_for: node.voted_for,
                leader_id: node.leader_id,
                gray_slow: self.slow_mult[id] > 1,
                reachable_peers,
                kv: node.kv.clone(),
            });
        }
        snaps
    }

    fn record_event(&mut self, kind: TraceEventKind, capture_state: bool) {
        let seq = self.stats.events_processed as u64;
        self.hash_trace_kind(&kind);
        if !self.config.record_trace {
            return;
        }
        let cluster_state = if capture_state {
            Some(self.snapshot_cluster())
        } else {
            None
        };
        self.trace.push(TraceEvent {
            seq,
            time: self.now,
            kind,
            cluster_state,
        });
    }

    fn hash_trace_kind(&mut self, kind: &TraceEventKind) {
        self.hasher.update_u64(self.now);
        match kind {
            TraceEventKind::RoleChange {
                node,
                from,
                to,
                term,
            } => {
                self.hasher.update_str("role");
                self.hasher.update_u64(*node as u64);
                self.hasher.update_str(from.as_str());
                self.hasher.update_str(to.as_str());
                self.hasher.update_u64(*term);
            }
            TraceEventKind::RpcSend {
                msg_id,
                from,
                to,
                label,
                term,
                deliver_time,
                status,
                ..
            } => {
                self.hasher.update_str("send");
                self.hasher.update_u64(*msg_id);
                self.hasher.update_u64(*from as u64);
                self.hasher.update_u64(*to as u64);
                self.hasher.update_str(label);
                self.hasher.update_u64(*term);
                self.hasher.update_u64(*deliver_time);
                self.hasher.update_str(status);
            }
            TraceEventKind::RpcDeliver { msg_id, to, .. } => {
                self.hasher.update_str("dlv");
                self.hasher.update_u64(*msg_id);
                self.hasher.update_u64(*to as u64);
            }
            TraceEventKind::RpcDrop { msg_id, reason, .. } => {
                self.hasher.update_str("drp");
                self.hasher.update_u64(*msg_id);
                self.hasher.update_str(reason);
            }
            TraceEventKind::RpcDup { msg_id, .. } => {
                self.hasher.update_str("dup");
                self.hasher.update_u64(*msg_id);
            }
            TraceEventKind::RpcCorrupt {
                msg_id,
                expected_crc,
                actual_crc,
                ..
            } => {
                self.hasher.update_str("cor");
                self.hasher.update_u64(*msg_id);
                self.hasher.update_u64(u64::from(*expected_crc));
                self.hasher.update_u64(u64::from(*actual_crc));
            }
            TraceEventKind::PartitionStart {
                partition_id,
                mode,
                group_a,
                group_b,
                ..
            } => {
                self.hasher.update_str("pstart");
                self.hasher.update_u64(*partition_id);
                self.hasher.update_str(mode);
                self.hasher.update_u64(group_a.len() as u64);
                self.hasher.update_u64(group_b.len() as u64);
            }
            TraceEventKind::PartitionHeal { partition_id, .. } => {
                self.hasher.update_str("pheal");
                self.hasher.update_u64(*partition_id);
            }
            TraceEventKind::NodeCrash {
                node,
                term,
                torn_bytes,
                ..
            } => {
                self.hasher.update_str("crash");
                self.hasher.update_u64(*node as u64);
                self.hasher.update_u64(*term);
                self.hasher.update_u64(*torn_bytes as u64);
            }
            TraceEventKind::NodeRestart {
                node,
                term,
                truncated_bytes,
                ..
            } => {
                self.hasher.update_str("restart");
                self.hasher.update_u64(*node as u64);
                self.hasher.update_u64(*term);
                self.hasher.update_u64(*truncated_bytes as u64);
            }
            TraceEventKind::WalRecover {
                node,
                truncated_bytes,
                valid_records,
                ..
            } => {
                self.hasher.update_str("wal");
                self.hasher.update_u64(*node as u64);
                self.hasher.update_u64(*truncated_bytes as u64);
                self.hasher.update_u64(*valid_records as u64);
            }
            TraceEventKind::Snapshot {
                node,
                installed,
                last_included_index,
                ..
            } => {
                self.hasher.update_str("snap");
                self.hasher.update_u64(*node as u64);
                self.hasher.update_u64(u64::from(*installed));
                self.hasher.update_u64(*last_included_index);
            }
            TraceEventKind::GrayFailureStart { node, duration, .. } => {
                self.hasher.update_str("gstart");
                self.hasher.update_u64(*node as u64);
                self.hasher.update_u64(*duration);
            }
            TraceEventKind::GrayFailureEnd { node } => {
                self.hasher.update_str("gend");
                self.hasher.update_u64(*node as u64);
            }
            TraceEventKind::ClientInvoke {
                op_id,
                client_id,
                target,
                key,
                label,
            } => {
                self.hasher.update_str("cinv");
                self.hasher.update_u64(*op_id as u64);
                self.hasher.update_u64(*client_id);
                self.hasher.update_u64(*target as u64);
                self.hasher.update_str(key);
                self.hasher.update_str(label);
            }
            TraceEventKind::ClientComplete {
                op_id,
                result,
                from,
                ..
            } => {
                self.hasher.update_str("ccmp");
                self.hasher.update_u64(*op_id as u64);
                self.hasher.update_u64(*from as u64);
                self.hasher.update_str(result);
            }
            TraceEventKind::CommitAdvance {
                node,
                term,
                commit_index,
            } => {
                self.hasher.update_str("cmt");
                self.hasher.update_u64(*node as u64);
                self.hasher.update_u64(*term);
                self.hasher.update_u64(*commit_index);
            }
            TraceEventKind::InvariantCheck { passed, total, ok } => {
                self.hasher.update_str("inv");
                self.hasher.update_u64(*passed as u64);
                self.hasher.update_u64(*total as u64);
                self.hasher.update_u64(u64::from(*ok));
            }
        }
    }

    fn seed_initial_events(&mut self, enable_stochastic_faults: bool, enable_clients: bool) {
        for id in 0..self.config.nodes {
            self.push_event(
                20 + (id as u64) * 3,
                SimEvent::NodeTick {
                    node: id,
                    generation: 0,
                },
            );
        }
        if enable_clients {
            for idx in 0..self.clients.len() {
                self.push_event(
                    180 + (idx as u64) * 45,
                    SimEvent::ClientTick { client_idx: idx },
                );
            }
        }
        if enable_stochastic_faults {
            if let Some((min_dt, max_dt)) = self.config.faults.fault_interval() {
                let dt = self.rng.gen_range_u64(min_dt, max_dt);
                self.push_event(260 + dt / 2, SimEvent::FaultTick);
            }
        }
    }

    fn run(&mut self) -> SimResult {
        while self.stats.events_processed < self.config.steps && self.violation.is_none() {
            let ev = match self.queue.pop() {
                Some(e) => e,
                None => break,
            };
            self.now = ev.time;
            self.stats.events_processed += 1;
            self.handle_event(ev.payload);
            self.check_invariants();
        }

        self.stats.virtual_duration = self.now;
        for n in &self.nodes {
            self.stats.max_term = self.stats.max_term.max(n.current_term);
            self.stats.max_commit_index = self.stats.max_commit_index.max(n.commit_index);
        }

        let final_snapshots = self.snapshot_cluster();
        for snap in &final_snapshots {
            self.hasher.update_u64(snap.node as u64);
            self.hasher.update_u64(snap.term);
            self.hasher.update_u64(snap.commit_index);
            self.hasher.update_u64(snap.snapshot_index);
            self.hasher.update_u64(snap.log_len as u64);
            for (k, v) in &snap.kv {
                self.hasher.update_str(k);
                self.hasher.update_str(v);
            }
        }

        let linearizability = check_linearizability(&self.history);
        let trace_hash = self.hasher.finish_hex();

        SimResult {
            config: self.config.clone(),
            stats: self.stats.clone(),
            trace: std::mem::take(&mut self.trace),
            history: std::mem::take(&mut self.history),
            linearizability,
            violation: self.violation.clone(),
            trace_hash,
            final_snapshots,
        }
    }

    fn handle_event(&mut self, event: SimEvent) {
        match event {
            SimEvent::NodeTick { node, generation } => {
                if !self.alive[node] || self.node_gen[node] != generation {
                    return;
                }
                let out = self.nodes[node].tick(self.now, &mut self.rng);
                self.process_node_output(out);
                self.push_event(self.now + 20, SimEvent::NodeTick { node, generation });
            }
            SimEvent::DeliverRpc {
                msg_id,
                from,
                to,
                payload,
                expected_crc,
                actual_crc,
            } => {
                if !self.alive[to] {
                    self.stats.rpcs_dropped += 1;
                    self.record_event(
                        TraceEventKind::RpcDrop {
                            msg_id,
                            from,
                            to,
                            family: payload.family().to_string(),
                            label: payload.label().to_string(),
                            term: payload.term(),
                            reason: "dst_crashed".to_string(),
                        },
                        false,
                    );
                    return;
                }
                if actual_crc != expected_crc {
                    self.stats.rpcs_corrupted += 1;
                    self.record_event(
                        TraceEventKind::RpcCorrupt {
                            msg_id,
                            from,
                            to,
                            family: payload.family().to_string(),
                            label: payload.label().to_string(),
                            term: payload.term(),
                            expected_crc,
                            actual_crc,
                        },
                        false,
                    );
                    return;
                }
                self.stats.rpcs_delivered += 1;
                self.record_event(
                    TraceEventKind::RpcDeliver {
                        msg_id,
                        from,
                        to,
                        family: payload.family().to_string(),
                        label: payload.label().to_string(),
                        term: payload.term(),
                        summary: payload.summary(),
                    },
                    false,
                );
                let out = self.nodes[to].handle_rpc(from, payload, self.now, &mut self.rng);
                self.process_node_output(out);
            }
            SimEvent::ClientTick { client_idx } => {
                self.on_client_tick(client_idx);
            }
            SimEvent::DeliverClientReply {
                client_idx,
                op_id,
                reply,
            } => {
                self.on_client_reply(client_idx, op_id, reply);
            }
            SimEvent::ClientTimeout {
                client_idx,
                op_id,
                req_id,
            } => {
                self.on_client_timeout(client_idx, op_id, req_id);
            }
            SimEvent::FaultTick => {
                self.inject_random_fault();
                if let Some((min_dt, max_dt)) = self.config.faults.fault_interval() {
                    let dt = self.rng.gen_range_u64(min_dt, max_dt);
                    self.push_event(self.now + dt, SimEvent::FaultTick);
                }
            }
            SimEvent::HealPartition {
                partition_id,
                mode,
                edges,
            } => {
                for (a, b) in edges {
                    self.blocked_edges[a][b] = self.blocked_edges[a][b].saturating_sub(1);
                }
                self.record_event(TraceEventKind::PartitionHeal { partition_id, mode }, true);
            }
            SimEvent::RestartNode { node } => {
                self.restart_node(node);
            }
            SimEvent::EndGrayFailure { node } => {
                self.slow_mult[node] = 1;
                self.record_event(TraceEventKind::GrayFailureEnd { node }, true);
            }
            SimEvent::ScriptPartition {
                partition_id,
                mode,
                group_a,
                group_b,
                duration,
            } => {
                self.apply_partition(partition_id, &mode, &group_a, &group_b, duration);
            }
            SimEvent::ScriptCrash {
                node,
                down_duration,
                inject_torn_wal,
            } => {
                self.crash_node(node, down_duration, inject_torn_wal);
            }
            SimEvent::ScriptGrayFailure {
                node,
                multiplier,
                duration,
            } => {
                self.slow_mult[node] = multiplier;
                self.stats.gray_failures += 1;
                self.record_event(
                    TraceEventKind::GrayFailureStart {
                        node,
                        multiplier,
                        duration,
                    },
                    true,
                );
                self.push_event(self.now + duration, SimEvent::EndGrayFailure { node });
            }
            SimEvent::ScriptBurstWrites { count, key } => {
                for i in 0..count {
                    let leader = self.find_current_leader().unwrap_or(0);
                    if !self.alive[leader] {
                        continue;
                    }
                    let cid = 900 + i as u64;
                    let op_id = self.history.len();
                    let val = format!("snap-v{i}");
                    let req_id = self.next_req_id;
                    self.next_req_id += 1;
                    self.history.push(HistoryOp {
                        id: op_id,
                        client_id: cid,
                        key: key.clone(),
                        invoke_time: self.now,
                        complete_time: None,
                        kind: OperationKind::Put { value: val.clone() },
                        result: None,
                    });
                    self.stats.client_ops_invoked += 1;
                    let req = ClientRequest {
                        req_id,
                        client_id: cid,
                        seq: 1,
                        op: KvOp::Put {
                            key: key.clone(),
                            value: val,
                        },
                    };
                    let out = self.nodes[leader].handle_client_request(req, self.now);
                    self.process_node_output_for_burst(op_id, out);
                }
            }
        }
    }

    fn process_node_output_for_burst(&mut self, op_id: usize, out: crate::raft::StepOutput) {
        for rep in out.replies {
            if let ClientOutcome::Applied(res) = rep.outcome {
                if let Some(h) = self.history.get_mut(op_id) {
                    h.complete_time = Some(self.now + 4);
                    h.result = Some(to_op_result(&res));
                    self.stats.client_ops_completed += 1;
                }
            }
        }
        let rest = crate::raft::StepOutput {
            messages: out.messages,
            replies: Vec::new(),
            events: out.events,
        };
        self.process_node_output(rest);
    }

    fn process_node_output(&mut self, out: crate::raft::StepOutput) {
        for ev in out.events {
            match ev {
                NodeEvent::RoleChanged {
                    node,
                    from,
                    to,
                    term,
                } => {
                    if to == Role::Candidate {
                        self.stats.elections += 1;
                    }
                    self.record_event(
                        TraceEventKind::RoleChange {
                            node,
                            from,
                            to,
                            term,
                        },
                        true,
                    );
                }
                NodeEvent::BecameLeader {
                    node,
                    term,
                    noop_index: _,
                } => {
                    self.stats.leader_changes += 1;
                    if let Some(&prev_leader) = self.elected_leaders.get(&term) {
                        if prev_leader != node {
                            self.record_violation(
                                InvariantKind::ElectionSafety,
                                format!(
                                    "two leaders elected in term {term}: node {prev_leader} and node {node}"
                                ),
                            );
                        }
                    } else {
                        self.elected_leaders.insert(term, node);
                    }
                }
                NodeEvent::CommitAdvanced {
                    node,
                    term,
                    commit_index,
                    entries,
                } => {
                    for e in entries {
                        match self.committed_entries.get(&e.index) {
                            Some((prev_term, prev_cmd))
                                if *prev_term != e.term || prev_cmd != &e.command =>
                            {
                                self.record_violation(
                                    InvariantKind::LogMatching,
                                    format!(
                                        "divergent committed entry at index {}: (T{prev_term}, {}) vs (T{}, {})",
                                        e.index,
                                        prev_cmd.short_label(),
                                        e.term,
                                        e.command.short_label()
                                    ),
                                );
                            }
                            None => {
                                self.committed_entries.insert(e.index, (e.term, e.command));
                            }
                            _ => {}
                        }
                    }
                    self.record_event(
                        TraceEventKind::CommitAdvance {
                            node,
                            term,
                            commit_index,
                        },
                        true,
                    );
                }
                NodeEvent::EntryApplied {
                    node,
                    index,
                    term,
                    command,
                } => match self.applied_entries.get(&index) {
                    Some((prev_term, prev_cmd)) if *prev_term != term || prev_cmd != &command => {
                        self.record_violation(
                                InvariantKind::StateMachineSafety,
                                format!(
                                    "node {node} applied conflicting command at index {index}: (T{prev_term}, {}) vs (T{term}, {})",
                                    prev_cmd.short_label(),
                                    command.short_label()
                                ),
                            );
                    }
                    None => {
                        self.applied_entries.insert(index, (term, command));
                    }
                    _ => {}
                },
                NodeEvent::SnapshotTaken {
                    node,
                    last_included_index,
                    last_included_term,
                    key_count,
                } => {
                    self.stats.snapshots_taken += 1;
                    self.record_event(
                        TraceEventKind::Snapshot {
                            node,
                            installed: false,
                            last_included_index,
                            last_included_term,
                            key_count,
                        },
                        true,
                    );
                }
                NodeEvent::SnapshotInstalled {
                    node,
                    last_included_index,
                    last_included_term,
                    key_count,
                } => {
                    self.stats.snapshots_installed += 1;
                    self.record_event(
                        TraceEventKind::Snapshot {
                            node,
                            installed: true,
                            last_included_index,
                            last_included_term,
                            key_count,
                        },
                        true,
                    );
                }
                NodeEvent::StaleReadServed { .. } => {
                    self.stats.stale_reads_served += 1;
                }
            }
        }

        for msg in out.messages {
            self.send_rpc(msg);
        }

        for reply in out.replies {
            self.route_client_reply(reply);
        }
    }

    fn send_rpc(&mut self, msg: OutboundMessage) {
        let msg_id = self.next_msg_id;
        self.next_msg_id += 1;
        self.stats.rpcs_sent += 1;

        let family = msg.payload.family().to_string();
        let label = msg.payload.label().to_string();
        let term = msg.payload.term();
        let is_heartbeat = msg.payload.is_heartbeat();
        let summary = msg.payload.summary();

        if self.is_blocked(msg.from, msg.to) {
            self.stats.rpcs_dropped += 1;
            self.record_event(
                TraceEventKind::RpcSend {
                    msg_id,
                    from: msg.from,
                    to: msg.to,
                    family: family.clone(),
                    label: label.clone(),
                    term,
                    is_heartbeat,
                    deliver_time: self.now + 12,
                    status: "dropped".to_string(),
                    summary,
                    duplicated: false,
                },
                false,
            );
            self.record_event(
                TraceEventKind::RpcDrop {
                    msg_id,
                    from: msg.from,
                    to: msg.to,
                    family,
                    label,
                    term,
                    reason: "partition".to_string(),
                },
                false,
            );
            return;
        }

        if self.rng.gen_bool_bps(self.config.faults.drop_bps()) {
            self.stats.rpcs_dropped += 1;
            self.record_event(
                TraceEventKind::RpcSend {
                    msg_id,
                    from: msg.from,
                    to: msg.to,
                    family: family.clone(),
                    label: label.clone(),
                    term,
                    is_heartbeat,
                    deliver_time: self.now + 14,
                    status: "dropped".to_string(),
                    summary,
                    duplicated: false,
                },
                false,
            );
            self.record_event(
                TraceEventKind::RpcDrop {
                    msg_id,
                    from: msg.from,
                    to: msg.to,
                    family,
                    label,
                    term,
                    reason: "packet_loss".to_string(),
                },
                false,
            );
            return;
        }

        let base_delay = self.rng.gen_range_u64(6, self.config.faults.max_delay());
        let extra_reorder = if self
            .rng
            .gen_bool_bps(self.config.faults.reorder_spike_bps())
        {
            self.rng.gen_range_u64(25, 95)
        } else {
            0
        };
        let slow = self.slow_mult[msg.from].max(self.slow_mult[msg.to]);
        let delay = (base_delay + extra_reorder) * slow;
        let deliver_time = self.now + delay;

        let expected_crc = rpc_wire_crc(msg.from, msg.to, &msg.payload);
        let corrupt = self.rng.gen_bool_bps(self.config.faults.corrupt_bps());
        let actual_crc = if corrupt {
            let bit = self.rng.next_usize(32) as u32;
            expected_crc ^ (1u32 << bit)
        } else {
            expected_crc
        };
        let duplicated = !corrupt && self.rng.gen_bool_bps(self.config.faults.dup_bps());

        let status = if corrupt {
            "corrupted"
        } else if duplicated {
            "duplicated"
        } else {
            "delivered"
        };

        self.record_event(
            TraceEventKind::RpcSend {
                msg_id,
                from: msg.from,
                to: msg.to,
                family: family.clone(),
                label: label.clone(),
                term,
                is_heartbeat,
                deliver_time,
                status: status.to_string(),
                summary,
                duplicated,
            },
            false,
        );

        self.push_event(
            deliver_time,
            SimEvent::DeliverRpc {
                msg_id,
                from: msg.from,
                to: msg.to,
                payload: msg.payload.clone(),
                expected_crc,
                actual_crc,
            },
        );

        if duplicated {
            self.stats.rpcs_duplicated += 1;
            let dup_id = self.next_msg_id;
            self.next_msg_id += 1;
            let dup_delay = delay + self.rng.gen_range_u64(10, 55);
            self.record_event(
                TraceEventKind::RpcDup {
                    msg_id: dup_id,
                    from: msg.from,
                    to: msg.to,
                    family,
                    label,
                    term,
                },
                false,
            );
            self.push_event(
                self.now + dup_delay,
                SimEvent::DeliverRpc {
                    msg_id: dup_id,
                    from: msg.from,
                    to: msg.to,
                    payload: msg.payload,
                    expected_crc,
                    actual_crc: expected_crc,
                },
            );
        }
    }

    fn on_client_tick(&mut self, client_idx: usize) {
        if self.clients[client_idx].in_flight.is_some() {
            return;
        }
        let key_idx = self.rng.next_usize(self.config.keys.len());
        let key = self.config.keys[key_idx].clone();
        let roll = self.rng.next_usize(100);
        let op = if roll < 35 {
            let v = format!("v{}", self.rng.next_usize(9) + 1);
            KvOp::Put {
                key: key.clone(),
                value: v,
            }
        } else if roll < 68 {
            KvOp::Get { key: key.clone() }
        } else if roll < 82 {
            KvOp::Delete { key: key.clone() }
        } else {
            let exp = if self.rng.gen_bool_bps(3000) {
                None
            } else {
                Some(format!("v{}", self.rng.next_usize(5) + 1))
            };
            let new_val = format!("c{}", self.rng.next_usize(9) + 1);
            KvOp::Cas {
                key: key.clone(),
                expected: exp,
                new_value: new_val,
            }
        };

        let op_id = self.history.len();
        let client_id = self.clients[client_idx].client_id;
        let kind = to_op_kind(&op);
        let label = kind.short_label();

        self.history.push(HistoryOp {
            id: op_id,
            client_id,
            key: key.clone(),
            invoke_time: self.now,
            complete_time: None,
            kind,
            result: None,
        });
        self.stats.client_ops_invoked += 1;

        let req_id = self.next_req_id;
        self.next_req_id += 1;
        self.clients[client_idx].in_flight = Some(InFlightOp {
            op_id,
            req_id,
            op,
            retries: 0,
            indeterminate: false,
        });

        let target = self.pick_target(client_idx);
        self.record_event(
            TraceEventKind::ClientInvoke {
                op_id,
                client_id,
                target,
                key,
                label,
            },
            false,
        );
        self.dispatch_client_attempt(client_idx, target);
    }

    fn dispatch_client_attempt(&mut self, client_idx: usize, target: NodeId) {
        let (client_id, seq, op_id, req_id, op) = {
            let c = &self.clients[client_idx];
            let inf = match &c.in_flight {
                Some(x) => x,
                None => return,
            };
            (c.client_id, c.seq, inf.op_id, inf.req_id, inf.op.clone())
        };

        // Timeout fires if target is crashed, partitioned, or reply is slow.
        self.push_event(
            self.now + 240,
            SimEvent::ClientTimeout {
                client_idx,
                op_id,
                req_id,
            },
        );

        if !self.alive[target] {
            return;
        }
        let out = self.nodes[target].handle_client_request(
            ClientRequest {
                req_id,
                client_id,
                seq,
                op,
            },
            self.now,
        );
        self.process_node_output(out);
    }

    fn route_client_reply(&mut self, reply: ClientReply) {
        let mut matched = None;
        for (idx, c) in self.clients.iter().enumerate() {
            if let Some(inf) = &c.in_flight {
                if inf.req_id == reply.req_id {
                    matched = Some((idx, inf.op_id));
                    break;
                }
            }
        }
        if let Some((client_idx, op_id)) = matched {
            let delay = self.rng.gen_range_u64(3, 14);
            self.push_event(
                self.now + delay,
                SimEvent::DeliverClientReply {
                    client_idx,
                    op_id,
                    reply,
                },
            );
        }
    }

    fn on_client_reply(&mut self, client_idx: usize, op_id: usize, reply: ClientReply) {
        let still_active = self.clients[client_idx]
            .in_flight
            .as_ref()
            .map(|i| i.op_id == op_id)
            .unwrap_or(false);
        if !still_active {
            return;
        }

        match reply.outcome {
            ClientOutcome::Applied(res) => {
                let op_res = to_op_result(&res);
                let result_label = op_res.short_label();
                let (key, label, client_id) = {
                    let h = &mut self.history[op_id];
                    h.complete_time = Some(self.now);
                    h.result = Some(op_res);
                    (h.key.clone(), h.kind.short_label(), h.client_id)
                };
                self.stats.client_ops_completed += 1;
                self.clients[client_idx].leader_hint = Some(reply.from);
                self.clients[client_idx].seq += 1;
                self.clients[client_idx].in_flight = None;

                self.record_event(
                    TraceEventKind::ClientComplete {
                        op_id,
                        client_id,
                        from: reply.from,
                        key,
                        label,
                        result: result_label,
                    },
                    false,
                );

                let next_wait = self.rng.gen_range_u64(65, 165);
                self.push_event(self.now + next_wait, SimEvent::ClientTick { client_idx });
            }
            ClientOutcome::RejectedNotLeader { leader_hint } => {
                self.clients[client_idx].leader_hint = leader_hint;
                let mut retire = false;
                let next_req = self.next_req_id;
                if let Some(inf) = &mut self.clients[client_idx].in_flight {
                    if inf.retries >= 8 {
                        retire = true;
                    } else {
                        inf.retries += 1;
                        inf.req_id = next_req;
                        self.next_req_id += 1;
                    }
                }
                if retire {
                    self.retire_client_op(client_idx);
                } else {
                    let target = leader_hint
                        .filter(|&l| l != reply.from && self.alive[l])
                        .unwrap_or_else(|| self.next_alive_after(reply.from));
                    self.dispatch_client_attempt(client_idx, target);
                }
            }
            ClientOutcome::Indeterminate { leader_hint } => {
                self.clients[client_idx].leader_hint = leader_hint;
                let mut retire = false;
                let next_req = self.next_req_id;
                if let Some(inf) = &mut self.clients[client_idx].in_flight {
                    inf.indeterminate = true;
                    if inf.retries >= 8 {
                        retire = true;
                    } else {
                        inf.retries += 1;
                        inf.req_id = next_req;
                        self.next_req_id += 1;
                    }
                }
                if retire {
                    self.retire_client_op(client_idx);
                } else {
                    let target = leader_hint
                        .filter(|&l| self.alive[l])
                        .unwrap_or_else(|| self.next_alive_after(reply.from));
                    self.dispatch_client_attempt(client_idx, target);
                }
            }
        }
    }

    fn on_client_timeout(&mut self, client_idx: usize, op_id: usize, req_id: u64) {
        let matches = self.clients[client_idx]
            .in_flight
            .as_ref()
            .map(|i| i.op_id == op_id && i.req_id == req_id)
            .unwrap_or(false);
        if !matches {
            return;
        }
        let mut retire = false;
        let next_req = self.next_req_id;
        if let Some(inf) = &mut self.clients[client_idx].in_flight {
            inf.indeterminate = true;
            if inf.retries >= 6 {
                retire = true;
            } else {
                inf.retries += 1;
                inf.req_id = next_req;
                self.next_req_id += 1;
            }
        }
        if retire {
            self.retire_client_op(client_idx);
        } else {
            let target = self.pick_target_rotated(client_idx);
            self.dispatch_client_attempt(client_idx, target);
        }
    }

    fn retire_client_op(&mut self, client_idx: usize) {
        // Leave `history[op_id]` open/indeterminate, and rotate `client_id` so subsequent
        // ops never violate Raft's monotonic per-session sequence invariant.
        self.clients[client_idx].in_flight = None;
        self.clients[client_idx].client_id = self.next_client_id;
        self.next_client_id += 1;
        self.clients[client_idx].seq = 1;
        let wait = self.rng.gen_range_u64(80, 180);
        self.push_event(self.now + wait, SimEvent::ClientTick { client_idx });
    }

    fn pick_target(&mut self, client_idx: usize) -> NodeId {
        if let Some(h) = self.clients[client_idx].leader_hint {
            if self.alive[h] {
                return h;
            }
        }
        if let Some(l) = self.find_current_leader() {
            return l;
        }
        self.rng.next_usize(self.config.nodes)
    }

    fn pick_target_rotated(&mut self, client_idx: usize) -> NodeId {
        let start = self.rng.next_usize(self.config.nodes);
        for offset in 0..self.config.nodes {
            let cand = (start + offset) % self.config.nodes;
            if self.alive[cand] {
                self.clients[client_idx].leader_hint = Some(cand);
                return cand;
            }
        }
        start
    }

    fn next_alive_after(&self, current: NodeId) -> NodeId {
        for offset in 1..=self.config.nodes {
            let cand = (current + offset) % self.config.nodes;
            if self.alive[cand] {
                return cand;
            }
        }
        current
    }

    fn find_current_leader(&self) -> Option<NodeId> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(i, n)| self.alive[*i] && n.role == Role::Leader)
            .max_by_key(|(_, n)| n.current_term)
            .map(|(i, _)| i)
    }

    fn inject_random_fault(&mut self) {
        let n = self.config.nodes;
        let roll = self.rng.next_usize(100);
        if roll < 38 {
            // Symmetric split-brain partition.
            let mut order: Vec<NodeId> = (0..n).collect();
            self.rng.shuffle(&mut order);
            let split = self.rng.gen_range_u64(1, (n / 2).max(1) as u64) as usize;
            let mut group_a = order[..split].to_vec();
            let mut group_b = order[split..].to_vec();
            group_a.sort_unstable();
            group_b.sort_unstable();
            let pid = self.next_partition_id;
            self.next_partition_id += 1;
            let duration = self.rng.gen_range_u64(320, 680);
            self.apply_partition(pid, "symmetric", &group_a, &group_b, duration);
        } else if roll < 60 {
            // Asymmetric one-way partition isolating a node's outbound or inbound links.
            let victim = self.rng.next_usize(n);
            let mut others: Vec<NodeId> = (0..n).filter(|&i| i != victim).collect();
            self.rng.shuffle(&mut others);
            let cut = self.rng.gen_range_u64(1, others.len().max(1) as u64) as usize;
            let subset = others[..cut].to_vec();
            let pid = self.next_partition_id;
            self.next_partition_id += 1;
            let duration = self.rng.gen_range_u64(280, 560);
            self.apply_partition(pid, "asymmetric", &[victim], &subset, duration);
        } else if roll < 86 {
            // Crash & restart with WAL reload (and occasional torn unsynced tail).
            let alive_nodes: Vec<NodeId> = (0..n).filter(|&i| self.alive[i]).collect();
            if alive_nodes.len() > 1 {
                let target = alive_nodes[self.rng.next_usize(alive_nodes.len())];
                let down = self.rng.gen_range_u64(240, 520);
                let inject_torn = self.rng.gen_bool_bps(6500);
                self.crash_node(target, down, inject_torn);
            }
        } else {
            // Gray failure (slow node).
            let target = self.rng.next_usize(n);
            if self.slow_mult[target] == 1 {
                let mult = self.rng.gen_range_u64(3, 5);
                let duration = self.rng.gen_range_u64(320, 600);
                self.slow_mult[target] = mult;
                self.stats.gray_failures += 1;
                self.record_event(
                    TraceEventKind::GrayFailureStart {
                        node: target,
                        multiplier: mult,
                        duration,
                    },
                    true,
                );
                self.push_event(
                    self.now + duration,
                    SimEvent::EndGrayFailure { node: target },
                );
            }
        }
    }

    fn apply_partition(
        &mut self,
        partition_id: u64,
        mode: &str,
        group_a: &[NodeId],
        group_b: &[NodeId],
        duration: u64,
    ) {
        let mut edges = Vec::new();
        for &a in group_a {
            for &b in group_b {
                self.blocked_edges[a][b] += 1;
                edges.push((a, b));
                if mode == "symmetric" {
                    self.blocked_edges[b][a] += 1;
                    edges.push((b, a));
                }
            }
        }
        self.stats.partitions += 1;
        self.record_event(
            TraceEventKind::PartitionStart {
                partition_id,
                mode: mode.to_string(),
                group_a: group_a.to_vec(),
                group_b: group_b.to_vec(),
                duration,
            },
            true,
        );
        self.push_event(
            self.now + duration,
            SimEvent::HealPartition {
                partition_id,
                mode: mode.to_string(),
                edges,
            },
        );
    }

    fn crash_node(&mut self, node: NodeId, down_duration: u64, inject_torn_wal: bool) {
        if !self.alive[node] {
            return;
        }
        self.alive[node] = false;
        self.node_gen[node] += 1;
        let term = self.nodes[node].current_term;
        let unsynced_lost;
        let mut torn_bytes = 0usize;

        if inject_torn_wal {
            // Simulate an un-fsynced trailing frame torn mid-write during power failure.
            let next_idx = self.nodes[node].last_log_index() + 1;
            let (_, frame_len) = self.nodes[node].wal.append(&WalRecord::AppendEntry {
                index: next_idx,
                term,
                payload: b"unsynced-inflight-entry".to_vec(),
            });
            let keep_partial = (frame_len / 2).max(5);
            unsynced_lost = self.nodes[node].wal.simulate_power_loss(keep_partial);
            torn_bytes = keep_partial;
        } else {
            unsynced_lost = self.nodes[node].wal.simulate_power_loss(0);
        }

        self.stats.crashes += 1;
        self.record_event(
            TraceEventKind::NodeCrash {
                node,
                term,
                unsynced_lost,
                torn_bytes,
            },
            true,
        );
        self.push_event(self.now + down_duration, SimEvent::RestartNode { node });
    }

    fn restart_node(&mut self, node: NodeId) {
        let mut rec_rng = Rng::new(derive_seed(
            self.config.seed,
            (0x9000 + self.now) ^ node as u64,
        ));
        let report = self.nodes[node].recover_from_wal(self.now, &mut rec_rng);
        self.alive[node] = true;
        self.node_gen[node] += 1;
        let gen = self.node_gen[node];
        self.stats.restarts += 1;
        self.stats.torn_bytes_recovered += report.truncated_bytes;

        self.record_event(
            TraceEventKind::NodeRestart {
                node,
                term: self.nodes[node].current_term,
                valid_records: report.valid_records,
                truncated_bytes: report.truncated_bytes,
                snapshot_index: self.nodes[node].snapshot_index,
                log_len: self.nodes[node].entries.len(),
            },
            true,
        );
        if report.truncated_bytes > 0 || report.crc_errors > 0 {
            self.record_event(
                TraceEventKind::WalRecover {
                    node,
                    truncated_bytes: report.truncated_bytes,
                    crc_errors: report.crc_errors,
                    valid_records: report.valid_records,
                },
                false,
            );
        }
        self.push_event(
            self.now + 15,
            SimEvent::NodeTick {
                node,
                generation: gen,
            },
        );
    }

    fn record_violation(&mut self, kind: InvariantKind, detail: String) {
        if self.violation.is_none() {
            self.violation = Some(InvariantViolation {
                kind,
                time: self.now,
                seq: self.stats.events_processed as u64,
                detail,
            });
        }
    }

    fn check_invariants(&mut self) {
        if self.violation.is_some() {
            return;
        }
        self.stats.invariant_checks += 1;

        // 1. Election Safety: at most one active leader per term.
        let mut active_leaders: BTreeMap<Term, NodeId> = BTreeMap::new();
        for (id, node) in self.nodes.iter().enumerate() {
            if self.alive[id] && node.role == Role::Leader {
                if let Some(&other) = active_leaders.get(&node.current_term) {
                    if other != id {
                        self.record_violation(
                            InvariantKind::ElectionSafety,
                            format!(
                                "active leaders {other} and {id} share term {}",
                                node.current_term
                            ),
                        );
                        return;
                    }
                }
                active_leaders.insert(node.current_term, id);
            }
        }

        // 2. Log Matching: matching (index, term) implies identical prefix across all nodes.
        let n = self.nodes.len();
        for i in 0..n {
            for j in (i + 1)..n {
                let a = &self.nodes[i];
                let b = &self.nodes[j];
                let start = a.snapshot_index.max(b.snapshot_index);
                let end = a.last_log_index().min(b.last_log_index());
                let mut matched_high = false;
                for idx in (start..=end).rev() {
                    let ta = a.term_at(idx);
                    let tb = b.term_at(idx);
                    if ta.is_some() && ta == tb {
                        matched_high = true;
                    }
                    if matched_high && ta != tb {
                        self.record_violation(
                            InvariantKind::LogMatching,
                            format!(
                                "nodes {i} and {j} matched at higher index but diverged at index {idx}: {ta:?} vs {tb:?}"
                            ),
                        );
                        return;
                    }
                    if matched_high && idx > start {
                        if let (Some(ea), Some(eb)) = (a.entry_at(idx), b.entry_at(idx)) {
                            if ea.term != eb.term || ea.command != eb.command {
                                self.record_violation(
                                    InvariantKind::LogMatching,
                                    format!(
                                        "nodes {i} and {j} have divergent commands at index {idx}"
                                    ),
                                );
                                return;
                            }
                        }
                    }
                }
            }
        }

        // 3. Leader Completeness: every committed entry is present in every active leader's log or snapshot.
        for (&_term, &leader_id) in &active_leaders {
            let leader = &self.nodes[leader_id];
            for (&idx, (cterm, ccmd)) in &self.committed_entries {
                if leader.current_term < *cterm {
                    continue;
                }
                if idx <= leader.snapshot_index {
                    continue;
                }
                match leader.entry_at(idx) {
                    Some(e) if e.term == *cterm && &e.command == ccmd => {}
                    other => {
                        self.record_violation(
                            InvariantKind::LeaderCompleteness,
                            format!(
                                "leader {leader_id} (T{}) missing committed entry {idx}@T{cterm} ({}): found {other:?}",
                                leader.current_term,
                                ccmd.short_label()
                            ),
                        );
                        return;
                    }
                }
            }
        }

        // 4. State Machine Safety is continuously checked on every `EntryApplied` event.

        // 5. WAL Integrity: durable `fsync`ed prefix of every node verifies CRC32-IEEE cleanly.
        for (id, node) in self.nodes.iter().enumerate() {
            if let Err(err) = node.verify_wal_integrity() {
                self.record_violation(
                    InvariantKind::WalIntegrity,
                    format!("node {id} synced WAL corrupted: {err}"),
                );
                return;
            }
        }
    }
}

/// Executes a single deterministic simulation using the supplied configuration.
pub fn run_simulation(config: &SimConfig) -> SimResult {
    let mut sim = Simulator::new(config.clone());
    sim.seed_initial_events(true, true);
    sim.run()
}

/// Generates 3 curated, dramatic scenarios for the interactive HTML trace explorer.
pub fn run_demo_scenarios() -> Vec<SimResult> {
    // Scenario 1: Split-Brain Partition & Heal (with PreVote comparison & ReadIndex).
    let mut c1 = SimConfig::new(2026, 5, 520, FaultProfile::Light);
    c1.scenario_name = "Split-Brain Partition & Heal".to_string();
    c1.scenario_desc =
        "5-node cluster undergoes a symmetric 2|3 split-brain partition, elects a new majority leader, serves quorum-confirmed ReadIndex reads, and heals cleanly with fast conflict_term log backup.".to_string();
    c1.pre_vote = true;
    c1.client_count = 3;
    let mut s1 = Simulator::new(c1);
    s1.seed_initial_events(false, true);
    s1.push_event(
        520,
        SimEvent::ScriptPartition {
            partition_id: 1,
            mode: "symmetric".to_string(),
            group_a: vec![0, 1],
            group_b: vec![2, 3, 4],
            duration: 650,
        },
    );
    s1.push_event(
        1420,
        SimEvent::ScriptPartition {
            partition_id: 2,
            mode: "asymmetric".to_string(),
            group_a: vec![2],
            group_b: vec![3, 4],
            duration: 380,
        },
    );
    s1.push_event(
        820,
        SimEvent::ScriptGrayFailure {
            node: 4,
            multiplier: 3,
            duration: 460,
        },
    );
    let r1 = s1.run();

    // Scenario 2: Cascading Crash + Torn WAL Recovery.
    let mut c2 = SimConfig::new(7331, 5, 560, FaultProfile::Light);
    c2.scenario_name = "Cascading Crash & Torn WAL".to_string();
    c2.scenario_desc =
        "Successive power failures crash two Raft nodes mid-write, leaving partial un-fsynced WAL frames that recover via CRC32-IEEE truncation without losing a single committed entry.".to_string();
    c2.pre_vote = false;
    c2.client_count = 3;
    let mut s2 = Simulator::new(c2);
    s2.seed_initial_events(false, true);
    s2.push_event(
        480,
        SimEvent::ScriptCrash {
            node: 0,
            down_duration: 430,
            inject_torn_wal: true,
        },
    );
    s2.push_event(
        760,
        SimEvent::ScriptCrash {
            node: 2,
            down_duration: 390,
            inject_torn_wal: true,
        },
    );
    s2.push_event(
        1340,
        SimEvent::ScriptCrash {
            node: 1,
            down_duration: 340,
            inject_torn_wal: true,
        },
    );
    s2.push_event(
        1080,
        SimEvent::ScriptPartition {
            partition_id: 1,
            mode: "symmetric".to_string(),
            group_a: vec![3],
            group_b: vec![0, 1, 2, 4],
            duration: 360,
        },
    );
    let r2 = s2.run();

    // Scenario 3: Snapshot Compaction & Catch-Up Storm.
    let mut c3 = SimConfig::new(4242, 5, 620, FaultProfile::Light);
    c3.scenario_name = "Snapshot Compaction Storm".to_string();
    c3.scenario_desc =
        "Node 4 is isolated while a burst of KV writes triggers WAL compaction and snapshots across the majority. On heal, InstallSnapshot rapidly brings the lagging follower current.".to_string();
    c3.pre_vote = true;
    c3.snapshot_threshold = 8;
    c3.client_count = 3;
    let mut s3 = Simulator::new(c3);
    s3.seed_initial_events(false, true);
    s3.push_event(
        420,
        SimEvent::ScriptPartition {
            partition_id: 1,
            mode: "symmetric".to_string(),
            group_a: vec![4],
            group_b: vec![0, 1, 2, 3],
            duration: 720,
        },
    );
    s3.push_event(
        520,
        SimEvent::ScriptBurstWrites {
            count: 14,
            key: "alpha".to_string(),
        },
    );
    s3.push_event(
        780,
        SimEvent::ScriptBurstWrites {
            count: 10,
            key: "beta".to_string(),
        },
    );
    s3.push_event(
        920,
        SimEvent::ScriptGrayFailure {
            node: 3,
            multiplier: 4,
            duration: 420,
        },
    );
    let r3 = s3.run();

    vec![r1, r2, r3]
}

/// Ablation 1: Disabling `ReadIndex` allows an isolated old leader to serve stale reads.
pub fn run_ablation_stale_read() -> AblationReport {
    let safe_result = execute_stale_read_scenario(true);
    let buggy_result = execute_stale_read_scenario(false);
    AblationReport {
        name: "Disabled ReadIndex (Stale Read)".to_string(),
        description:
            "Old leader L0 is partitioned after Put(x=v1). Majority elects a new leader and commits Put(x=v2). Client reads x from isolated L0 before L0 discovers the higher term.".to_string(),
        safe_result,
        buggy_result,
    }
}

fn execute_stale_read_scenario(enable_read_index: bool) -> SimResult {
    let mut cfg = SimConfig::new(101, 3, 400, FaultProfile::None);
    cfg.enable_read_index = enable_read_index;
    cfg.client_count = 0;
    cfg.scenario_name = if enable_read_index {
        "ReadIndex ON".to_string()
    } else {
        "ReadIndex OFF (Bug)".to_string()
    };

    let mut sim = Simulator::new(cfg);
    // Let node 0 become leader deterministically by giving it the earliest deadline.
    sim.nodes[0].election_deadline = 25;
    sim.nodes[1].election_deadline = 450;
    sim.nodes[2].election_deadline = 500;
    for id in 0..3 {
        sim.push_event(
            25 + id as u64,
            SimEvent::NodeTick {
                node: id,
                generation: 0,
            },
        );
    }

    // Drive cluster until node 0 is leader in term 1.
    while sim.now < 120 {
        if let Some(ev) = sim.queue.pop() {
            sim.now = ev.time;
            sim.stats.events_processed += 1;
            sim.handle_event(ev.payload);
        } else {
            break;
        }
    }

    let old_leader = sim.find_current_leader().unwrap_or(0);
    // Step 1: Commit Put("x", "v1") on old_leader.
    submit_sync_op(
        &mut sim,
        old_leader,
        1,
        1,
        KvOp::Put {
            key: "x".to_string(),
            value: "v1".to_string(),
        },
        140,
    );

    // Step 2: Partition old_leader away from the other 2 nodes.
    let majority: Vec<NodeId> = (0..3).filter(|&i| i != old_leader).collect();
    sim.apply_partition(1, "symmetric", &[old_leader], &majority, 1200);

    // Advance until majority elects a new leader.
    let target_t = sim.now + 420;
    while let Some(ev) = sim.queue.peek() {
        if ev.time > target_t {
            break;
        }
        let ev = sim.queue.pop().unwrap();
        sim.now = ev.time;
        sim.stats.events_processed += 1;
        sim.handle_event(ev.payload);
    }
    let new_leader = majority
        .iter()
        .copied()
        .find(|&id| sim.nodes[id].role == Role::Leader)
        .unwrap_or(majority[0]);

    // Step 3: Commit Put("x", "v2") on new_leader (completes strictly before Step 4!).
    submit_sync_op(
        &mut sim,
        new_leader,
        2,
        1,
        KvOp::Put {
            key: "x".to_string(),
            value: "v2".to_string(),
        },
        200,
    );

    // Step 4: Client issues Get("x") directly to isolated old_leader.
    submit_sync_op(
        &mut sim,
        old_leader,
        3,
        1,
        KvOp::Get {
            key: "x".to_string(),
        },
        160,
    );

    sim.stats.virtual_duration = sim.now;
    let linearizability = check_linearizability(&sim.history);
    let final_snapshots = sim.snapshot_cluster();
    let trace_hash = sim.hasher.finish_hex();

    SimResult {
        config: sim.config,
        stats: sim.stats,
        trace: sim.trace,
        history: sim.history,
        linearizability,
        violation: sim.violation,
        trace_hash,
        final_snapshots,
    }
}

/// Ablation 2: Disabling `(client_id, seq)` idempotency causes a retried `CAS` to apply twice.
pub fn run_ablation_duplicate_write() -> AblationReport {
    let safe_result = execute_duplicate_write_scenario(true);
    let buggy_result = execute_duplicate_write_scenario(false);
    AblationReport {
        name: "Disabled Client Idempotency (Duplicate CAS)".to_string(),
        description:
            "Client C1's CAS(x: 0->1) commits and is observed as '1' by C2, then its reply is lost. C3 overwrites Put(x=0). C1 retries the identical (client_id=1, seq=1) CAS; without deduplication it flips x back to '1'.".to_string(),
        safe_result,
        buggy_result,
    }
}

fn execute_duplicate_write_scenario(enable_idempotency: bool) -> SimResult {
    let mut cfg = SimConfig::new(202, 3, 400, FaultProfile::None);
    cfg.enable_idempotency = enable_idempotency;
    cfg.client_count = 0;
    cfg.scenario_name = if enable_idempotency {
        "Idempotency ON".to_string()
    } else {
        "Idempotency OFF (Bug)".to_string()
    };

    let mut sim = Simulator::new(cfg);
    sim.nodes[0].election_deadline = 25;
    sim.nodes[1].election_deadline = 450;
    sim.nodes[2].election_deadline = 500;
    for id in 0..3 {
        sim.push_event(
            25 + id as u64,
            SimEvent::NodeTick {
                node: id,
                generation: 0,
            },
        );
    }

    while sim.now < 120 {
        if let Some(ev) = sim.queue.pop() {
            sim.now = ev.time;
            sim.stats.events_processed += 1;
            sim.handle_event(ev.payload);
        } else {
            break;
        }
    }
    let leader = sim.find_current_leader().unwrap_or(0);

    // 1. Seed x = "0".
    submit_sync_op(
        &mut sim,
        leader,
        10,
        1,
        KvOp::Put {
            key: "x".to_string(),
            value: "0".to_string(),
        },
        100,
    );

    // 2. Client 1 invokes CAS(x: "0" -> "1") with (client_id=1, seq=1). Reply is dropped!
    let cas_op_id = sim.history.len();
    let cas_invoke = sim.now + 5;
    sim.history.push(HistoryOp {
        id: cas_op_id,
        client_id: 1,
        key: "x".to_string(),
        invoke_time: cas_invoke,
        complete_time: None,
        kind: OperationKind::Cas {
            expected: Some("0".to_string()),
            new_value: "1".to_string(),
        },
        result: None,
    });
    sim.now = cas_invoke;
    let out = sim.nodes[leader].handle_client_request(
        ClientRequest {
            req_id: 9001,
            client_id: 1,
            seq: 1,
            op: KvOp::Cas {
                key: "x".to_string(),
                expected: Some("0".to_string()),
                new_value: "1".to_string(),
            },
        },
        sim.now,
    );
    // Route RPCs but intentionally drop the client reply to simulate lost ACK.
    for msg in out.messages {
        sim.send_rpc(msg);
    }
    let pump_end = sim.now + 100;
    pump_until(&mut sim, pump_end);

    // 3. Client 2 reads x -> observes "1" (pins C1's single CAS before this Get!).
    submit_sync_op(
        &mut sim,
        leader,
        2,
        1,
        KvOp::Get {
            key: "x".to_string(),
        },
        100,
    );

    // 4. Client 3 writes Put("x", "0") strictly after C2's Get.
    submit_sync_op(
        &mut sim,
        leader,
        3,
        1,
        KvOp::Put {
            key: "x".to_string(),
            value: "0".to_string(),
        },
        100,
    );

    // 5. Client 1 retries the exact same (client_id=1, seq=1) CAS!
    sim.now += 10;
    let retry_out = sim.nodes[leader].handle_client_request(
        ClientRequest {
            req_id: 9002,
            client_id: 1,
            seq: 1,
            op: KvOp::Cas {
                key: "x".to_string(),
                expected: Some("0".to_string()),
                new_value: "1".to_string(),
            },
        },
        sim.now,
    );
    let mut cas_result = None;
    for r in retry_out.replies {
        if let ClientOutcome::Applied(res) = r.outcome {
            cas_result = Some(to_op_result(&res));
        }
    }
    for msg in retry_out.messages {
        sim.send_rpc(msg);
    }
    // Wait for replication and capture reply if produced asynchronously.
    let end_wait = sim.now + 100;
    while let Some(ev) = sim.queue.peek() {
        if ev.time > end_wait {
            break;
        }
        let ev = sim.queue.pop().unwrap();
        sim.now = ev.time;
        if let SimEvent::DeliverRpc {
            from,
            to,
            payload,
            expected_crc,
            actual_crc,
            ..
        } = ev.payload
        {
            if actual_crc == expected_crc && sim.alive[to] {
                let o = sim.nodes[to].handle_rpc(from, payload, sim.now, &mut sim.rng);
                for r in o.replies {
                    if r.req_id == 9002 {
                        if let ClientOutcome::Applied(res) = r.outcome {
                            cas_result = Some(to_op_result(&res));
                        }
                    }
                }
                for m in o.messages {
                    sim.send_rpc(m);
                }
            }
        } else {
            sim.handle_event(ev.payload);
        }
    }
    sim.history[cas_op_id].complete_time = Some(sim.now);
    sim.history[cas_op_id].result = cas_result;

    // 6. Client 4 reads x -> with idempotency ON sees "0"; with idempotency OFF sees "1"!
    submit_sync_op(
        &mut sim,
        leader,
        4,
        1,
        KvOp::Get {
            key: "x".to_string(),
        },
        100,
    );

    sim.stats.virtual_duration = sim.now;
    let linearizability = check_linearizability(&sim.history);
    let final_snapshots = sim.snapshot_cluster();
    let trace_hash = sim.hasher.finish_hex();

    SimResult {
        config: sim.config,
        stats: sim.stats,
        trace: sim.trace,
        history: sim.history,
        linearizability,
        violation: sim.violation,
        trace_hash,
        final_snapshots,
    }
}

fn submit_sync_op(
    sim: &mut Simulator,
    target: NodeId,
    client_id: u64,
    seq: u64,
    op: KvOp,
    max_wait: u64,
) {
    sim.now += 5;
    let op_id = sim.history.len();
    let req_id = sim.next_req_id;
    sim.next_req_id += 1;
    let key = op.key().to_string();
    sim.history.push(HistoryOp {
        id: op_id,
        client_id,
        key,
        invoke_time: sim.now,
        complete_time: None,
        kind: to_op_kind(&op),
        result: None,
    });
    sim.stats.client_ops_invoked += 1;

    let out = sim.nodes[target].handle_client_request(
        ClientRequest {
            req_id,
            client_id,
            seq,
            op,
        },
        sim.now,
    );
    let mut resolved = None;
    for r in out.replies {
        if r.req_id == req_id {
            if let ClientOutcome::Applied(res) = r.outcome {
                resolved = Some(to_op_result(&res));
            }
        }
    }
    for m in out.messages {
        sim.send_rpc(m);
    }

    let deadline = sim.now + max_wait;
    while resolved.is_none() {
        let peek_time = match sim.queue.peek() {
            Some(e) => e.time,
            None => break,
        };
        if peek_time > deadline {
            break;
        }
        let ev = sim.queue.pop().unwrap();
        sim.now = ev.time;
        sim.stats.events_processed += 1;
        if let SimEvent::DeliverRpc {
            from,
            to,
            payload,
            expected_crc,
            actual_crc,
            ..
        } = ev.payload
        {
            if actual_crc == expected_crc && sim.alive[to] {
                let step = sim.nodes[to].handle_rpc(from, payload, sim.now, &mut sim.rng);
                for r in step.replies {
                    if r.req_id == req_id {
                        if let ClientOutcome::Applied(res) = r.outcome {
                            resolved = Some(to_op_result(&res));
                        }
                    }
                }
                for m in step.messages {
                    sim.send_rpc(m);
                }
            }
        } else {
            sim.handle_event(ev.payload);
        }
    }

    if let Some(res) = resolved {
        sim.history[op_id].complete_time = Some(sim.now + 2);
        sim.history[op_id].result = Some(res);
        sim.stats.client_ops_completed += 1;
    }
}

fn pump_until(sim: &mut Simulator, end_time: u64) {
    while let Some(ev) = sim.queue.peek() {
        if ev.time > end_time {
            break;
        }
        let ev = sim.queue.pop().unwrap();
        sim.now = ev.time;
        sim.stats.events_processed += 1;
        sim.handle_event(ev.payload);
    }
}

fn rpc_wire_crc(from: NodeId, to: NodeId, payload: &RpcPayload) -> u32 {
    let summary = payload.summary();
    let mut bytes = Vec::with_capacity(32 + summary.len());
    bytes.extend_from_slice(&(from as u64).to_le_bytes());
    bytes.extend_from_slice(&(to as u64).to_le_bytes());
    bytes.extend_from_slice(&payload.term().to_le_bytes());
    bytes.extend_from_slice(payload.label().as_bytes());
    bytes.extend_from_slice(summary.as_bytes());
    crc32_ieee(&bytes)
}

fn to_op_kind(op: &KvOp) -> OperationKind {
    match op {
        KvOp::Put { value, .. } => OperationKind::Put {
            value: value.clone(),
        },
        KvOp::Get { .. } => OperationKind::Get,
        KvOp::Delete { .. } => OperationKind::Delete,
        KvOp::Cas {
            expected,
            new_value,
            ..
        } => OperationKind::Cas {
            expected: expected.clone(),
            new_value: new_value.clone(),
        },
    }
}

fn to_op_result(res: &KvResult) -> OperationResult {
    match res {
        KvResult::PutOk => OperationResult::PutOk,
        KvResult::Value(v) => OperationResult::GetValue(v.clone()),
        KvResult::DeleteOk => OperationResult::DeleteOk,
        KvResult::CasResult { swapped, current } => OperationResult::CasOutcome {
            swapped: *swapped,
            current: current.clone(),
        },
    }
}
