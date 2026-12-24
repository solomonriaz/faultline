//! Pure deterministic Raft consensus state machine.
//!
//! Contains zero threads, zero sockets, and zero wall-clock calls. All time advances
//! via explicit `now: u64` timestamps and randomness flows through [`Rng`].
//!
//! Implemented mechanisms:
//! - Leader election with randomized election timeouts
//! - Optional `PreVote` phase preventing disruptive elections from partitioned nodes
//! - `AppendEntries` with `conflict_term` / `conflict_index` fast log backup
//! - Current-term commit rule (Raft thesis §5.4.2)
//! - `InstallSnapshot` log compaction with persisted KV + client session table
//! - Linearizable `ReadIndex` confirmation (toggleable for ablation testing)
//! - KV state machine (`Put`, `Get`, `Delete`, `Cas`)
//! - Client session `(client_id, seq)` idempotency deduplication (toggleable for ablation)

use std::collections::{BTreeMap, BTreeSet};

use crate::prng::Rng;
use crate::wal::{RecoveryReport, Wal, WalError, WalLogEntry, WalRecord};

/// Logical cluster node identifier (`0..node_count`).
pub type NodeId = usize;
/// Monotonic Raft election term.
pub type Term = u64;
/// 1-based logical log index (`0` denotes empty log).
pub type LogIndex = u64;

/// Role of a Raft server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Follower => "follower",
            Self::Candidate => "candidate",
            Self::Leader => "leader",
        }
    }
}

/// Client KV operation submitted to the cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvOp {
    Put {
        key: String,
        value: String,
    },
    Get {
        key: String,
    },
    Delete {
        key: String,
    },
    Cas {
        key: String,
        expected: Option<String>,
        new_value: String,
    },
}

impl KvOp {
    pub fn key(&self) -> &str {
        match self {
            Self::Put { key, .. }
            | Self::Get { key }
            | Self::Delete { key }
            | Self::Cas { key, .. } => key,
        }
    }

    pub fn is_read(&self) -> bool {
        matches!(self, Self::Get { .. })
    }
}

/// Replicated command stored inside a Raft log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Noop,
    Put {
        key: String,
        value: String,
    },
    Get {
        key: String,
    },
    Delete {
        key: String,
    },
    Cas {
        key: String,
        expected: Option<String>,
        new_value: String,
    },
}

impl Command {
    pub fn from_kv_op(op: &KvOp) -> Self {
        match op {
            KvOp::Put { key, value } => Self::Put {
                key: key.clone(),
                value: value.clone(),
            },
            KvOp::Get { key } => Self::Get { key: key.clone() },
            KvOp::Delete { key } => Self::Delete { key: key.clone() },
            KvOp::Cas {
                key,
                expected,
                new_value,
            } => Self::Cas {
                key: key.clone(),
                expected: expected.clone(),
                new_value: new_value.clone(),
            },
        }
    }

    /// Short human-readable summary for trace inspection.
    pub fn short_label(&self) -> String {
        match self {
            Self::Noop => "NOOP".to_string(),
            Self::Put { key, value } => format!("PUT({key}={value})"),
            Self::Get { key } => format!("GET({key})"),
            Self::Delete { key } => format!("DEL({key})"),
            Self::Cas {
                key,
                expected,
                new_value,
            } => {
                let exp = expected.as_deref().unwrap_or("NONE");
                format!("CAS({key}:{exp}->{new_value})")
            }
        }
    }
}

/// Deterministic state-machine result for a KV command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvResult {
    PutOk,
    Value(Option<String>),
    DeleteOk,
    CasResult {
        swapped: bool,
        current: Option<String>,
    },
}

/// Cached client session entry enforcing exact-once execution across retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEntry {
    pub last_seq: u64,
    pub last_result: KvResult,
}

/// Request delivered from a client to a Raft node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRequest {
    pub req_id: u64,
    pub client_id: u64,
    pub seq: u64,
    pub op: KvOp,
}

/// Outcome returned by a Raft node for a client request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientOutcome {
    /// Request definitely executed and linearized with `result`.
    Applied(KvResult),
    /// Rejected immediately before appending (guaranteed not executed).
    RejectedNotLeader { leader_hint: Option<NodeId> },
    /// Node stepped down or lost leadership while request may have been replicated.
    Indeterminate { leader_hint: Option<NodeId> },
}

/// Reply emitted by a Raft node to the simulator's client layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientReply {
    pub req_id: u64,
    pub from: NodeId,
    pub outcome: ClientOutcome,
}

/// Single entry in the Raft replicated log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub index: LogIndex,
    pub term: Term,
    pub client_id: u64,
    pub seq: u64,
    pub command: Command,
}

/// Tuning and ablation flags for a Raft node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftConfig {
    pub node_count: usize,
    pub election_timeout_min: u64,
    pub election_timeout_max: u64,
    pub heartbeat_interval: u64,
    /// Enable the `PreVote` phase to curb disruptive elections after partitions.
    pub pre_vote: bool,
    /// Enable quorum `ReadIndex` confirmation for linearizable reads.
    /// Set to `false` only to reproduce stale-read violations during ablation tests.
    pub enable_read_index: bool,
    /// Enable `(client_id, seq)` idempotency deduplication.
    /// Set to `false` only to reproduce duplicate-execution bugs during ablation tests.
    pub enable_idempotency: bool,
    /// Number of newly applied entries above `snapshot_index` before triggering compaction.
    pub snapshot_threshold: usize,
    /// Maximum entries sent per `AppendEntries` RPC.
    pub max_append_entries: usize,
}

impl RaftConfig {
    /// Constructs a production-safe default configuration for `node_count` servers.
    pub fn default_for(node_count: usize) -> Self {
        Self {
            node_count,
            election_timeout_min: 150,
            election_timeout_max: 300,
            heartbeat_interval: 50,
            pre_vote: false,
            enable_read_index: true,
            enable_idempotency: true,
            snapshot_threshold: 18,
            max_append_entries: 16,
        }
    }
}

/// Network RPC payloads exchanged between Raft nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcPayload {
    PreVoteRequest {
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
    },
    PreVoteResponse {
        term: Term,
        voter_id: NodeId,
        vote_granted: bool,
    },
    RequestVoteRequest {
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
    },
    RequestVoteResponse {
        term: Term,
        voter_id: NodeId,
        vote_granted: bool,
    },
    AppendEntriesRequest {
        term: Term,
        leader_id: NodeId,
        prev_log_index: LogIndex,
        prev_log_term: Term,
        entries: Vec<LogEntry>,
        leader_commit: LogIndex,
    },
    AppendEntriesResponse {
        term: Term,
        follower_id: NodeId,
        success: bool,
        match_index: LogIndex,
        prev_log_index: LogIndex,
        conflict_term: Option<Term>,
        conflict_index: LogIndex,
    },
    InstallSnapshotRequest {
        term: Term,
        leader_id: NodeId,
        last_included_index: LogIndex,
        last_included_term: Term,
        kv_state: Vec<(String, String)>,
        sessions: Vec<(u64, u64, KvResult)>,
    },
    InstallSnapshotResponse {
        term: Term,
        follower_id: NodeId,
        last_included_index: LogIndex,
    },
    ReadIndexProbe {
        term: Term,
        leader_id: NodeId,
        probe_id: u64,
        read_index: LogIndex,
    },
    ReadIndexAck {
        term: Term,
        follower_id: NodeId,
        probe_id: u64,
        success: bool,
    },
}

impl RpcPayload {
    /// Coarse RPC family name used for trace filtering and visualization.
    pub const fn family(&self) -> &'static str {
        match self {
            Self::PreVoteRequest { .. } | Self::PreVoteResponse { .. } => "PreVote",
            Self::RequestVoteRequest { .. } | Self::RequestVoteResponse { .. } => "RequestVote",
            Self::AppendEntriesRequest { .. } | Self::AppendEntriesResponse { .. } => {
                "AppendEntries"
            }
            Self::InstallSnapshotRequest { .. } | Self::InstallSnapshotResponse { .. } => {
                "InstallSnapshot"
            }
            Self::ReadIndexProbe { .. } | Self::ReadIndexAck { .. } => "ReadIndex",
        }
    }

    /// Short display label describing the RPC subtype.
    pub fn label(&self) -> &'static str {
        match self {
            Self::PreVoteRequest { .. } => "PreVoteReq",
            Self::PreVoteResponse { .. } => "PreVoteResp",
            Self::RequestVoteRequest { .. } => "VoteReq",
            Self::RequestVoteResponse { .. } => "VoteResp",
            Self::AppendEntriesRequest { entries, .. } => {
                if entries.is_empty() {
                    "Heartbeat"
                } else {
                    "AppendEntries"
                }
            }
            Self::AppendEntriesResponse { .. } => "AppendResp",
            Self::InstallSnapshotRequest { .. } => "InstallSnap",
            Self::InstallSnapshotResponse { .. } => "SnapResp",
            Self::ReadIndexProbe { .. } => "ReadIdxProbe",
            Self::ReadIndexAck { .. } => "ReadIdxAck",
        }
    }

    /// Returns the Raft term carried inside the RPC.
    pub const fn term(&self) -> Term {
        match self {
            Self::PreVoteRequest { term, .. }
            | Self::PreVoteResponse { term, .. }
            | Self::RequestVoteRequest { term, .. }
            | Self::RequestVoteResponse { term, .. }
            | Self::AppendEntriesRequest { term, .. }
            | Self::AppendEntriesResponse { term, .. }
            | Self::InstallSnapshotRequest { term, .. }
            | Self::InstallSnapshotResponse { term, .. }
            | Self::ReadIndexProbe { term, .. }
            | Self::ReadIndexAck { term, .. } => *term,
        }
    }

    /// Returns `true` if this is an empty `AppendEntries` heartbeat.
    pub fn is_heartbeat(&self) -> bool {
        matches!(self, Self::AppendEntriesRequest { entries, .. } if entries.is_empty())
    }

    /// Short summary string for trace inspection.
    pub fn summary(&self) -> String {
        match self {
            Self::PreVoteRequest {
                term,
                last_log_index,
                last_log_term,
                ..
            } => format!("T{term} idx={last_log_index} lt={last_log_term}"),
            Self::PreVoteResponse {
                term, vote_granted, ..
            } => format!("T{term} grant={vote_granted}"),
            Self::RequestVoteRequest {
                term,
                last_log_index,
                last_log_term,
                ..
            } => format!("T{term} idx={last_log_index} lt={last_log_term}"),
            Self::RequestVoteResponse {
                term, vote_granted, ..
            } => format!("T{term} grant={vote_granted}"),
            Self::AppendEntriesRequest {
                term,
                prev_log_index,
                entries,
                leader_commit,
                ..
            } => {
                if entries.is_empty() {
                    format!("T{term} hb prev={prev_log_index} cmt={leader_commit}")
                } else {
                    format!(
                        "T{term} prev={prev_log_index} n={} cmt={leader_commit}",
                        entries.len()
                    )
                }
            }
            Self::AppendEntriesResponse {
                term,
                success,
                match_index,
                conflict_term,
                conflict_index,
                ..
            } => {
                if *success {
                    format!("T{term} ok match={match_index}")
                } else {
                    format!(
                        "T{term} fail ct={} ci={conflict_index}",
                        conflict_term
                            .map(|t| t.to_string())
                            .unwrap_or_else(|| "-".to_string())
                    )
                }
            }
            Self::InstallSnapshotRequest {
                term,
                last_included_index,
                last_included_term,
                kv_state,
                ..
            } => format!(
                "T{term} snap={last_included_index}@T{last_included_term} keys={}",
                kv_state.len()
            ),
            Self::InstallSnapshotResponse {
                term,
                last_included_index,
                ..
            } => format!("T{term} ack snap={last_included_index}"),
            Self::ReadIndexProbe {
                term,
                probe_id,
                read_index,
                ..
            } => format!("T{term} probe=#{probe_id} ri={read_index}"),
            Self::ReadIndexAck {
                term,
                probe_id,
                success,
                ..
            } => format!("T{term} probe=#{probe_id} ok={success}"),
        }
    }
}

/// Directed outbound RPC envelope produced by [`RaftNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMessage {
    pub from: NodeId,
    pub to: NodeId,
    pub payload: RpcPayload,
}

/// Side-effect events emitted by a [`RaftNode`] for invariant checks and tracing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    RoleChanged {
        node: NodeId,
        from: Role,
        to: Role,
        term: Term,
    },
    BecameLeader {
        node: NodeId,
        term: Term,
        noop_index: LogIndex,
    },
    CommitAdvanced {
        node: NodeId,
        term: Term,
        commit_index: LogIndex,
        entries: Vec<LogEntry>,
    },
    EntryApplied {
        node: NodeId,
        index: LogIndex,
        term: Term,
        command: Command,
    },
    SnapshotTaken {
        node: NodeId,
        last_included_index: LogIndex,
        last_included_term: Term,
        key_count: usize,
    },
    SnapshotInstalled {
        node: NodeId,
        last_included_index: LogIndex,
        last_included_term: Term,
        key_count: usize,
    },
    StaleReadServed {
        node: NodeId,
        term: Term,
        key: String,
    },
}

/// Batched effects returned by every state-machine transition on [`RaftNode`].
#[derive(Debug, Clone, Default)]
pub struct StepOutput {
    pub messages: Vec<OutboundMessage>,
    pub replies: Vec<ClientReply>,
    pub events: Vec<NodeEvent>,
}

impl StepOutput {
    fn push_msg(&mut self, from: NodeId, to: NodeId, payload: RpcPayload) {
        self.messages.push(OutboundMessage { from, to, payload });
    }
}

#[derive(Debug, Clone)]
struct PendingWrite {
    req_id: u64,
    term: Term,
    client_id: u64,
    seq: u64,
}

#[derive(Debug, Clone)]
struct PendingRead {
    req_id: u64,
    key: String,
    term: Term,
    read_index: LogIndex,
    probe_id: u64,
    acks: BTreeSet<NodeId>,
    confirmed: bool,
}

/// Pure deterministic Raft consensus node backed by a crash-consistent [`Wal`].
#[derive(Debug, Clone)]
pub struct RaftNode {
    pub id: NodeId,
    pub config: RaftConfig,
    pub wal: Wal,

    // Persistent Raft state (mirrored to WAL + fsync before replying).
    pub current_term: Term,
    pub voted_for: Option<NodeId>,
    pub snapshot_index: LogIndex,
    pub snapshot_term: Term,
    pub entries: Vec<LogEntry>,

    // Volatile Raft state.
    pub role: Role,
    pub leader_id: Option<NodeId>,
    pub commit_index: LogIndex,
    pub last_applied: LogIndex,

    // Leader-only volatile state.
    pub next_index: Vec<LogIndex>,
    pub match_index: Vec<LogIndex>,
    pub leader_noop_index: LogIndex,

    // Election state.
    votes_granted: BTreeSet<NodeId>,
    pre_votes_granted: BTreeSet<NodeId>,
    pre_vote_active: bool,
    pub election_deadline: u64,
    pub heartbeat_deadline: u64,
    last_leader_contact: Option<u64>,

    /// Deterministic clock skew multiplier in basis points (`10_000` = 1.0x).
    pub clock_skew_bps: u32,

    // Replicated KV state machine + client session table.
    pub kv: BTreeMap<String, String>,
    pub sessions: BTreeMap<u64, SessionEntry>,

    // Pending client operations (leader-only).
    pending_writes: BTreeMap<LogIndex, PendingWrite>,
    pending_reads: Vec<PendingRead>,
    next_probe_id: u64,

    // Cached snapshot payload used during WAL compaction.
    snapshot_kv_cache: BTreeMap<String, String>,
    snapshot_sessions_cache: BTreeMap<u64, SessionEntry>,
}

impl RaftNode {
    /// Constructs a fresh Raft node starting at term 0 as a follower.
    pub fn new(id: NodeId, config: RaftConfig, now: u64, rng: &mut Rng) -> Self {
        let n = config.node_count;
        let mut node = Self {
            id,
            config,
            wal: Wal::new(),
            current_term: 0,
            voted_for: None,
            snapshot_index: 0,
            snapshot_term: 0,
            entries: Vec::new(),
            role: Role::Follower,
            leader_id: None,
            commit_index: 0,
            last_applied: 0,
            next_index: vec![1; n],
            match_index: vec![0; n],
            leader_noop_index: 0,
            votes_granted: BTreeSet::new(),
            pre_votes_granted: BTreeSet::new(),
            pre_vote_active: false,
            election_deadline: 0,
            heartbeat_deadline: 0,
            last_leader_contact: None,
            clock_skew_bps: 10_000,
            kv: BTreeMap::new(),
            sessions: BTreeMap::new(),
            pending_writes: BTreeMap::new(),
            pending_reads: Vec::new(),
            next_probe_id: 1,
            snapshot_kv_cache: BTreeMap::new(),
            snapshot_sessions_cache: BTreeMap::new(),
        };
        node.persist_meta();
        node.reset_election_deadline(now, rng);
        node.heartbeat_deadline = now + node.config.heartbeat_interval;
        node
    }

    #[inline]
    pub fn quorum_size(&self) -> usize {
        self.config.node_count / 2 + 1
    }

    #[inline]
    pub fn last_log_index(&self) -> LogIndex {
        self.snapshot_index + self.entries.len() as LogIndex
    }

    #[inline]
    pub fn last_log_term(&self) -> Term {
        self.entries
            .last()
            .map(|e| e.term)
            .unwrap_or(self.snapshot_term)
    }

    pub fn term_at(&self, index: LogIndex) -> Option<Term> {
        if index == 0 {
            Some(0)
        } else if index == self.snapshot_index {
            Some(self.snapshot_term)
        } else if index < self.snapshot_index {
            None
        } else {
            self.entries
                .get((index - self.snapshot_index - 1) as usize)
                .map(|e| e.term)
        }
    }

    pub fn entry_at(&self, index: LogIndex) -> Option<&LogEntry> {
        if index <= self.snapshot_index {
            None
        } else {
            self.entries.get((index - self.snapshot_index - 1) as usize)
        }
    }

    /// Checks whether the durable `fsync`ed WAL prefix passes CRC32-IEEE verification.
    pub fn verify_wal_integrity(&self) -> Result<usize, WalError> {
        self.wal.verify_synced_integrity()
    }

    /// Simulates crash recovery from the virtual WAL, resetting volatile state to follower.
    pub fn recover_from_wal(&mut self, now: u64, rng: &mut Rng) -> RecoveryReport {
        let report = self.wal.recover();
        let st = &report.state;

        self.current_term = st.current_term;
        self.voted_for = st.voted_for;
        self.snapshot_index = st.snapshot_index;
        self.snapshot_term = st.snapshot_term;

        if !st.snapshot_payload.is_empty() {
            let (kv, sessions) = decode_snapshot_payload(&st.snapshot_payload);
            self.kv = kv.clone();
            self.sessions = sessions.clone();
            self.snapshot_kv_cache = kv;
            self.snapshot_sessions_cache = sessions;
        } else {
            self.kv.clear();
            self.sessions.clear();
            self.snapshot_kv_cache.clear();
            self.snapshot_sessions_cache.clear();
        }

        self.entries = st
            .entries
            .iter()
            .map(decode_wal_entry)
            .collect::<Vec<LogEntry>>();

        self.role = Role::Follower;
        self.leader_id = None;
        self.commit_index = self.snapshot_index;
        self.last_applied = self.snapshot_index;
        self.leader_noop_index = 0;
        self.next_index = vec![self.last_log_index() + 1; self.config.node_count];
        self.match_index = vec![0; self.config.node_count];
        self.votes_granted.clear();
        self.pre_votes_granted.clear();
        self.pre_vote_active = false;
        self.pending_writes.clear();
        self.pending_reads.clear();
        self.last_leader_contact = None;
        self.reset_election_deadline(now, rng);
        self.heartbeat_deadline = now + self.config.heartbeat_interval;

        report
    }

    /// Schedules the next randomized election deadline applying configured clock skew.
    pub fn reset_election_deadline(&mut self, now: u64, rng: &mut Rng) {
        let base = rng.gen_range_u64(
            self.config.election_timeout_min,
            self.config.election_timeout_max,
        );
        let skewed = (base.saturating_mul(u64::from(self.clock_skew_bps)) / 10_000).max(10);
        self.election_deadline = now + skewed;
    }

    /// Handles a timer tick at virtual timestamp `now`.
    pub fn tick(&mut self, now: u64, rng: &mut Rng) -> StepOutput {
        let mut out = StepOutput::default();
        match self.role {
            Role::Leader => {
                if now >= self.heartbeat_deadline {
                    self.heartbeat_deadline = now + self.config.heartbeat_interval;
                    self.broadcast_append_entries(&mut out);
                    self.retry_pending_read_probes(&mut out);
                }
            }
            Role::Follower | Role::Candidate => {
                if now >= self.election_deadline {
                    if self.config.pre_vote && self.role == Role::Follower {
                        self.start_pre_vote(now, rng, &mut out);
                    } else {
                        self.start_election(now, rng, &mut out);
                    }
                }
            }
        }
        out
    }

    /// Submits a client KV request directly to this node.
    pub fn handle_client_request(&mut self, req: ClientRequest, now: u64) -> StepOutput {
        let _ = now;
        let mut out = StepOutput::default();

        if self.role != Role::Leader {
            out.replies.push(ClientReply {
                req_id: req.req_id,
                from: self.id,
                outcome: ClientOutcome::RejectedNotLeader {
                    leader_hint: self.leader_id,
                },
            });
            return out;
        }

        if let KvOp::Get { key } = &req.op {
            if !self.config.enable_read_index {
                // Intentionally unsafe ablation path: serve local KV state without quorum confirmation.
                let val = self.kv.get(key).cloned();
                out.events.push(NodeEvent::StaleReadServed {
                    node: self.id,
                    term: self.current_term,
                    key: key.clone(),
                });
                out.replies.push(ClientReply {
                    req_id: req.req_id,
                    from: self.id,
                    outcome: ClientOutcome::Applied(KvResult::Value(val)),
                });
                return out;
            }

            let probe_id = self.next_probe_id;
            self.next_probe_id += 1;
            let read_index = self.commit_index.max(self.leader_noop_index);
            let mut acks = BTreeSet::new();
            acks.insert(self.id);
            let confirmed =
                acks.len() >= self.quorum_size() && self.commit_index >= self.leader_noop_index;

            let pending = PendingRead {
                req_id: req.req_id,
                key: key.clone(),
                term: self.current_term,
                read_index,
                probe_id,
                acks,
                confirmed,
            };

            if pending.confirmed && self.last_applied >= pending.read_index {
                let val = self.kv.get(&pending.key).cloned();
                out.replies.push(ClientReply {
                    req_id: pending.req_id,
                    from: self.id,
                    outcome: ClientOutcome::Applied(KvResult::Value(val)),
                });
                return out;
            }

            self.pending_reads.push(pending);
            for peer in 0..self.config.node_count {
                if peer != self.id {
                    out.push_msg(
                        self.id,
                        peer,
                        RpcPayload::ReadIndexProbe {
                            term: self.current_term,
                            leader_id: self.id,
                            probe_id,
                            read_index,
                        },
                    );
                }
            }
            return out;
        }

        // Write path: optional leader-side session fast path.
        if self.config.enable_idempotency {
            if let Some(session) = self.sessions.get(&req.client_id) {
                if session.last_seq == req.seq {
                    out.replies.push(ClientReply {
                        req_id: req.req_id,
                        from: self.id,
                        outcome: ClientOutcome::Applied(session.last_result.clone()),
                    });
                    return out;
                }
            }
        }

        let entry = LogEntry {
            index: self.last_log_index() + 1,
            term: self.current_term,
            client_id: req.client_id,
            seq: req.seq,
            command: Command::from_kv_op(&req.op),
        };
        let index = entry.index;
        self.append_local_entry(entry);
        self.match_index[self.id] = index;
        self.pending_writes.insert(
            index,
            PendingWrite {
                req_id: req.req_id,
                term: self.current_term,
                client_id: req.client_id,
                seq: req.seq,
            },
        );

        self.advance_commit_and_apply(&mut out);
        self.broadcast_append_entries(&mut out);
        out
    }

    /// Processes an incoming RPC message from `from` at virtual time `now`.
    pub fn handle_rpc(
        &mut self,
        from: NodeId,
        payload: RpcPayload,
        now: u64,
        rng: &mut Rng,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        match payload {
            RpcPayload::PreVoteRequest {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => self.on_pre_vote_request(
                from,
                term,
                candidate_id,
                last_log_index,
                last_log_term,
                now,
                &mut out,
            ),
            RpcPayload::PreVoteResponse {
                term,
                voter_id,
                vote_granted,
            } => self.on_pre_vote_response(term, voter_id, vote_granted, now, rng, &mut out),
            RpcPayload::RequestVoteRequest {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => self.on_request_vote_request(
                from,
                term,
                candidate_id,
                last_log_index,
                last_log_term,
                now,
                rng,
                &mut out,
            ),
            RpcPayload::RequestVoteResponse {
                term,
                voter_id,
                vote_granted,
            } => self.on_request_vote_response(term, voter_id, vote_granted, now, rng, &mut out),
            RpcPayload::AppendEntriesRequest {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            } => self.on_append_entries_request(
                from,
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                now,
                rng,
                &mut out,
            ),
            RpcPayload::AppendEntriesResponse {
                term,
                follower_id,
                success,
                match_index,
                prev_log_index,
                conflict_term,
                conflict_index,
            } => self.on_append_entries_response(
                term,
                follower_id,
                success,
                match_index,
                prev_log_index,
                conflict_term,
                conflict_index,
                now,
                rng,
                &mut out,
            ),
            RpcPayload::InstallSnapshotRequest {
                term,
                leader_id,
                last_included_index,
                last_included_term,
                kv_state,
                sessions,
            } => self.on_install_snapshot_request(
                from,
                term,
                leader_id,
                last_included_index,
                last_included_term,
                kv_state,
                sessions,
                now,
                rng,
                &mut out,
            ),
            RpcPayload::InstallSnapshotResponse {
                term,
                follower_id,
                last_included_index,
            } => self.on_install_snapshot_response(
                term,
                follower_id,
                last_included_index,
                now,
                rng,
                &mut out,
            ),
            RpcPayload::ReadIndexProbe {
                term,
                leader_id,
                probe_id,
                read_index: _,
            } => self.on_read_index_probe(from, term, leader_id, probe_id, now, rng, &mut out),
            RpcPayload::ReadIndexAck {
                term,
                follower_id,
                probe_id,
                success,
            } => self.on_read_index_ack(term, follower_id, probe_id, success, now, rng, &mut out),
        }
        out
    }

    fn start_pre_vote(&mut self, now: u64, rng: &mut Rng, out: &mut StepOutput) {
        self.pre_vote_active = true;
        self.pre_votes_granted.clear();
        self.pre_votes_granted.insert(self.id);
        self.reset_election_deadline(now, rng);

        if self.pre_votes_granted.len() >= self.quorum_size() {
            self.start_election(now, rng, out);
            return;
        }

        let candidate_term = self.current_term + 1;
        let last_log_index = self.last_log_index();
        let last_log_term = self.last_log_term();
        for peer in 0..self.config.node_count {
            if peer != self.id {
                out.push_msg(
                    self.id,
                    peer,
                    RpcPayload::PreVoteRequest {
                        term: candidate_term,
                        candidate_id: self.id,
                        last_log_index,
                        last_log_term,
                    },
                );
            }
        }
    }

    fn start_election(&mut self, now: u64, rng: &mut Rng, out: &mut StepOutput) {
        let prev_role = self.role;
        self.current_term += 1;
        self.role = Role::Candidate;
        self.voted_for = Some(self.id);
        self.leader_id = None;
        self.pre_vote_active = false;
        self.pre_votes_granted.clear();
        self.votes_granted.clear();
        self.votes_granted.insert(self.id);
        self.persist_meta();
        self.reset_election_deadline(now, rng);
        self.fail_pending_requests(out);

        if prev_role != Role::Candidate {
            out.events.push(NodeEvent::RoleChanged {
                node: self.id,
                from: prev_role,
                to: Role::Candidate,
                term: self.current_term,
            });
        }

        if self.votes_granted.len() >= self.quorum_size() {
            self.become_leader(now, out);
            return;
        }

        let last_log_index = self.last_log_index();
        let last_log_term = self.last_log_term();
        for peer in 0..self.config.node_count {
            if peer != self.id {
                out.push_msg(
                    self.id,
                    peer,
                    RpcPayload::RequestVoteRequest {
                        term: self.current_term,
                        candidate_id: self.id,
                        last_log_index,
                        last_log_term,
                    },
                );
            }
        }
    }

    fn become_leader(&mut self, now: u64, out: &mut StepOutput) {
        let prev_role = self.role;
        self.role = Role::Leader;
        self.leader_id = Some(self.id);
        self.pre_vote_active = false;
        self.votes_granted.clear();
        self.pre_votes_granted.clear();

        let next_idx = self.last_log_index() + 1;
        self.next_index = vec![next_idx; self.config.node_count];
        self.match_index = vec![0; self.config.node_count];
        self.match_index[self.id] = self.last_log_index();

        // Append a current-term no-op so prior-term entries can commit under §5.4.2.
        let noop = LogEntry {
            index: self.last_log_index() + 1,
            term: self.current_term,
            client_id: 0,
            seq: 0,
            command: Command::Noop,
        };
        let noop_index = noop.index;
        self.append_local_entry(noop);
        self.match_index[self.id] = noop_index;
        self.leader_noop_index = noop_index;
        self.heartbeat_deadline = now + self.config.heartbeat_interval;

        out.events.push(NodeEvent::RoleChanged {
            node: self.id,
            from: prev_role,
            to: Role::Leader,
            term: self.current_term,
        });
        out.events.push(NodeEvent::BecameLeader {
            node: self.id,
            term: self.current_term,
            noop_index,
        });

        self.advance_commit_and_apply(out);
        self.broadcast_append_entries(out);
    }

    fn step_down(&mut self, new_term: Term, now: u64, rng: &mut Rng, out: &mut StepOutput) {
        let prev_role = self.role;
        if new_term > self.current_term {
            self.current_term = new_term;
            self.voted_for = None;
            self.persist_meta();
        }
        self.role = Role::Follower;
        self.votes_granted.clear();
        self.pre_votes_granted.clear();
        self.pre_vote_active = false;
        self.leader_id = None;
        self.fail_pending_requests(out);
        self.reset_election_deadline(now, rng);

        if prev_role != Role::Follower {
            out.events.push(NodeEvent::RoleChanged {
                node: self.id,
                from: prev_role,
                to: Role::Follower,
                term: self.current_term,
            });
        }
    }

    fn fail_pending_requests(&mut self, out: &mut StepOutput) {
        let writes = std::mem::take(&mut self.pending_writes);
        for (_, pw) in writes {
            out.replies.push(ClientReply {
                req_id: pw.req_id,
                from: self.id,
                outcome: ClientOutcome::Indeterminate {
                    leader_hint: self.leader_id,
                },
            });
        }
        let reads = std::mem::take(&mut self.pending_reads);
        for pr in reads {
            out.replies.push(ClientReply {
                req_id: pr.req_id,
                from: self.id,
                outcome: ClientOutcome::RejectedNotLeader {
                    leader_hint: self.leader_id,
                },
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_pre_vote_request(
        &mut self,
        from: NodeId,
        term: Term,
        _candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
        now: u64,
        out: &mut StepOutput,
    ) {
        let leader_alive = self.role == Role::Leader
            || self
                .last_leader_contact
                .map(|t| now.saturating_sub(t) < self.config.election_timeout_min)
                .unwrap_or(false);
        let log_ok = self.is_log_up_to_date(last_log_term, last_log_index);
        let grant = !leader_alive && term >= self.current_term && log_ok;
        out.push_msg(
            self.id,
            from,
            RpcPayload::PreVoteResponse {
                term: self.current_term,
                voter_id: self.id,
                vote_granted: grant,
            },
        );
    }

    fn on_pre_vote_response(
        &mut self,
        term: Term,
        voter_id: NodeId,
        vote_granted: bool,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term > self.current_term {
            self.step_down(term, now, rng, out);
            return;
        }
        if self.role != Role::Follower || !self.pre_vote_active {
            return;
        }
        if vote_granted {
            self.pre_votes_granted.insert(voter_id);
            if self.pre_votes_granted.len() >= self.quorum_size() {
                self.start_election(now, rng, out);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_request_vote_request(
        &mut self,
        from: NodeId,
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term < self.current_term {
            out.push_msg(
                self.id,
                from,
                RpcPayload::RequestVoteResponse {
                    term: self.current_term,
                    voter_id: self.id,
                    vote_granted: false,
                },
            );
            return;
        }
        if term > self.current_term {
            self.step_down(term, now, rng, out);
        }

        let can_vote = self.voted_for.is_none() || self.voted_for == Some(candidate_id);
        let log_ok = self.is_log_up_to_date(last_log_term, last_log_index);
        let grant = can_vote && log_ok;
        if grant {
            self.voted_for = Some(candidate_id);
            self.persist_meta();
            self.reset_election_deadline(now, rng);
        }
        out.push_msg(
            self.id,
            from,
            RpcPayload::RequestVoteResponse {
                term: self.current_term,
                voter_id: self.id,
                vote_granted: grant,
            },
        );
    }

    fn on_request_vote_response(
        &mut self,
        term: Term,
        voter_id: NodeId,
        vote_granted: bool,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term > self.current_term {
            self.step_down(term, now, rng, out);
            return;
        }
        if self.role != Role::Candidate || term != self.current_term {
            return;
        }
        if vote_granted {
            self.votes_granted.insert(voter_id);
            if self.votes_granted.len() >= self.quorum_size() {
                self.become_leader(now, out);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_append_entries_request(
        &mut self,
        from: NodeId,
        term: Term,
        leader_id: NodeId,
        prev_log_index: LogIndex,
        prev_log_term: Term,
        entries: Vec<LogEntry>,
        leader_commit: LogIndex,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term < self.current_term {
            out.push_msg(
                self.id,
                from,
                RpcPayload::AppendEntriesResponse {
                    term: self.current_term,
                    follower_id: self.id,
                    success: false,
                    match_index: 0,
                    prev_log_index,
                    conflict_term: None,
                    conflict_index: self.last_log_index() + 1,
                },
            );
            return;
        }

        if term > self.current_term || self.role == Role::Candidate {
            self.step_down(term, now, rng, out);
        }
        self.leader_id = Some(leader_id);
        self.pre_vote_active = false;
        self.pre_votes_granted.clear();
        self.last_leader_contact = Some(now);
        self.reset_election_deadline(now, rng);

        // If leader probes behind our snapshot, tell it to jump past the snapshot.
        if prev_log_index < self.snapshot_index {
            out.push_msg(
                self.id,
                from,
                RpcPayload::AppendEntriesResponse {
                    term: self.current_term,
                    follower_id: self.id,
                    success: false,
                    match_index: self.snapshot_index,
                    prev_log_index,
                    conflict_term: None,
                    conflict_index: self.snapshot_index + 1,
                },
            );
            return;
        }

        match self.term_at(prev_log_index) {
            None => {
                // Log is shorter than `prev_log_index`.
                out.push_msg(
                    self.id,
                    from,
                    RpcPayload::AppendEntriesResponse {
                        term: self.current_term,
                        follower_id: self.id,
                        success: false,
                        match_index: 0,
                        prev_log_index,
                        conflict_term: None,
                        conflict_index: self.last_log_index() + 1,
                    },
                );
                return;
            }
            Some(local_term) if local_term != prev_log_term => {
                // Conflict at `prev_log_index`: return first index holding `local_term`.
                let mut conflict_index = prev_log_index;
                while conflict_index > self.snapshot_index + 1
                    && self.term_at(conflict_index - 1) == Some(local_term)
                {
                    conflict_index -= 1;
                }
                out.push_msg(
                    self.id,
                    from,
                    RpcPayload::AppendEntriesResponse {
                        term: self.current_term,
                        follower_id: self.id,
                        success: false,
                        match_index: 0,
                        prev_log_index,
                        conflict_term: Some(local_term),
                        conflict_index,
                    },
                );
                return;
            }
            Some(_) => {}
        }

        let mut wal_dirty = false;
        let mut matched_up_to = prev_log_index;
        for entry in entries {
            if entry.index > matched_up_to {
                matched_up_to = entry.index;
            }
            if entry.index <= self.snapshot_index {
                continue;
            }
            match self.entry_at(entry.index) {
                Some(existing) if existing.term == entry.term => {}
                Some(_) => {
                    let keep = (entry.index - self.snapshot_index - 1) as usize;
                    self.entries.truncate(keep);
                    self.wal.append(&WalRecord::TruncateFrom {
                        from_index: entry.index,
                    });
                    self.wal.append(&encode_wal_entry(&entry));
                    self.entries.push(entry);
                    wal_dirty = true;
                }
                None => {
                    debug_assert_eq!(entry.index, self.last_log_index() + 1);
                    self.wal.append(&encode_wal_entry(&entry));
                    self.entries.push(entry);
                    wal_dirty = true;
                }
            }
        }
        if wal_dirty {
            self.wal.fsync();
        }

        let matched_up_to = matched_up_to
            .max(self.snapshot_index)
            .min(self.last_log_index());

        if leader_commit > self.commit_index {
            let new_commit = leader_commit.min(matched_up_to);
            if new_commit > self.commit_index {
                let committed_entries = self.collect_entries(self.commit_index + 1, new_commit);
                self.commit_index = new_commit;
                out.events.push(NodeEvent::CommitAdvanced {
                    node: self.id,
                    term: self.current_term,
                    commit_index: self.commit_index,
                    entries: committed_entries,
                });
                self.apply_committed_entries(out);
            }
        }

        out.push_msg(
            self.id,
            from,
            RpcPayload::AppendEntriesResponse {
                term: self.current_term,
                follower_id: self.id,
                success: true,
                match_index: matched_up_to,
                prev_log_index,
                conflict_term: None,
                conflict_index: 0,
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn on_append_entries_response(
        &mut self,
        term: Term,
        follower_id: NodeId,
        success: bool,
        match_index: LogIndex,
        prev_log_index: LogIndex,
        conflict_term: Option<Term>,
        conflict_index: LogIndex,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term > self.current_term {
            self.step_down(term, now, rng, out);
            return;
        }
        if self.role != Role::Leader || term != self.current_term {
            return;
        }

        if success {
            // Reordered RPC responses must never regress `match_index`.
            if match_index > self.match_index[follower_id] {
                self.match_index[follower_id] = match_index;
            }
            let target_next = self.match_index[follower_id] + 1;
            if target_next > self.next_index[follower_id] {
                self.next_index[follower_id] = target_next;
            }
            self.advance_commit_and_apply(out);
            if self.next_index[follower_id] <= self.last_log_index() {
                self.send_replicate_to(follower_id, out);
            }
        } else {
            // Guard against stale failure replies for an already-superseded `prev_log_index`.
            if prev_log_index + 1 < self.next_index[follower_id]
                && prev_log_index <= self.match_index[follower_id]
            {
                return;
            }
            let new_next = if let Some(ct) = conflict_term {
                if let Some(last_with_ct) = self
                    .entries
                    .iter()
                    .rev()
                    .find(|e| e.term == ct)
                    .map(|e| e.index)
                {
                    last_with_ct + 1
                } else {
                    conflict_index
                }
            } else {
                conflict_index
            };
            let min_next = (self.match_index[follower_id] + 1).max(1);
            self.next_index[follower_id] = new_next.max(min_next);
            self.send_replicate_to(follower_id, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_install_snapshot_request(
        &mut self,
        from: NodeId,
        term: Term,
        leader_id: NodeId,
        last_included_index: LogIndex,
        last_included_term: Term,
        kv_state: Vec<(String, String)>,
        sessions: Vec<(u64, u64, KvResult)>,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term < self.current_term {
            out.push_msg(
                self.id,
                from,
                RpcPayload::InstallSnapshotResponse {
                    term: self.current_term,
                    follower_id: self.id,
                    last_included_index: self.snapshot_index,
                },
            );
            return;
        }
        if term > self.current_term || self.role == Role::Candidate {
            self.step_down(term, now, rng, out);
        }
        self.leader_id = Some(leader_id);
        self.last_leader_contact = Some(now);
        self.reset_election_deadline(now, rng);

        if last_included_index > self.snapshot_index {
            let matching_existing = self.term_at(last_included_index) == Some(last_included_term);
            if matching_existing {
                let drop_count = (last_included_index - self.snapshot_index) as usize;
                if drop_count >= self.entries.len() {
                    self.entries.clear();
                } else {
                    self.entries.drain(..drop_count);
                }
            } else {
                self.entries.clear();
            }

            let new_kv: BTreeMap<String, String> = kv_state.into_iter().collect();
            let new_sessions: BTreeMap<u64, SessionEntry> = sessions
                .into_iter()
                .map(|(cid, seq, res)| {
                    (
                        cid,
                        SessionEntry {
                            last_seq: seq,
                            last_result: res,
                        },
                    )
                })
                .collect();

            self.snapshot_index = last_included_index;
            self.snapshot_term = last_included_term;
            // A late snapshot may be behind what is applied here. It must not undo that.
            if self.last_applied < last_included_index {
                self.kv = new_kv.clone();
                self.sessions = new_sessions.clone();
                self.last_applied = last_included_index;
            }
            self.snapshot_kv_cache = new_kv;
            self.snapshot_sessions_cache = new_sessions;
            if self.commit_index < last_included_index {
                self.commit_index = last_included_index;
            }
            self.compact_wal();

            out.events.push(NodeEvent::SnapshotInstalled {
                node: self.id,
                last_included_index,
                last_included_term,
                key_count: self.snapshot_kv_cache.len(),
            });
        }

        out.push_msg(
            self.id,
            from,
            RpcPayload::InstallSnapshotResponse {
                term: self.current_term,
                follower_id: self.id,
                last_included_index: self.snapshot_index.max(last_included_index),
            },
        );
    }

    fn on_install_snapshot_response(
        &mut self,
        term: Term,
        follower_id: NodeId,
        last_included_index: LogIndex,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term > self.current_term {
            self.step_down(term, now, rng, out);
            return;
        }
        if self.role != Role::Leader || term != self.current_term {
            return;
        }
        if last_included_index > self.match_index[follower_id] {
            self.match_index[follower_id] = last_included_index;
        }
        let target_next = self.match_index[follower_id] + 1;
        if target_next > self.next_index[follower_id] {
            self.next_index[follower_id] = target_next;
        }
        self.advance_commit_and_apply(out);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_read_index_probe(
        &mut self,
        from: NodeId,
        term: Term,
        leader_id: NodeId,
        probe_id: u64,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term < self.current_term {
            out.push_msg(
                self.id,
                from,
                RpcPayload::ReadIndexAck {
                    term: self.current_term,
                    follower_id: self.id,
                    probe_id,
                    success: false,
                },
            );
            return;
        }
        if term > self.current_term || self.role == Role::Candidate {
            self.step_down(term, now, rng, out);
        }
        self.leader_id = Some(leader_id);
        self.last_leader_contact = Some(now);
        self.reset_election_deadline(now, rng);

        out.push_msg(
            self.id,
            from,
            RpcPayload::ReadIndexAck {
                term: self.current_term,
                follower_id: self.id,
                probe_id,
                success: term == self.current_term,
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn on_read_index_ack(
        &mut self,
        term: Term,
        follower_id: NodeId,
        probe_id: u64,
        success: bool,
        now: u64,
        rng: &mut Rng,
        out: &mut StepOutput,
    ) {
        if term > self.current_term {
            self.step_down(term, now, rng, out);
            return;
        }
        if self.role != Role::Leader || term != self.current_term || !success {
            return;
        }
        let quorum = self.quorum_size();
        for pr in &mut self.pending_reads {
            if pr.probe_id == probe_id && pr.term == self.current_term {
                pr.acks.insert(follower_id);
                if pr.acks.len() >= quorum {
                    pr.confirmed = true;
                }
            }
        }
        self.flush_ready_reads(out);
    }

    fn retry_pending_read_probes(&mut self, out: &mut StepOutput) {
        if self.role != Role::Leader || self.pending_reads.is_empty() {
            return;
        }
        for pr in &self.pending_reads {
            if !pr.confirmed && pr.term == self.current_term {
                for peer in 0..self.config.node_count {
                    if peer != self.id && !pr.acks.contains(&peer) {
                        out.push_msg(
                            self.id,
                            peer,
                            RpcPayload::ReadIndexProbe {
                                term: self.current_term,
                                leader_id: self.id,
                                probe_id: pr.probe_id,
                                read_index: pr.read_index,
                            },
                        );
                    }
                }
            }
        }
    }

    fn broadcast_append_entries(&mut self, out: &mut StepOutput) {
        for peer in 0..self.config.node_count {
            if peer != self.id {
                self.send_replicate_to(peer, out);
            }
        }
    }

    fn send_replicate_to(&mut self, peer: NodeId, out: &mut StepOutput) {
        let next = self.next_index[peer];
        if next <= self.snapshot_index {
            let kv_state: Vec<(String, String)> = self
                .snapshot_kv_cache
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let sessions: Vec<(u64, u64, KvResult)> = self
                .snapshot_sessions_cache
                .iter()
                .map(|(cid, s)| (*cid, s.last_seq, s.last_result.clone()))
                .collect();
            out.push_msg(
                self.id,
                peer,
                RpcPayload::InstallSnapshotRequest {
                    term: self.current_term,
                    leader_id: self.id,
                    last_included_index: self.snapshot_index,
                    last_included_term: self.snapshot_term,
                    kv_state,
                    sessions,
                },
            );
            return;
        }

        let prev_log_index = next - 1;
        let prev_log_term = self.term_at(prev_log_index).unwrap_or(self.snapshot_term);
        let start = (next - self.snapshot_index - 1) as usize;
        let end = (start + self.config.max_append_entries).min(self.entries.len());
        let entries = if start < self.entries.len() {
            self.entries[start..end].to_vec()
        } else {
            Vec::new()
        };

        out.push_msg(
            self.id,
            peer,
            RpcPayload::AppendEntriesRequest {
                term: self.current_term,
                leader_id: self.id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit: self.commit_index,
            },
        );
    }

    fn advance_commit_and_apply(&mut self, out: &mut StepOutput) {
        if self.role != Role::Leader {
            return;
        }
        let quorum = self.quorum_size();
        let last_idx = self.last_log_index();
        let mut new_commit = self.commit_index;

        for idx in (self.commit_index + 1)..=last_idx {
            // Raft §5.4.2: a leader may only directly commit entries from its current term.
            if self.term_at(idx) != Some(self.current_term) {
                continue;
            }
            let replicated = (0..self.config.node_count)
                .filter(|&node| self.match_index[node] >= idx)
                .count();
            if replicated >= quorum {
                new_commit = idx;
            }
        }

        if new_commit > self.commit_index {
            let committed_entries = self.collect_entries(self.commit_index + 1, new_commit);
            self.commit_index = new_commit;
            out.events.push(NodeEvent::CommitAdvanced {
                node: self.id,
                term: self.current_term,
                commit_index: self.commit_index,
                entries: committed_entries,
            });
            self.apply_committed_entries(out);
        }
        self.flush_ready_reads(out);
    }

    fn apply_committed_entries(&mut self, out: &mut StepOutput) {
        while self.last_applied < self.commit_index {
            let next_idx = self.last_applied + 1;
            let entry = match self.entry_at(next_idx) {
                Some(e) => e.clone(),
                None => break,
            };
            self.last_applied = next_idx;

            out.events.push(NodeEvent::EntryApplied {
                node: self.id,
                index: entry.index,
                term: entry.term,
                command: entry.command.clone(),
            });

            if matches!(entry.command, Command::Noop) {
                continue;
            }

            let result = if self.config.enable_idempotency && entry.client_id != 0 {
                if let Some(sess) = self.sessions.get(&entry.client_id) {
                    if entry.seq <= sess.last_seq {
                        sess.last_result.clone()
                    } else {
                        let res = self.execute_command(&entry.command);
                        self.sessions.insert(
                            entry.client_id,
                            SessionEntry {
                                last_seq: entry.seq,
                                last_result: res.clone(),
                            },
                        );
                        res
                    }
                } else {
                    let res = self.execute_command(&entry.command);
                    self.sessions.insert(
                        entry.client_id,
                        SessionEntry {
                            last_seq: entry.seq,
                            last_result: res.clone(),
                        },
                    );
                    res
                }
            } else {
                let res = self.execute_command(&entry.command);
                if entry.client_id != 0 && self.config.enable_idempotency {
                    self.sessions.insert(
                        entry.client_id,
                        SessionEntry {
                            last_seq: entry.seq,
                            last_result: res.clone(),
                        },
                    );
                }
                res
            };

            if let Some(pw) = self.pending_writes.remove(&entry.index) {
                if pw.term == entry.term && pw.client_id == entry.client_id && pw.seq == entry.seq {
                    out.replies.push(ClientReply {
                        req_id: pw.req_id,
                        from: self.id,
                        outcome: ClientOutcome::Applied(result),
                    });
                } else {
                    out.replies.push(ClientReply {
                        req_id: pw.req_id,
                        from: self.id,
                        outcome: ClientOutcome::Indeterminate {
                            leader_hint: self.leader_id,
                        },
                    });
                }
            }
        }

        // Handle stale `pending_writes` whose entry index got overwritten by a newer leader.
        self.flush_ready_reads(out);

        if self.config.snapshot_threshold > 0
            && (self.last_applied.saturating_sub(self.snapshot_index)) as usize
                >= self.config.snapshot_threshold
        {
            self.take_snapshot(out);
        }
    }

    fn flush_ready_reads(&mut self, out: &mut StepOutput) {
        if self.role != Role::Leader {
            return;
        }
        let commit_ready = self.commit_index >= self.leader_noop_index;
        let mut remaining = Vec::new();
        for pr in std::mem::take(&mut self.pending_reads) {
            if pr.term == self.current_term
                && pr.confirmed
                && commit_ready
                && self.last_applied >= pr.read_index
            {
                let val = self.kv.get(&pr.key).cloned();
                out.replies.push(ClientReply {
                    req_id: pr.req_id,
                    from: self.id,
                    outcome: ClientOutcome::Applied(KvResult::Value(val)),
                });
            } else {
                remaining.push(pr);
            }
        }
        self.pending_reads = remaining;
    }

    fn take_snapshot(&mut self, out: &mut StepOutput) {
        let snap_idx = self.last_applied;
        if snap_idx <= self.snapshot_index {
            return;
        }
        let snap_term = match self.term_at(snap_idx) {
            Some(t) => t,
            None => return,
        };
        let drop_count = (snap_idx - self.snapshot_index) as usize;
        if drop_count >= self.entries.len() {
            self.entries.clear();
        } else {
            self.entries.drain(..drop_count);
        }
        self.snapshot_index = snap_idx;
        self.snapshot_term = snap_term;
        self.snapshot_kv_cache = self.kv.clone();
        self.snapshot_sessions_cache = self.sessions.clone();
        self.compact_wal();

        out.events.push(NodeEvent::SnapshotTaken {
            node: self.id,
            last_included_index: snap_idx,
            last_included_term: snap_term,
            key_count: self.kv.len(),
        });
    }

    fn execute_command(&mut self, cmd: &Command) -> KvResult {
        match cmd {
            Command::Noop => KvResult::PutOk,
            Command::Put { key, value } => {
                self.kv.insert(key.clone(), value.clone());
                KvResult::PutOk
            }
            Command::Get { key } => KvResult::Value(self.kv.get(key).cloned()),
            Command::Delete { key } => {
                self.kv.remove(key);
                KvResult::DeleteOk
            }
            Command::Cas {
                key,
                expected,
                new_value,
            } => {
                let current = self.kv.get(key).cloned();
                if current == *expected {
                    self.kv.insert(key.clone(), new_value.clone());
                    KvResult::CasResult {
                        swapped: true,
                        current: Some(new_value.clone()),
                    }
                } else {
                    KvResult::CasResult {
                        swapped: false,
                        current,
                    }
                }
            }
        }
    }

    fn collect_entries(&self, from_inclusive: LogIndex, to_inclusive: LogIndex) -> Vec<LogEntry> {
        let mut out = Vec::new();
        for idx in from_inclusive..=to_inclusive {
            if let Some(e) = self.entry_at(idx) {
                out.push(e.clone());
            }
        }
        out
    }

    fn is_log_up_to_date(&self, last_log_term: Term, last_log_index: LogIndex) -> bool {
        let my_term = self.last_log_term();
        let my_index = self.last_log_index();
        last_log_term > my_term || (last_log_term == my_term && last_log_index >= my_index)
    }

    fn persist_meta(&mut self) {
        self.wal.append(&WalRecord::Meta {
            term: self.current_term,
            voted_for: self.voted_for,
        });
        self.wal.fsync();
    }

    fn append_local_entry(&mut self, entry: LogEntry) {
        self.wal.append(&encode_wal_entry(&entry));
        self.wal.fsync();
        self.entries.push(entry);
    }

    fn compact_wal(&mut self) {
        let snap_payload =
            encode_snapshot_payload(&self.snapshot_kv_cache, &self.snapshot_sessions_cache);
        let wal_entries: Vec<WalLogEntry> = self
            .entries
            .iter()
            .map(|e| WalLogEntry {
                index: e.index,
                term: e.term,
                payload: encode_entry_payload(e),
            })
            .collect();
        self.wal.compact(
            self.current_term,
            self.voted_for,
            self.snapshot_index,
            self.snapshot_term,
            snap_payload,
            &wal_entries,
        );
    }

    /// Returns a compact summary of the replicated log (for WAL assertions and debugging).
    pub fn snapshot_summary(&self) -> (LogIndex, Term, usize) {
        (self.snapshot_index, self.snapshot_term, self.entries.len())
    }
}

// ---------- Deterministic binary encoding helpers for WAL payloads ----------

fn write_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn read_str(bytes: &[u8], cursor: &mut usize) -> String {
    let len = read_u32(bytes, cursor) as usize;
    let slice = &bytes[*cursor..*cursor + len];
    *cursor += len;
    String::from_utf8(slice.to_vec()).expect("valid UTF-8 in WAL payload")
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> u32 {
    let s = &bytes[*cursor..*cursor + 4];
    *cursor += 4;
    u32::from_le_bytes([s[0], s[1], s[2], s[3]])
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> u64 {
    let s = &bytes[*cursor..*cursor + 8];
    *cursor += 8;
    u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

fn write_opt_str(buf: &mut Vec<u8>, s: &Option<String>) {
    match s {
        None => buf.push(0),
        Some(v) => {
            buf.push(1);
            write_str(buf, v);
        }
    }
}

fn read_opt_str(bytes: &[u8], cursor: &mut usize) -> Option<String> {
    let tag = bytes[*cursor];
    *cursor += 1;
    if tag == 0 {
        None
    } else {
        Some(read_str(bytes, cursor))
    }
}

fn encode_entry_payload(entry: &LogEntry) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&entry.client_id.to_le_bytes());
    buf.extend_from_slice(&entry.seq.to_le_bytes());
    match &entry.command {
        Command::Noop => buf.push(0),
        Command::Put { key, value } => {
            buf.push(1);
            write_str(&mut buf, key);
            write_str(&mut buf, value);
        }
        Command::Get { key } => {
            buf.push(2);
            write_str(&mut buf, key);
        }
        Command::Delete { key } => {
            buf.push(3);
            write_str(&mut buf, key);
        }
        Command::Cas {
            key,
            expected,
            new_value,
        } => {
            buf.push(4);
            write_str(&mut buf, key);
            write_opt_str(&mut buf, expected);
            write_str(&mut buf, new_value);
        }
    }
    buf
}

fn encode_wal_entry(entry: &LogEntry) -> WalRecord {
    WalRecord::AppendEntry {
        index: entry.index,
        term: entry.term,
        payload: encode_entry_payload(entry),
    }
}

fn decode_wal_entry(entry: &WalLogEntry) -> LogEntry {
    let bytes = &entry.payload;
    let mut cursor = 0usize;
    let client_id = read_u64(bytes, &mut cursor);
    let seq = read_u64(bytes, &mut cursor);
    let tag = bytes[cursor];
    cursor += 1;
    let command = match tag {
        0 => Command::Noop,
        1 => Command::Put {
            key: read_str(bytes, &mut cursor),
            value: read_str(bytes, &mut cursor),
        },
        2 => Command::Get {
            key: read_str(bytes, &mut cursor),
        },
        3 => Command::Delete {
            key: read_str(bytes, &mut cursor),
        },
        4 => Command::Cas {
            key: read_str(bytes, &mut cursor),
            expected: read_opt_str(bytes, &mut cursor),
            new_value: read_str(bytes, &mut cursor),
        },
        other => panic!("unknown command tag in WAL: {other}"),
    };
    LogEntry {
        index: entry.index,
        term: entry.term,
        client_id,
        seq,
        command,
    }
}

fn encode_snapshot_payload(
    kv: &BTreeMap<String, String>,
    sessions: &BTreeMap<u64, SessionEntry>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(kv.len() as u32).to_le_bytes());
    for (k, v) in kv {
        write_str(&mut buf, k);
        write_str(&mut buf, v);
    }
    buf.extend_from_slice(&(sessions.len() as u32).to_le_bytes());
    for (cid, sess) in sessions {
        buf.extend_from_slice(&cid.to_le_bytes());
        buf.extend_from_slice(&sess.last_seq.to_le_bytes());
        match &sess.last_result {
            KvResult::PutOk => buf.push(0),
            KvResult::Value(opt) => {
                buf.push(1);
                write_opt_str(&mut buf, opt);
            }
            KvResult::DeleteOk => buf.push(2),
            KvResult::CasResult { swapped, current } => {
                buf.push(3);
                buf.push(u8::from(*swapped));
                write_opt_str(&mut buf, current);
            }
        }
    }
    buf
}

fn decode_snapshot_payload(
    bytes: &[u8],
) -> (BTreeMap<String, String>, BTreeMap<u64, SessionEntry>) {
    let mut cursor = 0usize;
    let kv_len = read_u32(bytes, &mut cursor) as usize;
    let mut kv = BTreeMap::new();
    for _ in 0..kv_len {
        let k = read_str(bytes, &mut cursor);
        let v = read_str(bytes, &mut cursor);
        kv.insert(k, v);
    }
    let sess_len = read_u32(bytes, &mut cursor) as usize;
    let mut sessions = BTreeMap::new();
    for _ in 0..sess_len {
        let cid = read_u64(bytes, &mut cursor);
        let last_seq = read_u64(bytes, &mut cursor);
        let tag = bytes[cursor];
        cursor += 1;
        let last_result = match tag {
            0 => KvResult::PutOk,
            1 => KvResult::Value(read_opt_str(bytes, &mut cursor)),
            2 => KvResult::DeleteOk,
            3 => {
                let swapped = bytes[cursor] != 0;
                cursor += 1;
                let current = read_opt_str(bytes, &mut cursor);
                KvResult::CasResult { swapped, current }
            }
            other => panic!("unknown KvResult tag in snapshot: {other}"),
        };
        sessions.insert(
            cid,
            SessionEntry {
                last_seq,
                last_result,
            },
        );
    }
    (kv, sessions)
}
