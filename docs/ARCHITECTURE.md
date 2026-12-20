# faultline Architecture

`faultline` is a zero-dependency Rust implementation of a Raft-based replicated key-value store running inside a single-threaded, seed-reproducible discrete-event simulation kernel — paired with a CRC32-framed Write-Ahead Log, an exact Wing-Gong linearizability verifier, and a self-contained HTML/SVG time-travel trace explorer.

## System Overview

```mermaid
flowchart TB
    subgraph Sim["Discrete-Event Simulator (src/sim.rs)"]
        PRNG["Deterministic PRNG<br/>SplitMix64 + Xoshiro256**"] --> PQ["Event Priority Queue<br/>(virtual_time, seq)"]
        PQ --> Faults["Fault Injector<br/>Partitions • Drops • Reorder • Bit-Flips • Gray Slow"]
        Faults --> Net["Virtual Network"]
        Clients["Concurrent KV Clients<br/>Put • Get • Delete • CAS + Retries"] --> Net
    end

    subgraph Nodes["Cluster Nodes (src/raft.rs & src/wal.rs)"]
        Net --> N0["RaftNode 0<br/>PreVote • ReadIndex • InstallSnapshot"]
        Net --> N1["RaftNode 1"]
        Net --> N2["RaftNode N"]
        N0 <--> WAL0["WAL (CRC32-IEEE)<br/>fsync boundary • torn writes"]
    end

    Sim --> Inv["Continuous Safety Checker<br/>5 Raft & WAL Invariants / Tick"]
    Sim --> Lin["Wing-Gong Linearizability Checker<br/>Per-key decomposition + memoized DFS"]
    Sim --> Trace["Structured Trace Recorder<br/>Role • Term • RPC • Crash • Witness"]
    Trace --> HTML["Self-Contained HTML Explorer<br/>docs/demo.html"]
```

## 1. Deterministic Simulation Kernel (`src/sim.rs`, `src/prng.rs`)

No threads, sockets, or wall-clock APIs touch the Raft state machine. Every timer, RPC delay, packet drop, duplicate, bit-flip, partition schedule, crash, and torn-write length is derived strictly from a seeded `Xoshiro256**` stream initialized via `SplitMix64`. Running the same seed twice produces a **byte-identical trace hash**.

### Fault Model
- **Symmetric & asymmetric network partitions** with deterministic heal windows.
- **Packet loss, duplication, reordering, and tail-latency jitter.**
- **Wire bit-flip corruption** validating RPC framing checks.
- **Gray failures** (temporarily degraded node latency).
- **Power-loss crashes & restarts** replaying only the `fsync`-durable WAL prefix plus optional torn-write truncation at frame boundaries.

## 2. Consensus Engine (`src/raft.rs`)

`RaftNode` is a pure deterministic transition function `(&mut self, input, now, rng) -> StepOutput`:
- **Leader Election + PreVote**: prevents isolated followers from inflating cluster terms on rejoin.
- **Fast Log Backup**: followers reply with `(conflict_term, conflict_index)` on `AppendEntries` mismatch so leaders skip entire stale terms in a single RTT.
- **Current-Term Commit Rule (§5.4.2)**: leaders only advance `commit_index` directly for entries created in their current term.
- **ReadIndex Linearizable Reads**: leaders confirm quorum leadership via `ReadIndexProbe`/`ReadIndexAck` before serving `Get` at `read_index` (configurable ablation flag proves stale reads occur without it).
- **Exactly-Once Client Sessions**: `(client_id, seq)` response cache survives log compaction (`InstallSnapshot`) and WAL replay, preventing duplicate `Cas` transitions on retried RPCs (also ablation-tested in `verify-bug`).
- **Log Compaction**: automatic `InstallSnapshot` RPC catch-up preserving KV state and client session deduplication entries.

## 3. Crash-Consistent WAL Framing (`src/wal.rs`)

Each WAL record uses an explicit binary frame protected by a real **CRC32-IEEE** checksum:

| Field | Size | Purpose |
|-------|------|---------|
| Magic | 4 B | Frame boundary marker |
| Length | 4 B | Payload length (bounds-checked against oversized corruption) |
| Payload | N B | Serialized Raft metadata, log entry, or snapshot record |
| CRC32 | 4 B | IEEE 802.3 checksum over header + payload |

Power-loss recovery tracks an explicit `fsync` boundary:
- Entries beyond the synced prefix are discarded on simulated power loss.
- Partial/torn trailing frames are cleanly truncated.
- Single- and multi-bit flips inside magic, header, payload, or CRC are detected and reported without silent corruption.

## 4. Continuous Invariants & Wing-Gong Linearizability (`src/linearizability.rs`)

On **every simulation event**, `faultline` asserts five formal safety properties:
1. **Election Safety**: at most one leader per term.
2. **Log Matching**: matching `(index, term)` implies identical prefix.
3. **Leader Completeness**: every entry committed in term `t` is present (or snapshotted) on every leader in term `t' >= t`.
4. **State Machine Safety**: no two nodes apply different commands at the same index.
5. **WAL Integrity**: zero silent CRC/framing corruption during recovery.

At the end of each run, the history of concurrent `Put`, `Get`, `Delete`, and `Cas` intervals `[invoke, complete]` is partitioned per key and verified via an exact backtracking Wing-Gong search with memoization and step-budget protection. Valid runs output an explicit **linearization witness** plotted directly inside `docs/demo.html`; invalid runs report the minimal offending key and operation trace.

```mermaid
sequenceDiagram
    participant C1 as Client C1
    participant L0 as Old Leader L0 (T1)
    participant Maj as Majority {N1, N2} (T2)
    participant C3 as Client C3
    Note over L0,Maj: Partition isolates L0
    C1->>L0: PUT(x=v1) [before partition]
    Maj->>Maj: Elect N1 (T2), Commit PUT(x=v2)
    C3->>L0: GET(x)
    alt ReadIndex OFF (Bug)
        L0-->>C3: "v1" (STALE!)
        Note over C3: Caught by Wing-Gong checker
    else ReadIndex ON
        L0->>Maj: ReadIndexProbe (blocked)
        Note over C3: Times out / retries on N1 -> "v2"
    end
```

## 5. Interactive Time-Travel Explorer (`src/report.rs`)

`faultline demo` compiles curated deterministic simulation traces into a single zero-dependency HTML file (`docs/demo.html`) featuring:
- SVG **space-time swimlane** showing RPC arcs, drops, corruptions, partition bands, leader bars, and crash gaps.
- **Step-back scrubber** replaying Raft role, term, commit index, snapshot index, log length, KV state, and live quorum state.
- **Linearizability proof timeline** plotting `[invoke, complete]` intervals alongside exact witness linearization points.
