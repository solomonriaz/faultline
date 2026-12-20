# faultline

[![CI](https://github.com/solomonriaz/faultline/actions/workflows/ci.yml/badge.svg)](https://github.com/solomonriaz/faultline/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-zero%20dependencies-orange.svg)](Cargo.toml)

**A deterministic distributed Raft KV store, fault-injection simulator, Wing-Gong linearizability verifier, and interactive time-travel trace debugger — written in zero-dependency pure `std` Rust.**

Inspired by FoundationDB, TigerBeetle, Antithesis, and Jepsen/Porcupine, `faultline` replaces flaky sleeps and Docker chaos setups with a single-threaded, seed-reproducible discrete-event kernel that simulates network partitions, dropped/reordered/bit-flipped RPCs, clock drift, gray failures, and power-loss WAL torn writes at **~115k events/sec** — proving five formal invariants on every tick and catching real consensus bugs via intentional ablation tests.

**[Interactive Trace Explorer (`docs/demo.html`)](docs/demo.html)** — open directly in any browser (zero build step, zero external assets).

## Architecture

```mermaid
flowchart LR
    PRNG["Seeded PRNG<br/>SplitMix64 + Xoshiro256**"] --> Sim["Discrete-Event<br/>Chaos Simulator"]
    Sim --> Raft["Pure Raft Core<br/>PreVote • ReadIndex • Snapshot"]
    Raft <--> WAL["CRC32-IEEE WAL<br/>fsync + Torn Writes"]
    Sim --> Inv["5 Continuous<br/>Safety Invariants"]
    Sim --> Lin["Wing-Gong<br/>Linearizability Checker"]
    Sim --> Viz["Interactive HTML/SVG<br/>Time-Travel Explorer"]
```

Read the full design breakdown in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Key Features

- **Pure Deterministic Raft Engine (`src/raft.rs`)**: Leader election, `PreVote`, `AppendEntries` with `(conflict_term, conflict_index)` fast backup, current-term commit rule, `InstallSnapshot` compaction, `ReadIndex` linearizable reads, and `(client_id, seq)` idempotency deduplication across `Put`, `Get`, `Delete`, and atomic `Cas`.
- **Crash-Consistent WAL (`src/wal.rs`)**: Binary framing with real **CRC32-IEEE** checksums, explicit `fsync` durability boundary, torn-write truncation recovery, and header/payload/CRC bit-flip detection.
- **Discrete-Event Fault Simulator (`src/sim.rs`)**: Symmetric/asymmetric partitions, packet drops, duplication, reordering, gray slow nodes, wire corruption, and crashes — all reproducible from a single integer seed with byte-identical trace hashes.
- **Exact Linearizability Verifier (`src/linearizability.rs`)**: Per-key decomposed Wing-Gong backtracking search with memoization and step-budget guard, outputting explicit linearization witness points inside every `[invoke, complete]` interval.
- **Built-in Bug Ablations (`verify-bug`)**: Proves the checker isn't rubber-stamping results by disabling `ReadIndex` (stale read) and client idempotency (duplicate `Cas`) and catching both violations deterministically.
- **Self-Contained Time-Travel Explorer (`src/report.rs`)**: Space-time SVG swimlane diagram, RPC arc filters, partition/crash shading, play/pause/step-back scrubber, live per-node KV & quorum inspector, and linearizability witness timeline.

## Quickstart

```bash
# Run unit, Raft, WAL, replay-determinism, and linearizability tests
cargo test

# Run a 100-seed heavy chaos fuzz campaign
cargo run --release -- fuzz --seeds 100 --faults heavy

# Prove the linearizability checker catches real protocol bugs
cargo run --release -- verify-bug

# Measure simulation & linearizability verification throughput
cargo run --release -- bench

# Run a single reproducible seed and emit an interactive trace explorer
cargo run --release -- simulate --seed 2026 --nodes 5 --steps 600 --faults heavy --html trace.html

# Regenerate the multi-scenario standalone demo
cargo run --release -- demo --out docs/demo.html
```

## Measured Output

All results below were captured directly on this repository with `cargo run --release`:

### Chaos Fuzz Campaign (`faultline fuzz --seeds 100 --faults heavy`)

```text
faultline fuzz: PASS (100/100 seeds, faults=heavy, steps=900)
  elapsed          : 0.78s (128.4 seeds/s, 115541 events/s)
  events simulated : 90000
  invariant checks : 90000 (5/5 safety properties verified)
  kv ops verified  : 1893
  faults exercised : partitions=228, crashes=98, torn_wal=1334B, snapshots=104, corrupt_rpcs=822
```

### Intentional Protocol Ablations (`faultline verify-bug`)

```text
=== Disabled ReadIndex (Stale Read) ===
  control  : PASS [linearizable] (ReadIndex ON)
  ablated  : CAUGHT [NonLinearizable] (ReadIndex OFF (Bug))
  key      : "x"
  evidence : no valid sequential linearization for key "x" across 3 ops:
             #0 C1 PUT(v1)->ok [126,147]; #1 C2 PUT(v2)->ok [570,598]; #2 C3 GET->"v1" [601,603]

=== Disabled Client Idempotency (Duplicate CAS) ===
  control  : PASS [linearizable] (Idempotency ON)
  ablated  : CAUGHT [NonLinearizable] (Idempotency OFF (Bug))
  key      : "x"
  evidence : no valid sequential linearization for key "x" across 5 ops:
             #0 C10 PUT(0)->ok [130,154]; #1 C1 CAS(0->1)->swapped=true(1) [157,419];
             #2 C2 GET->"1" [259,283]; #3 C3 PUT(0)->ok [286,312]; #4 C4 GET->"1" [424,449]

verify-bug summary: PASS (2/2 intentional bugs caught, 2/2 controls linearizable)
```

### Throughput Benchmark (`faultline bench`)

```text
  simulation       : 72000 events across 60 seeds in 0.778s
  events/sec       : 92581 events/s
  seeds/sec        : 77.2 seeds/s (5 nodes, heavy faults, 1200 steps)
  linearizability  : 38186 checks/s (996031 ops/s across 3000 runs, 0.079s)
```

### Curated Scenarios Embedded in `docs/demo.html`

- **Split-Brain Partition & Heal** (`seed=2026`) — minority/majority isolation, PreVote protection, leader failover, heal reconciliation.
- **Cascading Crash & Torn WAL** (`seed=7331`) — repeated power-loss restarts recovering 29 B of torn trailing WAL frames with zero silent corruption.
- **Snapshot Compaction Storm** (`seed=4242`) — partitioned follower catches up across 4 snapshots via `InstallSnapshot` while preserving client sessions.

## Repository Layout

```text
src/
├── prng.rs            # SplitMix64 + Xoshiro256** deterministic RNG
├── wal.rs             # CRC32-IEEE WAL framing, fsync boundary, torn-write recovery
├── raft.rs            # Pure Raft state machine (PreVote, ReadIndex, InstallSnapshot, CAS)
├── sim.rs             # Discrete-event simulator, fault injector, 5 continuous invariants
├── linearizability.rs # Per-key Wing-Gong exact linearizability checker with witness search
├── report.rs          # Self-contained HTML/CSS/SVG/JS time-travel trace explorer
└── main.rs            # CLI (simulate, fuzz, demo, verify-bug, bench)
tests/
├── wal_tests.rs
├── raft_tests.rs
└── sim_and_lin_tests.rs
docs/
├── ARCHITECTURE.md
└── demo.html
```

## License

MIT — see [`LICENSE`](LICENSE).
