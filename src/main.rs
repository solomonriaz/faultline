//! CLI entrypoint for `faultline`.

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Instant;

use faultline::linearizability::{check_linearizability, LinearizabilityResult};
use faultline::report::{render_html_explorer, sim_result_to_json};
use faultline::sim::{
    run_ablation_duplicate_write, run_ablation_stale_read, run_demo_scenarios, run_simulation,
    FaultProfile, SimConfig,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let result = match args[0].as_str() {
        "simulate" => cmd_simulate(&args[1..]),
        "fuzz" => cmd_fuzz(&args[1..]),
        "demo" => cmd_demo(&args[1..]),
        "verify-bug" => cmd_verify_bug(),
        "bench" => cmd_bench(),
        other => Err(format!("unknown subcommand '{other}'\n")),
    };

    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(msg) => {
            eprintln!("error: {msg}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "\
faultline — Deterministic Raft Simulator, WAL Recovery Engine & Trace Explorer

USAGE:
    faultline simulate --seed <N> --nodes <K> --steps <S> --faults <none|light|heavy|extreme> [--html <path>] [--json <path>] [--pre-vote]
    faultline fuzz --seeds <N> --faults <light|heavy|extreme> [--steps <S>]
    faultline demo --out <path>
    faultline verify-bug
    faultline bench"
    );
}

fn cmd_simulate(args: &[String]) -> Result<bool, String> {
    let mut seed: Option<u64> = None;
    let mut nodes: usize = 5;
    let mut steps: usize = 800;
    let mut faults = FaultProfile::Heavy;
    let mut html_out: Option<String> = None;
    let mut json_out: Option<String> = None;
    let mut pre_vote = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                seed = Some(parse_next(args, &mut i, "--seed")?);
            }
            "--nodes" => {
                nodes = parse_next(args, &mut i, "--nodes")?;
            }
            "--steps" => {
                steps = parse_next(args, &mut i, "--steps")?;
            }
            "--faults" => {
                let raw: String = parse_next(args, &mut i, "--faults")?;
                faults = FaultProfile::from_str(&raw)?;
            }
            "--html" => {
                html_out = Some(parse_next(args, &mut i, "--html")?);
            }
            "--json" => {
                json_out = Some(parse_next(args, &mut i, "--json")?);
            }
            "--pre-vote" => {
                pre_vote = true;
            }
            other => return Err(format!("unknown flag '{other}' for simulate")),
        }
        i += 1;
    }

    let seed = seed.unwrap_or(2026);
    if nodes < 3 {
        return Err("--nodes must be >= 3".to_string());
    }

    let mut cfg = SimConfig::new(seed, nodes, steps, faults);
    cfg.pre_vote = pre_vote;
    let t0 = Instant::now();
    let res = run_simulation(&cfg);
    let elapsed = t0.elapsed();

    let s = &res.stats;
    println!(
        "faultline simulate (seed={seed}, nodes={nodes}, faults={faults}, pre_vote={pre_vote})"
    );
    println!(
        "  events processed : {} ({} ms virtual, {:.2} ms wall)",
        s.events_processed,
        s.virtual_duration,
        elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "  elections/leaders: {} / {} (max term T{})",
        s.elections, s.leader_changes, s.max_term
    );
    println!(
        "  rpcs sent/dlv    : {} / {} (drop={}, dup={}, corrupt={})",
        s.rpcs_sent, s.rpcs_delivered, s.rpcs_dropped, s.rpcs_duplicated, s.rpcs_corrupted
    );
    println!(
        "  faults injected  : partitions={}, crashes={}, restarts={}, torn_wal={}B, gray={}",
        s.partitions, s.crashes, s.restarts, s.torn_bytes_recovered, s.gray_failures
    );
    println!(
        "  snapshots        : taken={}, installed={}",
        s.snapshots_taken, s.snapshots_installed
    );
    println!(
        "  kv ops           : {}/{} completed (max commit #{})",
        s.client_ops_completed, s.client_ops_invoked, s.max_commit_index
    );
    println!("  trace hash       : {}", res.trace_hash);

    if let Some(ref v) = res.violation {
        println!(
            "  invariants       : FAIL [{}] @ t={}ms — {}",
            v.kind.as_str(),
            v.time,
            v.detail
        );
    } else {
        println!(
            "  invariants       : PASS (5/5 across {} checks)",
            s.invariant_checks
        );
    }

    match &res.linearizability {
        LinearizabilityResult::Linearizable { witness } => {
            println!(
                "  linearizability  : PASS ({} witness points)",
                witness.len()
            );
        }
        LinearizabilityResult::NonLinearizable { key, reason, .. } => {
            println!("  linearizability  : FAIL (key=\"{key}\") — {reason}");
        }
        LinearizabilityResult::BudgetExceeded { key, steps } => {
            println!("  linearizability  : BUDGET_EXCEEDED (key=\"{key}\", steps={steps})");
        }
    }

    if let Some(path) = json_out {
        write_file(&path, &sim_result_to_json(&res))?;
        println!("  wrote JSON       : {path}");
    }
    if let Some(path) = html_out {
        let html = render_html_explorer(std::slice::from_ref(&res));
        write_file(&path, &html)?;
        println!("  wrote HTML       : {path}");
    }

    Ok(res.passed())
}

fn cmd_fuzz(args: &[String]) -> Result<bool, String> {
    let mut seeds: u64 = 100;
    let mut faults = FaultProfile::Heavy;
    let mut steps: usize = 900;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seeds" => seeds = parse_next(args, &mut i, "--seeds")?,
            "--faults" => {
                let raw: String = parse_next(args, &mut i, "--faults")?;
                faults = FaultProfile::from_str(&raw)?;
            }
            "--steps" => steps = parse_next(args, &mut i, "--steps")?,
            other => return Err(format!("unknown flag '{other}' for fuzz")),
        }
        i += 1;
    }

    if matches!(faults, FaultProfile::None) {
        return Err("fuzz --faults expects light|heavy|extreme".to_string());
    }

    let t0 = Instant::now();
    let mut total_events = 0usize;
    let mut total_invariants = 0usize;
    let mut total_ops = 0usize;
    let mut total_partitions = 0usize;
    let mut total_crashes = 0usize;
    let mut total_torn_bytes = 0usize;
    let mut total_snapshots = 0usize;
    let mut total_corrupt = 0usize;

    for offset in 0..seeds {
        let seed = 1000 + offset;
        let nodes = if offset % 3 == 0 { 5 } else { 3 };
        let mut cfg = SimConfig::new(seed, nodes, steps, faults);
        cfg.pre_vote = offset % 2 == 0;
        cfg.record_trace = false;
        let res = run_simulation(&cfg);

        total_events += res.stats.events_processed;
        total_invariants += res.stats.invariant_checks;
        total_ops += res.stats.client_ops_completed;
        total_partitions += res.stats.partitions;
        total_crashes += res.stats.crashes;
        total_torn_bytes += res.stats.torn_bytes_recovered;
        total_snapshots += res.stats.snapshots_taken + res.stats.snapshots_installed;
        total_corrupt += res.stats.rpcs_corrupted;

        if let Some(v) = res.violation {
            eprintln!(
                "FAIL [INVARIANT] seed={seed} nodes={nodes} faults={faults} pre_vote={}",
                cfg.pre_vote
            );
            eprintln!(
                "  violation : {} at t={}ms (seq {})",
                v.kind.as_str(),
                v.time,
                v.seq
            );
            eprintln!("  detail    : {}", v.detail);
            eprintln!("  replay    : faultline simulate --seed {seed} --nodes {nodes} --steps {steps} --faults {faults}{}", if cfg.pre_vote { " --pre-vote" } else { "" });
            return Ok(false);
        }

        if let LinearizabilityResult::NonLinearizable { key, reason, .. } = res.linearizability {
            eprintln!(
                "FAIL [LINEARIZABILITY] seed={seed} nodes={nodes} faults={faults} pre_vote={}",
                cfg.pre_vote
            );
            eprintln!("  key       : \"{key}\"");
            eprintln!("  reason    : {reason}");
            eprintln!("  replay    : faultline simulate --seed {seed} --nodes {nodes} --steps {steps} --faults {faults}{}", if cfg.pre_vote { " --pre-vote" } else { "" });
            return Ok(false);
        }
    }

    let elapsed = t0.elapsed().as_secs_f64();
    println!("faultline fuzz: PASS ({seeds}/{seeds} seeds, faults={faults}, steps={steps})");
    println!(
        "  elapsed          : {:.2}s ({:.1} seeds/s, {:.0} events/s)",
        elapsed,
        seeds as f64 / elapsed.max(1e-6),
        total_events as f64 / elapsed.max(1e-6)
    );
    println!("  events simulated : {total_events}");
    println!("  invariant checks : {total_invariants} (5/5 safety properties verified)");
    println!("  kv ops verified  : {total_ops}");
    println!("  faults exercised : partitions={total_partitions}, crashes={total_crashes}, torn_wal={total_torn_bytes}B, snapshots={total_snapshots}, corrupt_rpcs={total_corrupt}");
    Ok(true)
}

fn cmd_demo(args: &[String]) -> Result<bool, String> {
    let mut out_path = "docs/demo.html".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => out_path = parse_next(args, &mut i, "--out")?,
            other => return Err(format!("unknown flag '{other}' for demo")),
        }
        i += 1;
    }

    let scenarios = run_demo_scenarios();
    let mut all_ok = true;
    println!(
        "faultline demo: generating {} curated scenarios -> {out_path}",
        scenarios.len()
    );
    for sc in &scenarios {
        let lin_ok = sc.linearizability.is_linearizable();
        let inv_ok = sc.violation.is_none();
        if !lin_ok || !inv_ok {
            all_ok = false;
        }
        println!(
            "  [{}] {} | seed={} events={} part={} crash={} torn={}B snap={}/{} lin={} hash={}",
            if lin_ok && inv_ok { "PASS" } else { "FAIL" },
            sc.config.scenario_name,
            sc.config.seed,
            sc.stats.events_processed,
            sc.stats.partitions,
            sc.stats.crashes,
            sc.stats.torn_bytes_recovered,
            sc.stats.snapshots_taken,
            sc.stats.snapshots_installed,
            if lin_ok { "OK" } else { "FAIL" },
            &sc.trace_hash[..12],
        );
    }

    let html = render_html_explorer(&scenarios);
    write_file(&out_path, &html)?;
    println!("  wrote {} bytes to {out_path}", html.len());
    Ok(all_ok)
}

fn cmd_verify_bug() -> Result<bool, String> {
    println!("faultline verify-bug: running intentional protocol ablations\n");
    let reports = [run_ablation_stale_read(), run_ablation_duplicate_write()];
    let mut all_verified = true;

    for r in &reports {
        let safe_ok = r.safe_result.linearizability.is_linearizable();
        let bug_caught = matches!(
            r.buggy_result.linearizability,
            LinearizabilityResult::NonLinearizable { .. }
        );
        if !safe_ok || !bug_caught {
            all_verified = false;
        }

        println!("=== {} ===", r.name);
        println!("  scenario : {}", r.description);
        println!(
            "  control  : {} ({})",
            if safe_ok {
                "PASS [linearizable]"
            } else {
                "FAIL [unexpected]"
            },
            r.safe_result.config.scenario_name
        );
        match &r.buggy_result.linearizability {
            LinearizabilityResult::NonLinearizable { key, reason, .. } => {
                println!(
                    "  ablated  : CAUGHT [NonLinearizable] ({})",
                    r.buggy_result.config.scenario_name
                );
                println!("  key      : \"{key}\"");
                println!("  evidence : {reason}\n");
            }
            other => {
                println!("  ablated  : MISSED ({other:?})\n");
            }
        }
    }

    if all_verified {
        println!(
            "verify-bug summary: PASS (2/2 intentional bugs caught, 2/2 controls linearizable)"
        );
    } else {
        println!("verify-bug summary: FAIL");
    }
    Ok(all_verified)
}

fn cmd_bench() -> Result<bool, String> {
    println!("faultline bench: measuring deterministic simulation & linearizability throughput");

    // 1. Discrete-event simulation events/sec & seeds/sec.
    let bench_seeds = 60u64;
    let bench_steps = 1200usize;
    let mut total_events = 0usize;
    let mut histories = Vec::with_capacity(bench_seeds as usize);

    let t0 = Instant::now();
    for s in 0..bench_seeds {
        let mut cfg = SimConfig::new(50_000 + s, 5, bench_steps, FaultProfile::Heavy);
        cfg.pre_vote = s % 2 == 0;
        cfg.record_trace = false;
        let res = run_simulation(&cfg);
        total_events += res.stats.events_processed;
        histories.push(res.history);
    }
    let sim_secs = t0.elapsed().as_secs_f64();

    // 2. Standalone Wing-Gong linearizability checks/sec across captured multi-client histories.
    let lin_iters = 50usize;
    let mut lin_checks = 0usize;
    let mut ops_checked = 0usize;
    let t1 = Instant::now();
    for _ in 0..lin_iters {
        for h in &histories {
            let res = check_linearizability(h);
            assert!(res.is_linearizable());
            lin_checks += 1;
            ops_checked += h.len();
        }
    }
    let lin_secs = t1.elapsed().as_secs_f64();

    println!(
        "  simulation       : {total_events} events across {bench_seeds} seeds in {:.3}s",
        sim_secs
    );
    println!(
        "  events/sec       : {:.0} events/s",
        total_events as f64 / sim_secs.max(1e-9)
    );
    println!(
        "  seeds/sec        : {:.1} seeds/s (5 nodes, heavy faults, {bench_steps} steps)",
        bench_seeds as f64 / sim_secs.max(1e-9)
    );
    println!(
        "  linearizability  : {:.0} checks/s ({:.0} ops/s across {lin_checks} runs, {:.3}s)",
        lin_checks as f64 / lin_secs.max(1e-9),
        ops_checked as f64 / lin_secs.max(1e-9),
        lin_secs
    );
    Ok(true)
}

fn parse_next<T: FromStr>(args: &[String], idx: &mut usize, flag: &str) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    *idx += 1;
    let val = args
        .get(*idx)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    val.parse::<T>()
        .map_err(|e| format!("invalid value '{val}' for {flag}: {e}"))
}

fn write_file(path: &str, contents: &str) -> Result<(), String> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }
    fs::write(path, contents).map_err(|e| format!("failed to write {path}: {e}"))
}
