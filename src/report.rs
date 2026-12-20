//! JSON serialization and self-contained interactive HTML/CSS/SVG/JS Trace Explorer.
//!
//! Zero external runtime dependencies: generated HTML files work 100% offline with
//! embedded multi-scenario traces, interactive zoom/filter space-time swimlanes,
//! a step-back time-travel scrubber, dynamic per-node Raft state cards, JSON trace
//! import/export, and a Wing-Gong linearizability proof timeline.

use crate::linearizability::{HistoryOp, LinearizabilityResult};
use crate::sim::{NodeSnapshot, SimResult, TraceEvent, TraceEventKind};

/// Escapes a string as a JSON string literal (including quotes).
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_u64(v: Option<u64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

fn json_opt_usize(v: Option<usize>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

fn json_usize_vec(vs: &[usize]) -> String {
    let mut s = String::from("[");
    for (i, v) in vs.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&v.to_string());
    }
    s.push(']');
    s
}

fn json_snapshot(sn: &NodeSnapshot) -> String {
    let mut kv = String::from("{");
    for (i, (k, v)) in sn.kv.iter().enumerate() {
        if i > 0 {
            kv.push(',');
        }
        kv.push_str(&json_str(k));
        kv.push(':');
        kv.push_str(&json_str(v));
    }
    kv.push('}');

    format!(
        "{{\"node\":{},\"alive\":{},\"role\":{},\"term\":{},\"commit\":{},\"applied\":{},\"logLen\":{},\"snapIdx\":{},\"votedFor\":{},\"leaderId\":{},\"graySlow\":{},\"reachable\":{},\"kv\":{}}}",
        sn.node,
        sn.alive,
        json_str(sn.role.as_str()),
        sn.term,
        sn.commit_index,
        sn.last_applied,
        sn.log_len,
        sn.snapshot_index,
        json_opt_usize(sn.voted_for),
        json_opt_usize(sn.leader_id),
        sn.gray_slow,
        json_usize_vec(&sn.reachable_peers),
        kv
    )
}

fn json_event(ev: &TraceEvent) -> String {
    let body = match &ev.kind {
        TraceEventKind::RoleChange {
            node,
            from,
            to,
            term,
        } => format!(
            "\"type\":\"role_change\",\"node\":{node},\"from\":{},\"to\":{},\"term\":{term}",
            json_str(from.as_str()),
            json_str(to.as_str())
        ),
        TraceEventKind::RpcSend {
            msg_id,
            from,
            to,
            family,
            label,
            term,
            is_heartbeat,
            deliver_time,
            status,
            summary,
            duplicated,
        } => format!(
            "\"type\":\"rpc_send\",\"msgId\":{msg_id},\"from\":{from},\"to\":{to},\"family\":{},\"label\":{},\"term\":{term},\"hb\":{is_heartbeat},\"deliverTime\":{deliver_time},\"status\":{},\"summary\":{},\"dup\":{duplicated}",
            json_str(family),
            json_str(label),
            json_str(status),
            json_str(summary)
        ),
        TraceEventKind::RpcDeliver {
            msg_id,
            from,
            to,
            family,
            label,
            term,
            summary,
        } => format!(
            "\"type\":\"rpc_deliver\",\"msgId\":{msg_id},\"from\":{from},\"to\":{to},\"family\":{},\"label\":{},\"term\":{term},\"summary\":{}",
            json_str(family),
            json_str(label),
            json_str(summary)
        ),
        TraceEventKind::RpcDrop {
            msg_id,
            from,
            to,
            family,
            label,
            term,
            reason,
        } => format!(
            "\"type\":\"rpc_drop\",\"msgId\":{msg_id},\"from\":{from},\"to\":{to},\"family\":{},\"label\":{},\"term\":{term},\"reason\":{}",
            json_str(family),
            json_str(label),
            json_str(reason)
        ),
        TraceEventKind::RpcDup {
            msg_id,
            from,
            to,
            family,
            label,
            term,
        } => format!(
            "\"type\":\"rpc_dup\",\"msgId\":{msg_id},\"from\":{from},\"to\":{to},\"family\":{},\"label\":{},\"term\":{term}",
            json_str(family),
            json_str(label)
        ),
        TraceEventKind::RpcCorrupt {
            msg_id,
            from,
            to,
            family,
            label,
            term,
            expected_crc,
            actual_crc,
        } => format!(
            "\"type\":\"rpc_corrupt\",\"msgId\":{msg_id},\"from\":{from},\"to\":{to},\"family\":{},\"label\":{},\"term\":{term},\"expectedCrc\":{},\"actualCrc\":{}",
            json_str(family),
            json_str(label),
            json_str(&format!("0x{expected_crc:08x}")),
            json_str(&format!("0x{actual_crc:08x}"))
        ),
        TraceEventKind::PartitionStart {
            partition_id,
            mode,
            group_a,
            group_b,
            duration,
        } => format!(
            "\"type\":\"partition_start\",\"partitionId\":{partition_id},\"mode\":{},\"groupA\":{},\"groupB\":{},\"duration\":{duration}",
            json_str(mode),
            json_usize_vec(group_a),
            json_usize_vec(group_b)
        ),
        TraceEventKind::PartitionHeal { partition_id, mode } => format!(
            "\"type\":\"partition_heal\",\"partitionId\":{partition_id},\"mode\":{}",
            json_str(mode)
        ),
        TraceEventKind::NodeCrash {
            node,
            term,
            unsynced_lost,
            torn_bytes,
        } => format!(
            "\"type\":\"node_crash\",\"node\":{node},\"term\":{term},\"unsyncedLost\":{unsynced_lost},\"tornBytes\":{torn_bytes}"
        ),
        TraceEventKind::NodeRestart {
            node,
            term,
            valid_records,
            truncated_bytes,
            snapshot_index,
            log_len,
        } => format!(
            "\"type\":\"node_restart\",\"node\":{node},\"term\":{term},\"validRecords\":{valid_records},\"truncatedBytes\":{truncated_bytes},\"snapIdx\":{snapshot_index},\"logLen\":{log_len}"
        ),
        TraceEventKind::WalRecover {
            node,
            truncated_bytes,
            crc_errors,
            valid_records,
        } => format!(
            "\"type\":\"wal_recover\",\"node\":{node},\"truncatedBytes\":{truncated_bytes},\"crcErrors\":{crc_errors},\"validRecords\":{valid_records}"
        ),
        TraceEventKind::Snapshot {
            node,
            installed,
            last_included_index,
            last_included_term,
            key_count,
        } => format!(
            "\"type\":\"snapshot\",\"node\":{node},\"installed\":{installed},\"snapIdx\":{last_included_index},\"snapTerm\":{last_included_term},\"keyCount\":{key_count}"
        ),
        TraceEventKind::GrayFailureStart {
            node,
            multiplier,
            duration,
        } => format!(
            "\"type\":\"gray_start\",\"node\":{node},\"multiplier\":{multiplier},\"duration\":{duration}"
        ),
        TraceEventKind::GrayFailureEnd { node } => {
            format!("\"type\":\"gray_end\",\"node\":{node}")
        }
        TraceEventKind::ClientInvoke {
            op_id,
            client_id,
            target,
            key,
            label,
        } => format!(
            "\"type\":\"client_invoke\",\"opId\":{op_id},\"clientId\":{client_id},\"target\":{target},\"key\":{},\"label\":{}",
            json_str(key),
            json_str(label)
        ),
        TraceEventKind::ClientComplete {
            op_id,
            client_id,
            from,
            key,
            label,
            result,
        } => format!(
            "\"type\":\"client_complete\",\"opId\":{op_id},\"clientId\":{client_id},\"from\":{from},\"key\":{},\"label\":{},\"result\":{}",
            json_str(key),
            json_str(label),
            json_str(result)
        ),
        TraceEventKind::CommitAdvance {
            node,
            term,
            commit_index,
        } => format!(
            "\"type\":\"commit_advance\",\"node\":{node},\"term\":{term},\"commit\":{commit_index}"
        ),
        TraceEventKind::InvariantCheck { passed, total, ok } => {
            format!("\"type\":\"invariant_check\",\"passed\":{passed},\"total\":{total},\"ok\":{ok}")
        }
    };

    let state_field = match &ev.cluster_state {
        Some(snaps) => {
            let mut s = String::from(",\"state\":[");
            for (i, sn) in snaps.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&json_snapshot(sn));
            }
            s.push(']');
            s
        }
        None => String::new(),
    };

    format!(
        "{{\"seq\":{},\"t\":{},{body}{state_field}}}",
        ev.seq, ev.time
    )
}

fn json_history_op(op: &HistoryOp) -> String {
    let res = op
        .result
        .as_ref()
        .map(|r| json_str(&r.short_label()))
        .unwrap_or_else(|| "null".to_string());
    format!(
        "{{\"id\":{},\"clientId\":{},\"key\":{},\"invoke\":{},\"complete\":{},\"label\":{},\"result\":{},\"isRead\":{}}}",
        op.id,
        op.client_id,
        json_str(&op.key),
        op.invoke_time,
        json_opt_u64(op.complete_time),
        json_str(&op.kind.short_label()),
        res,
        op.kind.is_read()
    )
}

fn json_linearizability(lin: &LinearizabilityResult) -> String {
    match lin {
        LinearizabilityResult::Linearizable { witness } => {
            let mut w = String::from("[");
            for (i, pt) in witness.iter().enumerate() {
                if i > 0 {
                    w.push(',');
                }
                w.push_str(&format!(
                    "{{\"opId\":{},\"key\":{},\"order\":{},\"t\":{:.3}}}",
                    pt.op_id,
                    json_str(&pt.key),
                    pt.order_index,
                    pt.linearization_time
                ));
            }
            w.push(']');
            format!("{{\"status\":\"linearizable\",\"witness\":{w}}}")
        }
        LinearizabilityResult::NonLinearizable {
            key,
            reason,
            operations,
        } => {
            let mut ids = String::from("[");
            for (i, o) in operations.iter().enumerate() {
                if i > 0 {
                    ids.push(',');
                }
                ids.push_str(&o.id.to_string());
            }
            ids.push(']');
            format!(
                "{{\"status\":\"non_linearizable\",\"key\":{},\"reason\":{},\"badOpIds\":{ids}}}",
                json_str(key),
                json_str(reason)
            )
        }
        LinearizabilityResult::BudgetExceeded { key, steps } => format!(
            "{{\"status\":\"budget_exceeded\",\"key\":{},\"steps\":{steps}}}",
            json_str(key)
        ),
    }
}

/// Serializes a single [`SimResult`] into a compact JSON string suitable for export/import.
pub fn sim_result_to_json(res: &SimResult) -> String {
    let mut events = String::from("[");
    for (i, ev) in res.trace.iter().enumerate() {
        if i > 0 {
            events.push(',');
        }
        events.push_str(&json_event(ev));
    }
    events.push(']');

    let mut hist = String::from("[");
    for (i, op) in res.history.iter().enumerate() {
        if i > 0 {
            hist.push(',');
        }
        hist.push_str(&json_history_op(op));
    }
    hist.push(']');

    let mut finals = String::from("[");
    for (i, sn) in res.final_snapshots.iter().enumerate() {
        if i > 0 {
            finals.push(',');
        }
        finals.push_str(&json_snapshot(sn));
    }
    finals.push(']');

    let violation_json = match &res.violation {
        Some(v) => format!(
            "{{\"kind\":{},\"time\":{},\"seq\":{},\"detail\":{}}}",
            json_str(v.kind.as_str()),
            v.time,
            v.seq,
            json_str(&v.detail)
        ),
        None => "null".to_string(),
    };

    let s = &res.stats;
    format!(
        "{{\"name\":{},\"description\":{},\"seed\":{},\"nodes\":{},\"faults\":{},\"preVote\":{},\"readIndex\":{},\"idempotency\":{},\"duration\":{},\"traceHash\":{},\"stats\":{{\"events\":{},\"elections\":{},\"leaderChanges\":{},\"rpcsSent\":{},\"rpcsDelivered\":{},\"rpcsDropped\":{},\"rpcsDuplicated\":{},\"rpcsCorrupted\":{},\"partitions\":{},\"crashes\":{},\"restarts\":{},\"tornBytes\":{},\"snapshotsTaken\":{},\"snapshotsInstalled\":{},\"grayFailures\":{},\"opsInvoked\":{},\"opsCompleted\":{},\"maxTerm\":{},\"maxCommit\":{},\"invariantChecks\":{},\"staleReads\":{}}},\"violation\":{violation_json},\"linearizability\":{},\"history\":{hist},\"finalState\":{finals},\"events\":{events}}}",
        json_str(&res.config.scenario_name),
        json_str(&res.config.scenario_desc),
        res.config.seed,
        res.config.nodes,
        json_str(res.config.faults.as_str()),
        res.config.pre_vote,
        res.config.enable_read_index,
        res.config.enable_idempotency,
        s.virtual_duration,
        json_str(&res.trace_hash),
        s.events_processed,
        s.elections,
        s.leader_changes,
        s.rpcs_sent,
        s.rpcs_delivered,
        s.rpcs_dropped,
        s.rpcs_duplicated,
        s.rpcs_corrupted,
        s.partitions,
        s.crashes,
        s.restarts,
        s.torn_bytes_recovered,
        s.snapshots_taken,
        s.snapshots_installed,
        s.gray_failures,
        s.client_ops_invoked,
        s.client_ops_completed,
        s.max_term,
        s.max_commit_index,
        s.invariant_checks,
        s.stale_reads_served,
        json_linearizability(&res.linearizability),
    )
}

/// Renders a self-contained dark-theme interactive HTML/CSS/SVG/JS Trace Explorer.
pub fn render_html_explorer(scenarios: &[SimResult]) -> String {
    let mut embedded = String::from("[");
    for (i, sc) in scenarios.iter().enumerate() {
        if i > 0 {
            embedded.push(',');
        }
        embedded.push_str(&sim_result_to_json(sc));
    }
    embedded.push(']');
    // Prevent premature closing of the inline <script> tag if any string contains `</`.
    let safe_embedded = embedded.replace("</", "<\\/");

    HTML_TEMPLATE.replace("__FAULTLINE_SCENARIOS_JSON__", &safe_embedded)
}

const HTML_TEMPLATE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>faultline — Deterministic Raft Trace Explorer</title>
<style>
  :root {
    --bg: #080a0f;
    --surface: #0f131b;
    --surface-2: #151b26;
    --surface-3: #1c2433;
    --border: rgba(148, 163, 184, 0.14);
    --border-strong: rgba(148, 163, 184, 0.28);
    --text: #e6edf7;
    --muted: #8a97ae;
    --dim: #5d6980;
    --rv: #a78bfa;
    --pv: #38bdf8;
    --ae: #34d399;
    --snap: #fbbf24;
    --ri: #22d3ee;
    --drop: #f87171;
    --corrupt: #fb7185;
    --pass: #10b981;
    --fail: #ef4444;
    --warn: #f59e0b;
    --mono: "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; background: var(--bg); color: var(--text);
    font-family: var(--sans); font-size: 13px; line-height: 1.45;
    -webkit-font-smoothing: antialiased;
  }
  body {
    background-image:
      radial-gradient(ellipse 80% 45% at 50% -10%, rgba(56, 189, 248, 0.08), transparent 60%),
      radial-gradient(ellipse 55% 40% at 90% 10%, rgba(167, 139, 250, 0.07), transparent 60%);
    min-height: 100vh;
  }
  .shell { max-width: 1520px; margin: 0 auto; padding: 16px 20px 40px; }

  /* Header */
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; padding-bottom: 14px; border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand-title { font-weight: 700; font-size: 16px; letter-spacing: -0.02em; }
  .brand-sub { color: var(--muted); font-size: 11px; font-family: var(--mono); }
  .top-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .scenario-tabs { display: flex; flex-wrap: wrap; gap: 6px; }
  .tab-btn, .action-btn {
    border: 1px solid var(--border); background: var(--surface); color: var(--muted);
    padding: 6px 11px; border-radius: 7px; font-size: 12px; cursor: pointer;
    font-family: var(--sans); transition: all 140ms ease; display: inline-flex;
    align-items: center; gap: 6px;
  }
  .tab-btn:hover, .action-btn:hover { color: var(--text); border-color: var(--border-strong); background: var(--surface-2); }
  .tab-btn.active {
    color: #fff; background: linear-gradient(135deg, rgba(56,189,248,0.18), rgba(167,139,250,0.18));
    border-color: rgba(56, 189, 248, 0.55); box-shadow: 0 0 0 1px rgba(56,189,248,0.15) inset;
  }
  .action-btn { font-family: var(--mono); font-size: 11px; }
  .hidden-input { display: none; }

  /* Summary Banner */
  .banner {
    margin-top: 14px; background: var(--surface); border: 1px solid var(--border);
    border-radius: 11px; padding: 14px 16px; display: flex; flex-wrap: wrap;
    align-items: center; justify-content: space-between; gap: 14px;
  }
  .banner-info h1 { margin: 0 0 4px; font-size: 17px; font-weight: 650; letter-spacing: -0.02em; }
  .banner-info p { margin: 0; color: var(--muted); max-width: 780px; font-size: 12.5px; }
  .pill-row { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .pill {
    font-family: var(--mono); font-size: 11px; padding: 3px 8px; border-radius: 999px;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
    white-space: nowrap;
  }
  .pill.pass { background: rgba(16, 185, 129, 0.14); border-color: rgba(16, 185, 129, 0.45); color: #6ee7b7; }
  .pill.fail { background: rgba(239, 68, 68, 0.16); border-color: rgba(239, 68, 68, 0.5); color: #fca5a5; }
  .pill.warn { background: rgba(251, 191, 36, 0.12); border-color: rgba(251, 191, 36, 0.4); color: #fde68a; }
  .pill.muted { color: var(--muted); }

  /* Metrics Grid */
  .metrics {
    margin-top: 12px; display: grid; grid-template-columns: repeat(auto-fit, minmax(132px, 1fr));
    gap: 8px;
  }
  .metric {
    background: var(--surface); border: 1px solid var(--border); border-radius: 9px;
    padding: 9px 12px;
  }
  .metric .k { color: var(--muted); font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; }
  .metric .v { font-family: var(--mono); font-size: 17px; font-weight: 650; margin-top: 2px; }
  .metric .s { color: var(--dim); font-family: var(--mono); font-size: 10.5px; }

  /* Panel */
  .panel {
    margin-top: 14px; background: var(--surface); border: 1px solid var(--border);
    border-radius: 11px; overflow: hidden;
  }
  .panel-head {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 10px; padding: 10px 14px; background: rgba(21, 27, 38, 0.72);
    border-bottom: 1px solid var(--border);
  }
  .panel-title {
    font-weight: 650; font-size: 12.5px; letter-spacing: 0.01em;
    display: flex; align-items: center; gap: 8px;
  }
  .dot-accent { width: 8px; height: 8px; border-radius: 50%; background: var(--pv); box-shadow: 0 0 8px var(--pv); }

  /* Filter Chips */
  .filters { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
  .chip {
    display: inline-flex; align-items: center; gap: 5px; font-family: var(--mono);
    font-size: 10.5px; padding: 3px 8px; border-radius: 6px; cursor: pointer;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--muted);
    user-select: none; transition: all 120ms ease;
  }
  .chip .swatch { width: 7px; height: 7px; border-radius: 50%; opacity: 0.45; }
  .chip.on { color: var(--text); border-color: var(--border-strong); background: var(--surface-3); }
  .chip.on .swatch { opacity: 1; }
  .zoom-box { display: inline-flex; align-items: center; gap: 6px; margin-left: 6px; font-family: var(--mono); font-size: 11px; color: var(--muted); }
  .zoom-box input[type="range"] { width: 86px; accent-color: var(--pv); }

  /* Swimlane */
  .svg-scroll { overflow-x: auto; overflow-y: hidden; background: #0a0d14; position: relative; }
  svg { display: block; }
  .rpc-arc { cursor: pointer; transition: opacity 100ms ease, stroke-width 100ms ease; }
  .rpc-arc:hover { opacity: 1 !important; stroke-width: 2.6 !important; }
  .marker-hit { cursor: pointer; }

  /* Scrubber */
  .scrubber-bar {
    padding: 12px 14px; background: var(--surface-2); border-top: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 10px;
  }
  .transport-row {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;
  }
  .btn-group { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
  .ctrl-btn {
    border: 1px solid var(--border); background: var(--surface); color: var(--text);
    padding: 5px 9px; border-radius: 6px; font-family: var(--mono); font-size: 11px;
    cursor: pointer; transition: all 120ms ease;
  }
  .ctrl-btn:hover { background: var(--surface-3); border-color: var(--border-strong); }
  .ctrl-btn.primary { background: rgba(56, 189, 248, 0.2); border-color: rgba(56, 189, 248, 0.55); color: #bae6fd; }
  .ctrl-btn.jump { color: var(--muted); font-size: 10.5px; }
  .ctrl-btn.jump:hover { color: var(--text); }
  .time-readout { font-family: var(--mono); font-size: 12px; color: var(--text); display: flex; align-items: center; gap: 10px; }
  .slider-wrap { position: relative; padding-bottom: 10px; }
  .slider-wrap input[type="range"] { width: 100%; accent-color: var(--pv); cursor: pointer; margin: 0; }
  .tick-track { position: relative; height: 6px; margin-top: 2px; }
  .tick-mark { position: absolute; top: 0; width: 2px; height: 6px; border-radius: 1px; transform: translateX(-1px); opacity: 0.85; }
  .caption-line {
    font-family: var(--mono); font-size: 11.5px; color: var(--muted);
    background: #0b0e15; border: 1px solid var(--border); border-radius: 6px;
    padding: 5px 9px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }

  /* Node Cards */
  .nodes-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(225px, 1fr));
    gap: 10px; padding: 14px;
  }
  .node-card {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 9px;
    padding: 10px 12px; transition: border-color 140ms ease, box-shadow 140ms ease;
  }
  .node-card.leader { border-color: rgba(52, 211, 153, 0.55); box-shadow: 0 0 0 1px rgba(52,211,153,0.14) inset; }
  .node-card.candidate { border-color: rgba(167, 139, 250, 0.55); }
  .node-card.crashed { border-color: rgba(248, 113, 113, 0.45); background: rgba(40, 15, 20, 0.45); opacity: 0.86; }
  .node-top { display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; }
  .node-name { font-family: var(--mono); font-weight: 700; font-size: 13px; }
  .role-badge {
    font-family: var(--mono); font-size: 10px; font-weight: 650; text-transform: uppercase;
    padding: 2px 7px; border-radius: 999px; letter-spacing: 0.04em;
  }
  .role-leader { background: rgba(52,211,153,0.18); color: #6ee7b7; border: 1px solid rgba(52,211,153,0.45); }
  .role-candidate { background: rgba(167,139,250,0.18); color: #ddd6fe; border: 1px solid rgba(167,139,250,0.45); }
  .role-follower { background: rgba(148,163,184,0.12); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.28); }
  .role-crashed { background: rgba(248,113,113,0.2); color: #fca5a5; border: 1px solid rgba(248,113,113,0.5); }
  .node-stats {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 5px;
    font-family: var(--mono); font-size: 10.5px; margin-bottom: 8px;
  }
  .ns-cell { background: #0c1018; border: 1px solid rgba(148,163,184,0.08); border-radius: 5px; padding: 3px 6px; }
  .ns-cell span { display: block; color: var(--dim); font-size: 9.5px; }
  .ns-cell b { color: var(--text); font-weight: 600; }
  .quorum-row { display: flex; align-items: center; justify-content: space-between; font-family: var(--mono); font-size: 10px; margin-bottom: 7px; color: var(--muted); }
  .peer-dots { display: inline-flex; gap: 3px; }
  .peer-dot { width: 10px; height: 10px; border-radius: 3px; font-size: 7px; line-height: 10px; text-align: center; background: rgba(148,163,184,0.15); color: var(--dim); }
  .peer-dot.ok { background: rgba(52,211,153,0.28); color: #a7f3d0; }
  .kv-chips { display: flex; flex-wrap: wrap; gap: 4px; }
  .kv-chip { font-family: var(--mono); font-size: 10px; background: #0a0e16; border: 1px solid var(--border); border-radius: 4px; padding: 2px 5px; color: #cbd5e1; }
  .kv-chip b { color: var(--pv); font-weight: 600; }
  .slow-tag { font-family: var(--mono); font-size: 9.5px; color: #fde68a; background: rgba(245,158,11,0.16); border: 1px solid rgba(245,158,11,0.4); border-radius: 4px; padding: 1px 4px; margin-left: 4px; }

  /* Two-column lower section */
  .split-2 { display: grid; grid-template-columns: 1.05fr 1fr; gap: 14px; margin-top: 14px; }
  @media (max-width: 1020px) { .split-2 { grid-template-columns: 1fr; } }
  .split-2 .panel { margin-top: 0; }
  .inspector-body { padding: 12px 14px; font-family: var(--mono); font-size: 11.5px; }
  .kv-table { width: 100%; border-collapse: collapse; }
  .kv-table td { padding: 4px 6px; border-bottom: 1px solid rgba(148,163,184,0.08); vertical-align: top; }
  .kv-table td:first-child { color: var(--muted); width: 140px; }
  .ev-log { max-height: 280px; overflow-y: auto; font-family: var(--mono); font-size: 11px; }
  .ev-row {
    display: grid; grid-template-columns: 58px 104px 1fr; gap: 8px;
    padding: 5px 12px; border-bottom: 1px solid rgba(148,163,184,0.07);
    cursor: pointer; align-items: center;
  }
  .ev-row:hover { background: var(--surface-2); }
  .ev-row.active { background: rgba(56,189,248,0.12); border-left: 2px solid var(--pv); }
  .ev-t { color: var(--dim); }
  .ev-kind { font-weight: 600; }
  .ev-msg { color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  /* Linearizability */
  .lin-banner {
    padding: 9px 14px; font-family: var(--mono); font-size: 11.5px;
    border-bottom: 1px solid var(--border);
  }
  .lin-banner.ok { background: rgba(16,185,129,0.09); color: #6ee7b7; }
  .lin-banner.bad { background: rgba(239,68,68,0.12); color: #fca5a5; }
  .lin-op { cursor: pointer; }
  .lin-op:hover rect { stroke-width: 1.8; }

  /* Tooltip */
  #tooltip {
    position: fixed; pointer-events: none; z-index: 9999; display: none;
    max-width: 340px; background: rgba(10, 14, 22, 0.96);
    border: 1px solid var(--border-strong); border-radius: 8px;
    padding: 8px 10px; font-family: var(--mono); font-size: 11px; color: var(--text);
    box-shadow: 0 12px 28px rgba(0, 0, 0, 0.55); backdrop-filter: blur(8px);
  }
  #tooltip .tt-title { font-weight: 700; margin-bottom: 3px; }
  #tooltip .tt-row { color: var(--muted); }
  footer {
    margin-top: 20px; text-align: center; color: var(--dim);
    font-family: var(--mono); font-size: 11px;
  }
</style>
</head>
<body>
<div class="shell">
  <header>
    <div class="brand">
      <svg width="30" height="30" viewBox="0 0 32 32" aria-hidden="true">
        <rect x="2" y="2" width="28" height="28" rx="7" fill="#111827" stroke="#38bdf8" stroke-opacity="0.45"/>
        <path d="M5 17 L11 17 L14 9 L18 23 L21 15 L27 15" fill="none" stroke="#38bdf8" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
        <circle cx="14" cy="9" r="2.2" fill="#a78bfa"/>
        <circle cx="18" cy="23" r="2.2" fill="#f87171"/>
      </svg>
      <div>
        <div class="brand-title">faultline</div>
        <div class="brand-sub">deterministic raft simulator &amp; trace explorer · offline</div>
      </div>
    </div>
    <div class="top-actions">
      <div id="scenario-tabs" class="scenario-tabs"></div>
      <label class="action-btn" for="load-json">Load JSON</label>
      <input id="load-json" class="hidden-input" type="file" accept=".json,application/json" />
      <button id="export-json" class="action-btn" type="button">Export JSON</button>
    </div>
  </header>

  <section class="banner">
    <div class="banner-info">
      <h1 id="sc-title"></h1>
      <p id="sc-desc"></p>
    </div>
    <div id="sc-pills" class="pill-row"></div>
  </section>

  <section id="metrics" class="metrics"></section>

  <section class="panel">
    <div class="panel-head">
      <div class="panel-title"><span class="dot-accent"></span>Space-Time Swimlane Diagram</div>
      <div class="filters" id="filter-chips"></div>
    </div>
    <div class="svg-scroll" id="swimlane-scroll">
      <svg id="swimlane-svg"></svg>
    </div>
    <div class="scrubber-bar">
      <div class="transport-row">
        <div class="btn-group">
          <button class="ctrl-btn" id="btn-start" title="Jump to start">|&lt;</button>
          <button class="ctrl-btn" id="btn-prev" title="Step back (Left Arrow)">&lt;</button>
          <button class="ctrl-btn primary" id="btn-play" title="Play / Pause (Space)">Play</button>
          <button class="ctrl-btn" id="btn-next" title="Step forward (Right Arrow)">&gt;</button>
          <button class="ctrl-btn" id="btn-end" title="Jump to end">&gt;|</button>
          <select id="speed-sel" class="ctrl-btn" title="Playback speed">
            <option value="0.5">0.5x</option>
            <option value="1" selected>1x</option>
            <option value="2">2x</option>
            <option value="4">4x</option>
          </select>
        </div>
        <div class="btn-group">
          <button class="ctrl-btn jump" id="jmp-election">Next Election</button>
          <button class="ctrl-btn jump" id="jmp-partition">Next Partition</button>
          <button class="ctrl-btn jump" id="jmp-crash">Next Crash</button>
          <button class="ctrl-btn jump" id="jmp-snapshot">Next Snapshot</button>
        </div>
        <div class="time-readout">
          <span id="time-now">t = 0 ms</span>
          <span id="frame-now" style="color:var(--muted)">0 / 0</span>
        </div>
      </div>
      <div class="slider-wrap">
        <input id="scrubber" type="range" min="0" max="0" value="0" />
        <div class="tick-track" id="tick-track"></div>
      </div>
      <div class="caption-line" id="scrubber-caption">Ready</div>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head">
      <div class="panel-title"><span class="dot-accent" style="background:var(--ae);box-shadow:0 0 8px var(--ae)"></span>Time-Travel Cluster State</div>
      <span id="cluster-quorum-label" class="pill muted"></span>
    </div>
    <div class="nodes-grid" id="nodes-grid"></div>
  </section>

  <div class="split-2">
    <section class="panel">
      <div class="panel-head">
        <div class="panel-title"><span class="dot-accent" style="background:var(--rv);box-shadow:0 0 8px var(--rv)"></span>Event Inspector</div>
        <span id="insp-badge" class="pill muted">click any arc or row</span>
      </div>
      <div class="inspector-body" id="inspector-body">Select an event on the swimlane diagram or in the log to inspect its full fields.</div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div class="panel-title"><span class="dot-accent" style="background:var(--snap);box-shadow:0 0 8px var(--snap)"></span>Trace Event Stream</div>
        <input id="log-filter" type="text" placeholder="filter events..." style="background:var(--surface-2);border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:6px;font-family:var(--mono);font-size:11px;width:155px;" />
      </div>
      <div class="ev-log" id="ev-log"></div>
    </section>
  </div>

  <section class="panel">
    <div class="panel-head">
      <div class="panel-title"><span class="dot-accent" style="background:var(--ri);box-shadow:0 0 8px var(--ri)"></span>Linearizability Proof Timeline (Wing-Gong Per-Key Witness)</div>
      <button class="ctrl-btn jump" id="clear-highlight" type="button" style="display:none">Clear Window Highlight</button>
    </div>
    <div id="lin-banner" class="lin-banner ok"></div>
    <div class="svg-scroll" id="lin-scroll">
      <svg id="lin-svg"></svg>
    </div>
  </section>

  <footer>Generated by <strong>faultline</strong> · Pure Rust std · Zero external dependencies · Offline-ready single-file HTML trace explorer</footer>
</div>

<div id="tooltip"></div>

<script>
const SCENARIOS = __FAULTLINE_SCENARIOS_JSON__;

const COLORS = {
  RequestVote: "#a78bfa",
  PreVote: "#38bdf8",
  AppendEntries: "#34d399",
  InstallSnapshot: "#fbbf24",
  ReadIndex: "#22d3ee",
  Dropped: "#f87171",
  Corrupted: "#fb7185"
};

const appState = {
  scenarios: SCENARIOS.slice(),
  scenarioIdx: 0,
  cursor: 0,
  playing: false,
  timerId: null,
  speed: 1,
  zoom: 1,
  highlightWindow: null,
  selectedEventIdx: null,
  filters: {
    RequestVote: true,
    PreVote: true,
    AppendEntries: true,
    InstallSnapshot: true,
    ReadIndex: true,
    Heartbeats: false,
    Drops: true,
    Corrupt: true
  },
  frames: [],
  keyFrames: []
};

const $ = (id) => document.getElementById(id);

function currentScenario() {
  return appState.scenarios[appState.scenarioIdx];
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
  }[c]));
}

function showTooltip(evt, title, rows) {
  const tt = $("tooltip");
  tt.innerHTML = `<div class="tt-title">${escapeHtml(title)}</div>` +
    rows.map((r) => `<div class="tt-row">${escapeHtml(r)}</div>`).join("");
  tt.style.display = "block";
  const pad = 12;
  const maxX = window.innerWidth - tt.offsetWidth - pad;
  const maxY = window.innerHeight - tt.offsetHeight - pad;
  tt.style.left = Math.max(pad, Math.min(maxX, evt.clientX + 14)) + "px";
  tt.style.top = Math.max(pad, Math.min(maxY, evt.clientY + 14)) + "px";
}

function hideTooltip() {
  $("tooltip").style.display = "none";
}

function svgEl(tag, attrs, text) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
  }
  if (text !== undefined) el.textContent = text;
  return el;
}

function eventSummary(ev) {
  switch (ev.type) {
    case "role_change": return `N${ev.node} ${ev.from} -> ${ev.to} (T${ev.term})`;
    case "rpc_send": return `N${ev.from} -> N${ev.to} ${ev.label} ${ev.summary} [${ev.status}]`;
    case "rpc_deliver": return `N${ev.from} -> N${ev.to} ${ev.label} delivered`;
    case "rpc_drop": return `N${ev.from} -> N${ev.to} ${ev.label} dropped (${ev.reason})`;
    case "rpc_dup": return `N${ev.from} -> N${ev.to} ${ev.label} duplicated`;
    case "rpc_corrupt": return `N${ev.from} -> N${ev.to} ${ev.label} CRC ${ev.expectedCrc} != ${ev.actualCrc}`;
    case "partition_start": return `P#${ev.partitionId} ${ev.mode} [${ev.groupA.join(",")}] | [${ev.groupB.join(",")}] (${ev.duration}ms)`;
    case "partition_heal": return `P#${ev.partitionId} healed (${ev.mode})`;
    case "node_crash": return `N${ev.node} crashed (T${ev.term}, torn=${ev.tornBytes}B, lost=${ev.unsyncedLost}B)`;
    case "node_restart": return `N${ev.node} restarted (T${ev.term}, rec=${ev.validRecords}, trunc=${ev.truncatedBytes}B)`;
    case "wal_recover": return `N${ev.node} WAL recovered: -${ev.truncatedBytes}B (${ev.validRecords} valid frames)`;
    case "snapshot": return `N${ev.node} ${ev.installed ? "installed" : "took"} snap@${ev.snapIdx} (T${ev.snapTerm}, ${ev.keyCount} keys)`;
    case "gray_start": return `N${ev.node} gray failure ${ev.multiplier}x slow (${ev.duration}ms)`;
    case "gray_end": return `N${ev.node} gray failure cleared`;
    case "client_invoke": return `C${ev.clientId} -> N${ev.target} ${ev.label} on ${ev.key}`;
    case "client_complete": return `C${ev.clientId} <- N${ev.from} ${ev.label} = ${ev.result}`;
    case "commit_advance": return `N${ev.node} commit -> ${ev.commit} (T${ev.term})`;
    default: return ev.type;
  }
}

function eventColor(ev) {
  if (ev.type === "rpc_send") {
    if (ev.status === "dropped") return COLORS.Dropped;
    if (ev.status === "corrupted") return COLORS.Corrupted;
    return COLORS[ev.family] || "#94a3b8";
  }
  if (ev.type === "role_change") return ev.to === "leader" ? COLORS.AppendEntries : COLORS.RequestVote;
  if (ev.type === "partition_start" || ev.type === "partition_heal") return COLORS.Dropped;
  if (ev.type === "node_crash" || ev.type === "node_restart" || ev.type === "wal_recover") return COLORS.InstallSnapshot;
  if (ev.type === "snapshot") return COLORS.InstallSnapshot;
  if (ev.type === "gray_start" || ev.type === "gray_end") return "#f59e0b";
  if (ev.type === "client_invoke" || ev.type === "client_complete") return COLORS.ReadIndex;
  return "#94a3b8";
}

function buildScenarioTabs() {
  const host = $("scenario-tabs");
  host.innerHTML = "";
  appState.scenarios.forEach((sc, idx) => {
    const b = document.createElement("button");
    b.className = "tab-btn" + (idx === appState.scenarioIdx ? " active" : "");
    b.type = "button";
    const ok = !sc.violation && sc.linearizability.status === "linearizable";
    const dot = `<span style="width:6px;height:6px;border-radius:50%;background:${ok ? "#10b981" : "#ef4444"}"></span>`;
    b.innerHTML = `${dot}${escapeHtml(sc.name)}`;
    b.onclick = () => selectScenario(idx);
    host.appendChild(b);
  });
}

function buildFilterChips() {
  const host = $("filter-chips");
  host.innerHTML = "";
  const items = [
    ["RequestVote", COLORS.RequestVote],
    ["PreVote", COLORS.PreVote],
    ["AppendEntries", COLORS.AppendEntries],
    ["InstallSnapshot", COLORS.InstallSnapshot],
    ["ReadIndex", COLORS.ReadIndex],
    ["Heartbeats", "#64748b"],
    ["Drops", COLORS.Dropped],
    ["Corrupt", COLORS.Corrupted]
  ];
  for (const [key, col] of items) {
    const chip = document.createElement("span");
    chip.className = "chip" + (appState.filters[key] ? " on" : "");
    chip.innerHTML = `<span class="swatch" style="background:${col}"></span>${escapeHtml(key)}`;
    chip.onclick = () => {
      appState.filters[key] = !appState.filters[key];
      chip.classList.toggle("on", appState.filters[key]);
      renderSwimlane();
    };
    host.appendChild(chip);
  }
  const zb = document.createElement("div");
  zb.className = "zoom-box";
  zb.innerHTML = `<span>Zoom</span><input id="zoom-slider" type="range" min="1" max="4" step="0.25" value="${appState.zoom}" /><span id="zoom-val">${appState.zoom.toFixed(1)}x</span>`;
  host.appendChild(zb);
  $("zoom-slider").oninput = (e) => {
    appState.zoom = parseFloat(e.target.value);
    $("zoom-val").textContent = appState.zoom.toFixed(1) + "x";
    renderSwimlane();
  };
}

function selectScenario(idx) {
  stopPlayback();
  appState.scenarioIdx = idx;
  appState.highlightWindow = null;
  appState.selectedEventIdx = null;
  $("clear-highlight").style.display = "none";
  const sc = currentScenario();
  appState.frames = sc.events || [];
  // Build scrubber frame indices covering significant transitions + sampled sends.
  appState.keyFrames = [];
  for (let i = 0; i < appState.frames.length; i++) {
    const ev = appState.frames[i];
    if (ev.state || i === 0 || i === appState.frames.length - 1) {
      appState.keyFrames.push(i);
    }
  }
  if (appState.keyFrames.length === 0) appState.keyFrames = [0];
  appState.cursor = appState.keyFrames.length - 1;

  buildScenarioTabs();
  renderSummary();
  renderTickMarks();
  const scr = $("scrubber");
  scr.min = 0;
  scr.max = Math.max(0, appState.keyFrames.length - 1);
  scr.value = appState.cursor;
  renderSwimlane();
  renderScrubberFrame();
  renderEventLog();
  renderLinearizability();
  inspectEvent(appState.keyFrames[appState.cursor]);
}

function renderSummary() {
  const sc = currentScenario();
  $("sc-title").textContent = sc.name;
  $("sc-desc").textContent = sc.description || "";
  const pills = $("sc-pills");
  const linOk = sc.linearizability.status === "linearizable";
  const invOk = !sc.violation;
  pills.innerHTML = [
    `<span class="pill muted">seed=${sc.seed}</span>`,
    `<span class="pill muted">${sc.nodes} nodes</span>`,
    `<span class="pill muted">faults=${escapeHtml(sc.faults)}</span>`,
    `<span class="pill ${sc.preVote ? "pass" : "muted"}">PreVote ${sc.preVote ? "ON" : "OFF"}</span>`,
    `<span class="pill ${sc.readIndex ? "pass" : "fail"}">ReadIndex ${sc.readIndex ? "ON" : "OFF"}</span>`,
    `<span class="pill ${sc.idempotency ? "pass" : "fail"}">Idempotency ${sc.idempotency ? "ON" : "OFF"}</span>`,
    `<span class="pill ${invOk ? "pass" : "fail"}">Invariants ${invOk ? "5/5" : "FAIL"}</span>`,
    `<span class="pill ${linOk ? "pass" : "fail"}">Linearizability ${linOk ? "PASS" : "FAIL"}</span>`,
    `<span class="pill muted">hash:${escapeHtml(String(sc.traceHash).slice(0, 12))}</span>`
  ].join("");

  const s = sc.stats;
  const metrics = [
    ["Events", s.events, `${sc.duration} ms virtual`],
    ["Elections", s.elections, `${s.leaderChanges} leader tenures`],
    ["Partitions", s.partitions, `${s.grayFailures} gray slow`],
    ["Crashes / WAL", `${s.crashes} / ${s.restarts}`, `${s.tornBytes} B truncated`],
    ["Snapshots", s.snapshotsTaken, `${s.snapshotsInstalled} installed`],
    ["RPCs Sent", s.rpcsSent, `${s.rpcsDropped} drop · ${s.rpcsCorrupted} crc`],
    ["KV Ops", `${s.opsCompleted}/${s.opsInvoked}`, `max commit #${s.maxCommit}`],
    ["Max Term", `T${s.maxTerm}`, `${s.invariantChecks} checks`]
  ];
  $("metrics").innerHTML = metrics.map(([k, v, sub]) =>
    `<div class="metric"><div class="k">${escapeHtml(k)}</div><div class="v">${escapeHtml(v)}</div><div class="s">${escapeHtml(sub)}</div></div>`
  ).join("");
}

function renderTickMarks() {
  const host = $("tick-track");
  host.innerHTML = "";
  const total = Math.max(1, appState.keyFrames.length - 1);
  appState.keyFrames.forEach((evIdx, pos) => {
    const ev = appState.frames[evIdx];
    let col = null;
    if (ev.type === "role_change" && ev.to === "leader") col = COLORS.AppendEntries;
    else if (ev.type === "role_change" && ev.to === "candidate") col = COLORS.RequestVote;
    else if (ev.type === "partition_start") col = COLORS.Dropped;
    else if (ev.type === "node_crash") col = COLORS.InstallSnapshot;
    else if (ev.type === "snapshot") col = "#fde047";
    if (!col) return;
    const mark = document.createElement("span");
    mark.className = "tick-mark";
    mark.style.left = ((pos / total) * 100).toFixed(2) + "%";
    mark.style.background = col;
    mark.title = `${ev.t}ms: ${eventSummary(ev)}`;
    host.appendChild(mark);
  });
}

function computeSwimlaneGeometry(sc) {
  const containerW = Math.max(920, $("swimlane-scroll").clientWidth - 2);
  const leftPad = 68;
  const rightPad = 28;
  const topPad = 34;
  const laneGap = 54;
  const bottomPad = 28;
  const width = Math.round(containerW * appState.zoom);
  const height = topPad + (sc.nodes - 1) * laneGap + 42 + bottomPad;
  const maxT = Math.max(100, sc.duration || 100);
  const xOf = (t) => leftPad + (Math.max(0, Math.min(maxT, t)) / maxT) * (width - leftPad - rightPad);
  const yOf = (n) => topPad + 16 + n * laneGap;
  return { width, height, leftPad, rightPad, topPad, laneGap, maxT, xOf, yOf };
}

function renderSwimlane() {
  const sc = currentScenario();
  const svg = $("swimlane-svg");
  svg.innerHTML = "";
  const g = computeSwimlaneGeometry(sc);
  svg.setAttribute("width", g.width);
  svg.setAttribute("height", g.height);
  svg.setAttribute("viewBox", `0 0 ${g.width} ${g.height}`);

  // Defs for arrowheads & hatch pattern.
  const defs = svgEl("defs");
  for (const [fam, col] of Object.entries(COLORS)) {
    const marker = svgEl("marker", {
      id: `arr-${fam}`, viewBox: "0 0 10 10", refX: 8, refY: 5,
      markerWidth: 5.5, markerHeight: 5.5, orient: "auto-start-reverse"
    });
    marker.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: col }));
    defs.appendChild(marker);
  }
  const hatch = svgEl("pattern", { id: "crash-hatch", width: 8, height: 8, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
  hatch.appendChild(svgEl("rect", { width: 8, height: 8, fill: "rgba(248,113,113,0.08)" }));
  hatch.appendChild(svgEl("line", { x1: 0, y1: 0, x2: 0, y2: 8, stroke: "rgba(248,113,113,0.35)", "stroke-width": 2 }));
  defs.appendChild(hatch);
  svg.appendChild(defs);

  // Highlighted client op window overlay if chosen from Linearizability panel.
  if (appState.highlightWindow) {
    const { invoke, complete, label } = appState.highlightWindow;
    const x1 = g.xOf(invoke);
    const x2 = Math.max(x1 + 4, g.xOf(complete));
    svg.appendChild(svgEl("rect", {
      x: x1, y: 0, width: x2 - x1, height: g.height,
      fill: "rgba(34,211,238,0.09)", stroke: "rgba(34,211,238,0.5)", "stroke-dasharray": "4 3"
    }));
    svg.appendChild(svgEl("text", {
      x: x1 + 4, y: 12, fill: "#67e8f9", "font-size": 9.5, "font-family": "var(--mono)"
    }, label));
  }

  // Time gridlines.
  const tickStep = chooseTickStep(g.maxT);
  for (let t = 0; t <= g.maxT; t += tickStep) {
    const x = g.xOf(t);
    svg.appendChild(svgEl("line", {
      x1: x, y1: g.topPad - 8, x2: x, y2: g.height - 20,
      stroke: "rgba(148,163,184,0.08)", "stroke-width": 1
    }));
    svg.appendChild(svgEl("text", {
      x, y: g.topPad - 12, fill: "#64748b", "font-size": 10,
      "font-family": "var(--mono)", "text-anchor": "middle"
    }, `${t}ms`));
  }

  // Collect interval spans: partitions, leader tenures, crashes, gray failures.
  const openParts = new Map();
  const partSpans = [];
  const openCrash = new Map();
  const crashSpans = [];
  const openGray = new Map();
  const graySpans = [];
  const openLeader = new Map();
  const leaderSpans = [];

  for (let i = 0; i < sc.events.length; i++) {
    const ev = sc.events[i];
    if (ev.type === "partition_start") {
      openParts.set(ev.partitionId, { start: ev.t, ev, idx: i });
    } else if (ev.type === "partition_heal") {
      const st = openParts.get(ev.partitionId);
      if (st) { partSpans.push({ start: st.start, end: ev.t, ev: st.ev, idx: st.idx }); openParts.delete(ev.partitionId); }
    } else if (ev.type === "node_crash") {
      openCrash.set(ev.node, { start: ev.t, ev, idx: i });
      if (openLeader.has(ev.node)) {
        const l = openLeader.get(ev.node);
        leaderSpans.push({ node: ev.node, term: l.term, start: l.start, end: ev.t });
        openLeader.delete(ev.node);
      }
    } else if (ev.type === "node_restart") {
      const st = openCrash.get(ev.node);
      if (st) { crashSpans.push({ node: ev.node, start: st.start, end: ev.t, crashEv: st.ev, restartEv: ev, idx: i }); openCrash.delete(ev.node); }
    } else if (ev.type === "gray_start") {
      openGray.set(ev.node, { start: ev.t, ev });
    } else if (ev.type === "gray_end") {
      const st = openGray.get(ev.node);
      if (st) { graySpans.push({ node: ev.node, start: st.start, end: ev.t, ev: st.ev }); openGray.delete(ev.node); }
    } else if (ev.type === "role_change") {
      if (ev.to === "leader") {
        openLeader.set(ev.node, { start: ev.t, term: ev.term });
      } else if (ev.from === "leader" && openLeader.has(ev.node)) {
        const l = openLeader.get(ev.node);
        leaderSpans.push({ node: ev.node, term: l.term, start: l.start, end: ev.t });
        openLeader.delete(ev.node);
      }
    }
  }
  for (const st of openParts.values()) partSpans.push({ start: st.start, end: g.maxT, ev: st.ev, idx: st.idx });
  for (const [node, st] of openCrash.entries()) crashSpans.push({ node, start: st.start, end: g.maxT, crashEv: st.ev, restartEv: null, idx: st.idx });
  for (const [node, st] of openGray.entries()) graySpans.push({ node, start: st.start, end: g.maxT, ev: st.ev });
  for (const [node, l] of openLeader.entries()) leaderSpans.push({ node, term: l.term, start: l.start, end: g.maxT });

  // Partition bands.
  for (const p of partSpans) {
    const x1 = g.xOf(p.start);
    const x2 = Math.max(x1 + 4, g.xOf(p.end));
    const isAsym = p.ev.mode === "asymmetric";
    const fill = isAsym ? "rgba(251,191,36,0.06)" : "rgba(248,113,113,0.075)";
    const stroke = isAsym ? "rgba(251,191,36,0.38)" : "rgba(248,113,113,0.35)";
    const rect = svgEl("rect", {
      x: x1, y: g.topPad - 4, width: x2 - x1, height: g.height - g.topPad - 18,
      fill, stroke, "stroke-width": 1, "stroke-dasharray": isAsym ? "4 3" : "none",
      class: "marker-hit"
    });
    rect.onmousemove = (e) => showTooltip(e, `Partition #${p.ev.partitionId} (${p.ev.mode})`, [
      `Window: ${p.start}ms -> ${p.end}ms`,
      `Groups: [${p.ev.groupA.join(",")}] | [${p.ev.groupB.join(",")}]`
    ]);
    rect.onmouseleave = hideTooltip;
    rect.onclick = () => inspectEvent(p.idx);
    svg.appendChild(rect);
    svg.appendChild(svgEl("text", {
      x: x1 + 4, y: g.height - 8, fill: isAsym ? "#fde68a" : "#fca5a5",
      "font-size": 9.5, "font-family": "var(--mono)"
    }, `${isAsym ? "ASYM" : "PART"} [${p.ev.groupA.join(",")}|${p.ev.groupB.join(",")}]`));
  }

  // Horizontal swimlanes.
  for (let n = 0; n < sc.nodes; n++) {
    const y = g.yOf(n);
    svg.appendChild(svgEl("line", {
      x1: g.leftPad, y1: y, x2: g.width - g.rightPad, y2: y,
      stroke: "rgba(148,163,184,0.22)", "stroke-width": 1.2
    }));
    svg.appendChild(svgEl("rect", {
      x: 10, y: y - 12, width: 44, height: 24, rx: 6,
      fill: "#151b26", stroke: "rgba(148,163,184,0.24)"
    }));
    svg.appendChild(svgEl("text", {
      x: 32, y: y + 4, fill: "#e2e8f0", "font-size": 11.5, "font-weight": 700,
      "font-family": "var(--mono)", "text-anchor": "middle"
    }, `N${n}`));
  }

  // Leader tenure bars.
  for (const ls of leaderSpans) {
    const y = g.yOf(ls.node);
    const x1 = g.xOf(ls.start);
    const x2 = Math.max(x1 + 10, g.xOf(ls.end));
    svg.appendChild(svgEl("rect", {
      x: x1, y: y - 9, width: x2 - x1, height: 18, rx: 4,
      fill: "rgba(52,211,153,0.16)", stroke: "rgba(52,211,153,0.5)", "stroke-width": 1
    }));
    if (x2 - x1 >= 26) {
      svg.appendChild(svgEl("text", {
        x: x1 + 5, y: y - 12, fill: "#6ee7b7", "font-size": 9.5, "font-weight": 600,
        "font-family": "var(--mono)"
      }, `LDR T${ls.term}`));
    }
  }

  // Gray failure strips.
  for (const gs of graySpans) {
    const y = g.yOf(gs.node);
    const x1 = g.xOf(gs.start);
    const x2 = Math.max(x1 + 10, g.xOf(gs.end));
    const r = svgEl("rect", {
      x: x1, y: y + 11, width: x2 - x1, height: 8, rx: 3,
      fill: "rgba(245,158,11,0.22)", stroke: "rgba(245,158,11,0.65)", "stroke-dasharray": "3 2"
    });
    r.onmousemove = (e) => showTooltip(e, `Gray Failure · N${gs.node}`, [
      `Slowdown: ${gs.ev.multiplier}x latency`,
      `Window: ${gs.start}ms -> ${gs.end}ms`
    ]);
    r.onmouseleave = hideTooltip;
    svg.appendChild(r);
  }

  // Crash gaps + WAL recovery badges.
  for (const cs of crashSpans) {
    const y = g.yOf(cs.node);
    const x1 = g.xOf(cs.start);
    const x2 = Math.max(x1 + 8, g.xOf(cs.end));
    const rect = svgEl("rect", {
      x: x1, y: y - 13, width: x2 - x1, height: 26, rx: 4,
      fill: "url(#crash-hatch)", stroke: "rgba(248,113,113,0.65)", "stroke-width": 1.2,
      class: "marker-hit"
    });
    rect.onmousemove = (e) => showTooltip(e, `Crash / WAL Recovery · N${cs.node}`, [
      `Down: ${cs.start}ms -> ${cs.end}ms`,
      `Torn unsynced tail: ${cs.crashEv.tornBytes} B`,
      cs.restartEv ? `Truncated on restart: ${cs.restartEv.truncatedBytes} B (${cs.restartEv.validRecords} valid frames)` : "Still offline"
    ]);
    rect.onmouseleave = hideTooltip;
    rect.onclick = () => inspectEvent(cs.idx);
    svg.appendChild(rect);
    svg.appendChild(svgEl("text", {
      x: (x1 + x2) / 2, y: y + 4, fill: "#fca5a5", "font-size": 9.5,
      "font-family": "var(--mono)", "text-anchor": "middle", "font-weight": 700
    }, x2 - x1 > 58 ? "CRASHED" : "X"));
    if (cs.restartEv && cs.restartEv.truncatedBytes > 0) {
      svg.appendChild(svgEl("rect", {
        x: x2 - 4, y: y - 28, width: 66, height: 14, rx: 3,
        fill: "rgba(251,191,36,0.2)", stroke: "rgba(251,191,36,0.6)"
      }));
      svg.appendChild(svgEl("text", {
        x: x2 + 29, y: y - 18, fill: "#fde68a", "font-size": 8.5,
        "font-family": "var(--mono)", "text-anchor": "middle"
      }, `WAL -${cs.restartEv.truncatedBytes}B`));
    }
  }

  // RPC arrows.
  for (let i = 0; i < sc.events.length; i++) {
    const ev = sc.events[i];
    if (ev.type !== "rpc_send") continue;
    if (ev.hb && !appState.filters.Heartbeats) continue;
    if (ev.status === "dropped" && !appState.filters.Drops) continue;
    if (ev.status === "corrupted" && !appState.filters.Corrupt) continue;
    if (!appState.filters[ev.family]) continue;

    const x1 = g.xOf(ev.t);
    const x2 = g.xOf(ev.deliverTime);
    const y1 = g.yOf(ev.from);
    const y2 = g.yOf(ev.to);
    const isDrop = ev.status === "dropped";
    const isCorr = ev.status === "corrupted";
    const color = isDrop ? COLORS.Dropped : isCorr ? COLORS.Corrupted : (COLORS[ev.family] || "#94a3b8");
    const markerKey = isDrop ? "Dropped" : isCorr ? "Corrupted" : ev.family;
    const isSelected = appState.selectedEventIdx === i;

    const line = svgEl("line", {
      x1, y1, x2: isDrop ? (x1 + x2) / 2 : x2, y2: isDrop ? (y1 + y2) / 2 : y2,
      stroke: color,
      "stroke-width": isSelected ? 2.8 : (ev.dup ? 1.9 : 1.3),
      "stroke-opacity": isSelected ? 1 : (ev.hb ? 0.35 : 0.72),
      "stroke-dasharray": isDrop ? "3 3" : (isCorr ? "5 2" : "none"),
      "marker-end": isDrop ? "" : `url(#arr-${markerKey})`,
      class: "rpc-arc"
    });
    line.onmousemove = (e) => showTooltip(e, `${ev.label} (#${ev.msgId})`, [
      `N${ev.from} -> N${ev.to} · Term ${ev.term}`,
      `Send: ${ev.t}ms -> Deliver: ${ev.deliverTime}ms`,
      `Status: ${ev.status}${ev.dup ? " (duplicated)" : ""}`,
      ev.summary
    ]);
    line.onmouseleave = hideTooltip;
    line.onclick = () => {
      appState.selectedEventIdx = i;
      inspectEvent(i);
      renderSwimlane();
    };
    svg.appendChild(line);

    if (isDrop) {
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2;
      svg.appendChild(svgEl("path", {
        d: `M ${mx - 3.5} ${my - 3.5} L ${mx + 3.5} ${my + 3.5} M ${mx + 3.5} ${my - 3.5} L ${mx - 3.5} ${my + 3.5}`,
        stroke: COLORS.Dropped, "stroke-width": 1.6, "pointer-events": "none"
      }));
    } else if (isCorr) {
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2;
      svg.appendChild(svgEl("circle", { cx: mx, cy: my, r: 5.5, fill: "#280b14", stroke: COLORS.Corrupted, "stroke-width": 1.2, "pointer-events": "none" }));
      svg.appendChild(svgEl("text", { x: mx, y: my + 3, fill: "#fda4af", "font-size": 8, "font-weight": 800, "text-anchor": "middle", "pointer-events": "none" }, "!"));
    }
  }

  // Snapshot diamonds.
  for (let i = 0; i < sc.events.length; i++) {
    const ev = sc.events[i];
    if (ev.type !== "snapshot") continue;
    const x = g.xOf(ev.t);
    const y = g.yOf(ev.node);
    const d = svgEl("polygon", {
      points: `${x},${y - 7} ${x + 7},${y} ${x},${y + 7} ${x - 7},${y}`,
      fill: ev.installed ? "#fb923c" : COLORS.InstallSnapshot,
      stroke: "#0a0d14", "stroke-width": 1.4, class: "marker-hit"
    });
    d.onmousemove = (e) => showTooltip(e, `${ev.installed ? "InstallSnapshot" : "Snapshot Taken"} · N${ev.node}`, [
      `Time: ${ev.t}ms`,
      `Index: ${ev.snapIdx} @ Term ${ev.snapTerm}`,
      `KV Keys: ${ev.keyCount}`
    ]);
    d.onmouseleave = hideTooltip;
    d.onclick = () => inspectEvent(i);
    svg.appendChild(d);
  }

  // Playhead cursor line synced with scrubber.
  const curEvIdx = appState.keyFrames[appState.cursor] ?? 0;
  const curEv = sc.events[curEvIdx];
  const px = g.xOf(curEv ? curEv.t : 0);
  svg.appendChild(svgEl("line", {
    id: "playhead-line", x1: px, y1: g.topPad - 10, x2: px, y2: g.height - 18,
    stroke: "#38bdf8", "stroke-width": 1.8, "stroke-dasharray": "4 2", "pointer-events": "none"
  }));
}

function chooseTickStep(maxT) {
  const candidates = [50, 100, 200, 250, 500, 1000, 2000, 5000];
  for (const c of candidates) {
    if (maxT / c <= 12) return c;
  }
  return Math.ceil(maxT / 10 / 1000) * 1000;
}

function findClusterStateAt(evIdx) {
  const sc = currentScenario();
  for (let i = Math.min(evIdx, sc.events.length - 1); i >= 0; i--) {
    if (sc.events[i].state) return sc.events[i].state;
  }
  return sc.finalState || [];
}

function renderScrubberFrame() {
  const sc = currentScenario();
  const evIdx = appState.keyFrames[appState.cursor] ?? 0;
  const ev = sc.events[evIdx];
  $("scrubber").value = appState.cursor;
  $("time-now").textContent = `t = ${ev ? ev.t : 0} ms`;
  $("frame-now").textContent = `${appState.cursor + 1} / ${appState.keyFrames.length}`;
  $("scrubber-caption").textContent = ev ? `[#${ev.seq}] ${eventSummary(ev)}` : "No events";

  // Move SVG playhead efficiently.
  const ph = $("playhead-line");
  if (ph && ev) {
    const g = computeSwimlaneGeometry(sc);
    const x = g.xOf(ev.t);
    ph.setAttribute("x1", x);
    ph.setAttribute("x2", x);
  }

  // Render cluster node cards.
  const snaps = findClusterStateAt(evIdx);
  const quorum = Math.floor(sc.nodes / 2) + 1;
  const leaders = snaps.filter((n) => n.alive && n.role === "leader");
  $("cluster-quorum-label").textContent = leaders.length
    ? `Leader: N${leaders[0].node} (T${leaders[0].term}) · Quorum ${quorum}/${sc.nodes}`
    : `No active leader · Quorum ${quorum}/${sc.nodes}`;

  $("nodes-grid").innerHTML = snaps.map((sn) => {
    const cls = !sn.alive ? "crashed" : sn.role;
    const badgeCls = !sn.alive ? "role-crashed" : `role-${sn.role}`;
    const badgeText = !sn.alive ? "crashed" : sn.role;
    const hasQuorum = sn.alive && sn.reachable.length >= quorum;
    const dots = Array.from({ length: sc.nodes }, (_, p) => {
      const ok = sn.reachable.includes(p);
      return `<span class="peer-dot${ok ? " ok" : ""}">${p}</span>`;
    }).join("");
    const kvEntries = Object.entries(sn.kv || {});
    const kvHtml = kvEntries.length
      ? kvEntries.map(([k, v]) => `<span class="kv-chip"><b>${escapeHtml(k)}</b>=${escapeHtml(v)}</span>`).join("")
      : `<span class="kv-chip" style="color:var(--dim)">empty kv</span>`;
    return `
      <div class="node-card ${cls}">
        <div class="node-top">
          <div class="node-name">N${sn.node}${sn.graySlow ? `<span class="slow-tag">SLOW</span>` : ""}</div>
          <span class="role-badge ${badgeCls}">${badgeText}</span>
        </div>
        <div class="node-stats">
          <div class="ns-cell"><span>TERM</span><b>T${sn.term}</b></div>
          <div class="ns-cell"><span>COMMIT</span><b>${sn.commit}</b></div>
          <div class="ns-cell"><span>APPLIED</span><b>${sn.applied}</b></div>
          <div class="ns-cell"><span>LOG LEN</span><b>${sn.logLen}</b></div>
          <div class="ns-cell"><span>SNAP IDX</span><b>${sn.snapIdx}</b></div>
          <div class="ns-cell"><span>VOTE</span><b>${sn.votedFor === null ? "-" : "N" + sn.votedFor}</b></div>
        </div>
        <div class="quorum-row">
          <span style="color:${!sn.alive ? "#fca5a5" : hasQuorum ? "#6ee7b7" : "#fde68a"}">
            ${!sn.alive ? "OFFLINE" : hasQuorum ? `QUORUM ${sn.reachable.length}/${sc.nodes}` : `ISOLATED ${sn.reachable.length}/${sc.nodes}`}
          </span>
          <span class="peer-dots">${dots}</span>
        </div>
        <div class="kv-chips">${kvHtml}</div>
      </div>`;
  }).join("");

  highlightActiveLogRow(evIdx);
}

function inspectEvent(evIdx) {
  const sc = currentScenario();
  const ev = sc.events[evIdx];
  if (!ev) return;
  appState.selectedEventIdx = evIdx;
  $("insp-badge").textContent = `seq #${ev.seq} · ${ev.t}ms`;
  const rows = [];
  for (const [k, v] of Object.entries(ev)) {
    if (k === "state") continue;
    rows.push(`<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(typeof v === "object" ? JSON.stringify(v) : String(v))}</td></tr>`);
  }
  $("inspector-body").innerHTML = `<table class="kv-table">${rows.join("")}</table>`;
}

function renderEventLog() {
  const sc = currentScenario();
  const q = ($("log-filter").value || "").trim().toLowerCase();
  const host = $("ev-log");
  const curIdx = appState.keyFrames[appState.cursor] ?? -1;
  const rows = [];
  for (let i = 0; i < sc.events.length; i++) {
    const ev = sc.events[i];
    if (ev.type === "rpc_deliver") continue;
    const sum = eventSummary(ev);
    if (q && !sum.toLowerCase().includes(q) && !ev.type.toLowerCase().includes(q)) continue;
    rows.push(
      `<div class="ev-row${i === curIdx ? " active" : ""}" data-idx="${i}">
        <span class="ev-t">${ev.t}ms</span>
        <span class="ev-kind" style="color:${eventColor(ev)}">${escapeHtml(ev.type)}</span>
        <span class="ev-msg">${escapeHtml(sum)}</span>
      </div>`
    );
  }
  host.innerHTML = rows.join("") || `<div style="padding:12px;color:var(--dim);font-family:var(--mono)">No matching events</div>`;
  host.querySelectorAll(".ev-row").forEach((el) => {
    el.onclick = () => {
      const idx = parseInt(el.dataset.idx, 10);
      inspectEvent(idx);
      // Sync scrubber to closest keyframe <= idx.
      let best = 0;
      for (let k = 0; k < appState.keyFrames.length; k++) {
        if (appState.keyFrames[k] <= idx) best = k;
        else break;
      }
      appState.cursor = best;
      renderScrubberFrame();
      renderSwimlane();
    };
  });
}

function highlightActiveLogRow(evIdx) {
  document.querySelectorAll("#ev-log .ev-row.active").forEach((r) => r.classList.remove("active"));
  const el = document.querySelector(`#ev-log .ev-row[data-idx="${evIdx}"]`);
  if (el) el.classList.add("active");
}

function renderLinearizability() {
  const sc = currentScenario();
  const lin = sc.linearizability;
  const banner = $("lin-banner");
  const badSet = new Set();
  const witnessByOp = new Map();
  if (lin.status === "linearizable") {
    banner.className = "lin-banner ok";
    banner.textContent = `LINEARIZABLE · Wing-Gong verified ${lin.witness.length} witness points across all keys with zero violations.`;
    for (const w of lin.witness) witnessByOp.set(w.opId, w);
  } else if (lin.status === "non_linearizable") {
    banner.className = "lin-banner bad";
    banner.textContent = `NON-LINEARIZABLE · key="${lin.key}" · ${lin.reason}`;
    for (const id of lin.badOpIds || []) badSet.add(id);
  } else {
    banner.className = "lin-banner bad";
    banner.textContent = `BUDGET EXCEEDED · key="${lin.key}" · stopped after ${lin.steps} search steps.`;
  }

  const ops = sc.history || [];
  const byKey = new Map();
  for (const op of ops) {
    if (!byKey.has(op.key)) byKey.set(op.key, []);
    byKey.get(op.key).push(op);
  }

  const svg = $("lin-svg");
  svg.innerHTML = "";
  const keys = Array.from(byKey.keys()).sort();
  if (keys.length === 0) {
    svg.setAttribute("width", 600);
    svg.setAttribute("height", 60);
    svg.appendChild(svgEl("text", { x: 20, y: 34, fill: "#64748b", "font-family": "var(--mono)", "font-size": 12 }, "No KV client operations recorded."));
    return;
  }

  const leftPad = 86;
  const rightPad = 32;
  const rowH = 26;
  const keyHeaderH = 22;
  const width = Math.max(920, $("lin-scroll").clientWidth - 2);
  let totalH = 28;
  for (const k of keys) totalH += keyHeaderH + byKey.get(k).length * rowH + 12;

  const maxT = Math.max(
    100,
    sc.duration || 100,
    ...ops.map((o) => o.complete === null ? o.invoke : o.complete)
  );
  const xOf = (t) => leftPad + (Math.max(0, Math.min(maxT, t)) / maxT) * (width - leftPad - rightPad);

  svg.setAttribute("width", width);
  svg.setAttribute("height", totalH);
  svg.setAttribute("viewBox", `0 0 ${width} ${totalH}`);

  // Time grid.
  const step = chooseTickStep(maxT);
  for (let t = 0; t <= maxT; t += step) {
    const x = xOf(t);
    svg.appendChild(svgEl("line", { x1: x, y1: 18, x2: x, y2: totalH - 6, stroke: "rgba(148,163,184,0.08)" }));
    svg.appendChild(svgEl("text", { x, y: 12, fill: "#64748b", "font-size": 9.5, "font-family": "var(--mono)", "text-anchor": "middle" }, `${t}ms`));
  }

  let y = 26;
  for (const k of keys) {
    const list = byKey.get(k).slice().sort((a, b) => a.invoke - b.invoke || a.id - b.id);
    svg.appendChild(svgEl("rect", { x: 8, y: y - 2, width: width - 16, height: keyHeaderH - 2, rx: 4, fill: "rgba(21,27,38,0.85)" }));
    svg.appendChild(svgEl("text", { x: 16, y: y + 12, fill: "#38bdf8", "font-size": 11, "font-weight": 700, "font-family": "var(--mono)" }, `key: "${k}" (${list.length} ops)`));
    y += keyHeaderH;

    // Witness sequence polyline behind bars.
    const pts = list
      .map((op, rowIdx) => ({ op, w: witnessByOp.get(op.id), ry: y + rowIdx * rowH + 11 }))
      .filter((x) => x.w)
      .sort((a, b) => a.w.order - b.w.order);
    if (pts.length > 1) {
      svg.appendChild(svgEl("polyline", {
        points: pts.map((p) => `${xOf(p.w.t).toFixed(1)},${p.ry}`).join(" "),
        fill: "none", stroke: "rgba(34,211,238,0.32)", "stroke-width": 1.3, "stroke-dasharray": "3 2"
      }));
    }

    list.forEach((op, rowIdx) => {
      const ry = y + rowIdx * rowH;
      const x1 = xOf(op.invoke);
      const isOpen = op.complete === null;
      const x2 = Math.max(x1 + 10, xOf(isOpen ? maxT : op.complete));
      const isBad = badSet.has(op.id);
      const w = witnessByOp.get(op.id);
      const col = isBad ? COLORS.Dropped : op.label.startsWith("GET") ? COLORS.ReadIndex : op.label.startsWith("CAS") ? COLORS.RequestVote : op.label.startsWith("DEL") ? COLORS.InstallSnapshot : COLORS.AppendEntries;

      const grp = svgEl("g", { class: "lin-op" });
      grp.appendChild(svgEl("text", { x: 14, y: ry + 15, fill: "#8a97ae", "font-size": 10, "font-family": "var(--mono)" }, `C${op.clientId} #${op.id}`));
      grp.appendChild(svgEl("rect", {
        x: x1, y: ry + 3, width: x2 - x1, height: 17, rx: 5,
        fill: col, "fill-opacity": isBad ? 0.28 : 0.16,
        stroke: col, "stroke-width": isBad ? 1.8 : 1.0,
        "stroke-dasharray": isOpen ? "4 2" : "none"
      }));
      const txt = `${op.label}${op.result ? " -> " + op.result : " (open)"}`;
      const tx = x2 + 6 < width - 120 ? x2 + 6 : Math.max(leftPad + 4, x1 - 4);
      const anchor = x2 + 6 < width - 120 ? "start" : "end";
      grp.appendChild(svgEl("text", { x: tx, y: ry + 15, fill: isBad ? "#fca5a5" : "#cbd5e1", "font-size": 9.8, "font-family": "var(--mono)", "text-anchor": anchor }, txt));
      if (w) {
        const wx = xOf(w.t);
        grp.appendChild(svgEl("circle", { cx: wx, cy: ry + 11.5, r: 4, fill: "#fff", stroke: col, "stroke-width": 2 }));
      }
      grp.onmousemove = (e) => showTooltip(e, `Op #${op.id} · C${op.clientId} · key="${op.key}"`, [
        `${op.label} -> ${op.result ?? "indeterminate"}`,
        `Interval: [${op.invoke}ms, ${isOpen ? "open" : op.complete + "ms"}]`,
        w ? `Witness: order #${w.order} @ t=${w.t.toFixed(2)}ms` : "No witness point"
      ]);
      grp.onmouseleave = hideTooltip;
      grp.onclick = () => {
        appState.highlightWindow = { invoke: op.invoke, complete: isOpen ? maxT : op.complete, label: `C${op.clientId} ${op.label}` };
        $("clear-highlight").style.display = "inline-flex";
        renderSwimlane();
        $("swimlane-scroll").scrollIntoView({ behavior: "smooth", block: "center" });
      };
      svg.appendChild(grp);
    });
    y += list.length * rowH + 12;
  }
}

function stepCursor(delta) {
  appState.cursor = Math.max(0, Math.min(appState.keyFrames.length - 1, appState.cursor + delta));
  renderScrubberFrame();
  inspectEvent(appState.keyFrames[appState.cursor]);
}

function jumpNext(predicate) {
  for (let k = appState.cursor + 1; k < appState.keyFrames.length; k++) {
    if (predicate(appState.frames[appState.keyFrames[k]])) {
      appState.cursor = k;
      renderScrubberFrame();
      inspectEvent(appState.keyFrames[k]);
      return;
    }
  }
  for (let k = 0; k <= appState.cursor; k++) {
    if (predicate(appState.frames[appState.keyFrames[k]])) {
      appState.cursor = k;
      renderScrubberFrame();
      inspectEvent(appState.keyFrames[k]);
      return;
    }
  }
}

function startPlayback() {
  if (appState.playing) return;
  if (appState.cursor >= appState.keyFrames.length - 1) appState.cursor = 0;
  appState.playing = true;
  $("btn-play").textContent = "Pause";
  const tick = () => {
    if (!appState.playing) return;
    if (appState.cursor < appState.keyFrames.length - 1) {
      stepCursor(1);
      appState.timerId = setTimeout(tick, Math.max(55, 360 / appState.speed));
    } else {
      stopPlayback();
    }
  };
  tick();
}

function stopPlayback() {
  appState.playing = false;
  $("btn-play").textContent = "Play";
  if (appState.timerId !== null) {
    clearTimeout(appState.timerId);
    appState.timerId = null;
  }
}

// Wire controls.
$("btn-start").onclick = () => { stopPlayback(); appState.cursor = 0; renderScrubberFrame(); };
$("btn-end").onclick = () => { stopPlayback(); appState.cursor = appState.keyFrames.length - 1; renderScrubberFrame(); };
$("btn-prev").onclick = () => { stopPlayback(); stepCursor(-1); };
$("btn-next").onclick = () => { stopPlayback(); stepCursor(1); };
$("btn-play").onclick = () => appState.playing ? stopPlayback() : startPlayback();
$("speed-sel").onchange = (e) => { appState.speed = parseFloat(e.target.value); };
$("scrubber").oninput = (e) => { stopPlayback(); appState.cursor = parseInt(e.target.value, 10); renderScrubberFrame(); };
$("jmp-election").onclick = () => jumpNext((ev) => ev.type === "role_change" && (ev.to === "candidate" || ev.to === "leader"));
$("jmp-partition").onclick = () => jumpNext((ev) => ev.type === "partition_start" || ev.type === "partition_heal");
$("jmp-crash").onclick = () => jumpNext((ev) => ev.type === "node_crash" || ev.type === "node_restart");
$("jmp-snapshot").onclick = () => jumpNext((ev) => ev.type === "snapshot");
$("log-filter").oninput = renderEventLog;
$("clear-highlight").onclick = () => {
  appState.highlightWindow = null;
  $("clear-highlight").style.display = "none";
  renderSwimlane();
};

$("export-json").onclick = () => {
  const sc = currentScenario();
  const blob = new Blob([JSON.stringify(sc, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `faultline-seed-${sc.seed}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
};

$("load-json").onchange = (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(String(reader.result));
      if (!parsed || !Array.isArray(parsed.events)) throw new Error("Missing events array");
      appState.scenarios.push(parsed);
      selectScenario(appState.scenarios.length - 1);
    } catch (err) {
      alert("Invalid faultline trace JSON: " + err.message);
    }
  };
  reader.readAsText(file);
  e.target.value = "";
};

window.addEventListener("keydown", (e) => {
  if (e.target && (e.target.tagName === "INPUT" || e.target.tagName === "SELECT")) return;
  if (e.code === "Space") { e.preventDefault(); appState.playing ? stopPlayback() : startPlayback(); }
  else if (e.code === "ArrowLeft") { stopPlayback(); stepCursor(-1); }
  else if (e.code === "ArrowRight") { stopPlayback(); stepCursor(1); }
});

window.addEventListener("resize", () => {
  renderSwimlane();
  renderLinearizability();
});

buildFilterChips();
selectScenario(0);
</script>
</body>
</html>
"##;
