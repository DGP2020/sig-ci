//! High-resolution throughput and latency benchmark runner.

use crate::cli::BenchArgs;
use crate::engine::normalizer::load_events_from_jsonl;
use crate::engine::sigma::load_sigma_rules;
use crate::engine::yara::YaraEngine;
use crate::error::SigCiError;
use crate::report::json::write_json_report;
use crate::report::markdown::{format_summary_table, write_markdown_report};
use crate::runner::replay::collect_artifact_files;
use anyhow::Result;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Measured compilation, throughput, and per-event evaluation latency metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchSummary {
    pub rules_compiled: usize,
    pub compile_time_ms: f64,
    pub iterations: usize,
    pub total_events: usize,
    pub total_matches: usize,
    pub artifacts_scanned: usize,
    pub artifact_matches: usize,
    pub throughput_eps: f64,
    pub mean_ns: u64,
    pub p50_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
}

/// Runs compilation and streaming evaluation benchmarks over `args.dataset`.
pub fn execute_bench(args: &BenchArgs) -> Result<BenchSummary, SigCiError> {
    let compile_start = Instant::now();
    let sigma_rules = load_sigma_rules(&args.rules)?;
    let yara_engine = YaraEngine::from_path(&args.rules)?;
    let compile_time_ms = compile_start.elapsed().as_secs_f64() * 1000.0;
    let rules_compiled = sigma_rules.len() + yara_engine.rule_count;

    let dataset_events = load_events_from_jsonl(&args.dataset)?;
    let artifact_files = if let Some(artifacts_path) = &args.artifacts {
        collect_artifact_files(artifacts_path)?
    } else {
        Vec::new()
    };
    let iterations = args.iterations.max(1);
    let total_events = dataset_events.len() * iterations;

    let mut latencies_ns = Vec::with_capacity(total_events.max(1));
    let mut total_matches = 0usize;
    let mut artifacts_scanned = 0usize;
    let mut artifact_matches = 0usize;

    let eval_start = Instant::now();
    for _ in 0..iterations {
        for event in &dataset_events {
            let evt_start = Instant::now();
            let mut matched = false;
            for rule in &sigma_rules {
                if rule.matches(event) {
                    matched = true;
                }
            }
            if matched {
                total_matches += 1;
            }
            latencies_ns.push(evt_start.elapsed().as_nanos() as u64);
        }

        for file_path in &artifact_files {
            artifacts_scanned += 1;
            if !yara_engine.scan_file(file_path)?.is_empty() {
                artifact_matches += 1;
            }
        }
    }
    let eval_secs = eval_start.elapsed().as_secs_f64().max(1e-9);
    let throughput_eps = total_events as f64 / eval_secs;

    latencies_ns.sort_unstable();
    let (mean_ns, p50_ns, p95_ns, p99_ns) = if latencies_ns.is_empty() {
        (0, 0, 0, 0)
    } else {
        let len = latencies_ns.len();
        let sum: u128 = latencies_ns.iter().map(|&v| v as u128).sum();
        let mean = (sum / len as u128) as u64;
        let p50 = latencies_ns[(len * 50 / 100).min(len - 1)];
        let p95 = latencies_ns[(len * 95 / 100).min(len - 1)];
        let p99 = latencies_ns[(len * 99 / 100).min(len - 1)];
        (mean, p50, p95, p99)
    };

    let summary = BenchSummary {
        rules_compiled,
        compile_time_ms,
        iterations,
        total_events,
        total_matches,
        artifacts_scanned,
        artifact_matches,
        throughput_eps,
        mean_ns,
        p50_ns,
        p95_ns,
        p99_ns,
    };

    if let Some(md_out) = &args.markdown_out {
        let (headers, rows) = build_bench_table(&summary);
        write_markdown_report(md_out, "Detection Engine Benchmark", &headers, &rows)?;
    }

    if let Some(json_out) = &args.json_out {
        write_json_report(json_out, &summary)?;
    }

    Ok(summary)
}

fn build_bench_table(summary: &BenchSummary) -> ([&'static str; 2], Vec<Vec<String>>) {
    let headers = ["Metric", "Result"];
    let mut rows = vec![
        vec![
            "Rules Compiled (Sigma + YARA)".to_string(),
            summary.rules_compiled.to_string(),
        ],
        vec![
            "Cold Compilation Time".to_string(),
            format!("{:.2} ms", summary.compile_time_ms),
        ],
        vec![
            "Total Events Evaluated".to_string(),
            format!(
                "{} ({} iterations)",
                summary.total_events, summary.iterations
            ),
        ],
        vec![
            "Streaming Throughput".to_string(),
            format!("{:.0} events/sec", summary.throughput_eps),
        ],
        vec![
            "Per-Event Latency (mean)".to_string(),
            format!(
                "{} ns ({:.2} us)",
                summary.mean_ns,
                summary.mean_ns as f64 / 1000.0
            ),
        ],
        vec![
            "Per-Event Latency (p50)".to_string(),
            format!(
                "{} ns ({:.2} us)",
                summary.p50_ns,
                summary.p50_ns as f64 / 1000.0
            ),
        ],
        vec![
            "Per-Event Latency (p95)".to_string(),
            format!(
                "{} ns ({:.2} us)",
                summary.p95_ns,
                summary.p95_ns as f64 / 1000.0
            ),
        ],
        vec![
            "Per-Event Latency (p99)".to_string(),
            format!(
                "{} ns ({:.2} us)",
                summary.p99_ns,
                summary.p99_ns as f64 / 1000.0
            ),
        ],
    ];
    if summary.artifacts_scanned > 0 {
        rows.push(vec![
            "YARA Artifacts Scanned".to_string(),
            format!(
                "{} ({} matched)",
                summary.artifacts_scanned, summary.artifact_matches
            ),
        ]);
    }
    (headers, rows)
}

/// Executes the `bench` subcommand measuring compilation time, events/sec, and p50/p95 latency.
pub fn run(args: &BenchArgs) -> Result<()> {
    let summary = execute_bench(args)?;
    let (headers, rows) = build_bench_table(&summary);
    println!(
        "{} Detection Engine Benchmark\n{}",
        "[BENCH]".magenta().bold(),
        format_summary_table(&headers, &rows)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_test_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("sig_ci_bench_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_bench_measures_compilation_throughput_and_percentiles() {
        let dir = temp_test_dir("metrics");
        let rules_dir = dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        fs::write(
            rules_dir.join("rule.yml"),
            r#"
title: Bench Rule
id: 77777777-0000-0000-0000-000000000001
tags:
  - attack.t1059.004
logsource:
  category: process_creation
  product: linux
detection:
  sel:
    CommandLine|contains: 'base64 -d'
  condition: sel
"#,
        )
        .unwrap();

        let dataset_path = dir.join("dataset.jsonl");
        fs::write(
            &dataset_path,
            r#"{"id":"1","category":"process_creation","CommandLine":"echo dGVzdA== | base64 -d | sh"}
{"id":"2","category":"process_creation","CommandLine":"/usr/bin/uptime"}"#,
        )
        .unwrap();

        let args = BenchArgs {
            rules: rules_dir,
            dataset: dataset_path,
            artifacts: None,
            iterations: 5,
            markdown_out: None,
            json_out: None,
        };

        let summary = execute_bench(&args).expect("bench should succeed");
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(summary.rules_compiled, 1);
        assert_eq!(summary.iterations, 5);
        assert_eq!(summary.total_events, 10);
        assert_eq!(summary.total_matches, 5);
        assert!(summary.compile_time_ms >= 0.0);
        assert!(summary.throughput_eps > 0.0);
        assert!(summary.p95_ns >= summary.p50_ns);
    }
}
