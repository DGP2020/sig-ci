//! End-to-end integration tests for Phase 4 Detection-as-Code rules, telemetry corpora, and regression gates.

use sig_ci::cli::{BenchArgs, DiffArgs, GateArgs, ReplayArgs, ValidateArgs};
use sig_ci::runner::{benchmark, diff, gate, replay, validate};
use std::path::PathBuf;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn test_phase4_validate_production_and_baseline_rules() {
    let root = workspace_root();

    // Validate production tuned rules (Sigma + YARA)
    let tuned_summary = validate::execute_validate(&ValidateArgs {
        rules: root.join("rules"),
        require_attack_tags: true,
    })
    .expect("production rules directory must pass strict validation");

    assert!(
        tuned_summary.sigma_rules >= 5,
        "expected at least 5 tuned Linux Sigma rules in rules/sigma/linux, found {}",
        tuned_summary.sigma_rules
    );
    assert!(
        tuned_summary.yara_rules >= 3,
        "expected at least 3 YARA rules in rules/yara, found {}",
        tuned_summary.yara_rules
    );

    // Validate baseline untuned rules
    let baseline_summary = validate::execute_validate(&ValidateArgs {
        rules: root.join("datasets/baseline_rules"),
        require_attack_tags: true,
    })
    .expect("baseline rules directory must pass strict validation");

    assert_eq!(
        baseline_summary.sigma_rules, tuned_summary.sigma_rules,
        "baseline rule count should match tuned Sigma rule count for 1:1 differential comparison"
    );
}

#[test]
fn test_phase4_replay_attack_telemetry_and_yara_artifacts() {
    let root = workspace_root();

    let summary = replay::execute_replay(&ReplayArgs {
        rules: root.join("rules"),
        events: Some(root.join("datasets/attack/events.jsonl")),
        artifacts: Some(root.join("datasets/attack/artifacts")),
    })
    .expect("replay against attack dataset and artifacts must succeed");

    assert!(
        summary.total_events >= 5,
        "expected at least 5 attack telemetry events, found {}",
        summary.total_events
    );
    assert_eq!(
        summary.matched_events, summary.total_events,
        "all attack telemetry events must be detected by tuned Sigma rules"
    );

    assert!(
        summary.total_artifacts >= 3,
        "expected at least 3 attack payload artifacts, found {}",
        summary.total_artifacts
    );
    assert_eq!(
        summary.matched_artifacts, summary.total_artifacts,
        "all attack artifacts must be detected by YARA rules"
    );
}

#[test]
fn test_phase4_diff_baseline_vs_tuned_eliminates_benign_false_positives() {
    let root = workspace_root();

    let summary = diff::execute_diff(&DiffArgs {
        baseline: root.join("datasets/baseline_rules"),
        tuned: root.join("rules/sigma/linux"),
        attack: root.join("datasets/attack/events.jsonl"),
        benign: root.join("datasets/benign/events.jsonl"),
        markdown_out: None,
        json_out: None,
    })
    .expect("differential comparison between baseline and tuned rules must succeed");

    assert!(
        summary.benign_events >= 10,
        "expected at least 10 realistic benign Linux administration events, found {}",
        summary.benign_events
    );
    assert!(
        summary.baseline_benign_fp > 0,
        "baseline untuned rules must trigger false positives on benign operational noise"
    );
    assert_eq!(
        summary.tuned_benign_fp, 0,
        "tuned rules must eliminate all false positives on the benign dataset"
    );
    assert!(
        (summary.baseline_recall_pct - 100.0).abs() < f64::EPSILON,
        "baseline rules must achieve 100% attack recall"
    );
    assert!(
        (summary.tuned_recall_pct - 100.0).abs() < f64::EPSILON,
        "tuned rules must preserve 100% attack recall"
    );
    assert!(
        (summary.fp_reduction_pct - 100.0).abs() < f64::EPSILON,
        "tuned rules must achieve 100% false-positive reduction relative to baseline"
    );
}

#[test]
fn test_phase4_gate_enforces_zero_fp_and_full_recall() {
    let root = workspace_root();

    let summary = gate::execute_gate(&GateArgs {
        rules: root.join("rules"),
        attack: root.join("datasets/attack/events.jsonl"),
        benign: root.join("datasets/benign/events.jsonl"),
        artifacts: Some(root.join("datasets/attack/artifacts")),
        benign_artifacts: None,
        min_recall: 100.0,
        max_fp: 0.0,
        markdown_out: None,
        json_out: None,
    })
    .expect("production CI gate must pass with 100% recall and 0% false positives");

    assert!(summary.passed);
    assert_eq!(summary.attack_detected, summary.attack_total);
    assert_eq!(summary.benign_fp, 0);
    assert!(summary.artifacts_total >= 3);
    assert_eq!(summary.artifacts_detected, summary.artifacts_total);
}

#[test]
fn test_phase4_benchmark_on_production_corpus() {
    let root = workspace_root();

    let summary = benchmark::execute_bench(&BenchArgs {
        rules: root.join("rules"),
        dataset: root.join("datasets/benign/events.jsonl"),
        artifacts: None,
        iterations: 10,
        markdown_out: None,
        json_out: None,
    })
    .expect("benchmark runner must succeed on production rules and benign corpus");

    assert!(summary.rules_compiled >= 8);
    assert!(summary.total_events >= 100);
    assert_eq!(summary.total_matches, 0);
    assert!(summary.throughput_eps > 0.0);
    assert!(summary.p95_ns >= summary.p50_ns);
}

#[test]
fn test_phase4_cli_binary_subcommands_and_exit_codes() {
    use std::process::Command;

    let root = workspace_root();
    let bin = env!("CARGO_BIN_EXE_sig-ci");

    // 1. CLI `validate` passes on production rules
    let val_out = Command::new(bin)
        .current_dir(&root)
        .args(["validate", "--rules", "rules"])
        .output()
        .expect("should execute sig-ci validate");
    assert!(
        val_out.status.success(),
        "sig-ci validate failed: {}",
        String::from_utf8_lossy(&val_out.stderr)
    );

    // 2. CLI `gate` passes on tuned rules (100% recall, 0% FP)
    let gate_pass = Command::new(bin)
        .current_dir(&root)
        .args([
            "gate",
            "--rules",
            "rules",
            "--attack",
            "datasets/attack/events.jsonl",
            "--benign",
            "datasets/benign/events.jsonl",
            "--artifacts",
            "datasets/attack/artifacts",
            "--min-recall",
            "100.0",
            "--max-fp",
            "0.0",
        ])
        .output()
        .expect("should execute sig-ci gate on tuned rules");
    assert!(
        gate_pass.status.success(),
        "sig-ci gate on tuned rules failed: {}",
        String::from_utf8_lossy(&gate_pass.stderr)
    );

    // 3. CLI `gate` exits non-zero when run against noisy baseline rules with --max-fp 0.0
    let gate_fail = Command::new(bin)
        .current_dir(&root)
        .args([
            "gate",
            "--rules",
            "datasets/baseline_rules",
            "--attack",
            "datasets/attack/events.jsonl",
            "--benign",
            "datasets/benign/events.jsonl",
            "--min-recall",
            "100.0",
            "--max-fp",
            "0.0",
        ])
        .output()
        .expect("should execute sig-ci gate on baseline rules");
    assert!(
        !gate_fail.status.success(),
        "sig-ci gate must return non-zero exit code when baseline rules violate --max-fp 0.0"
    );
}
