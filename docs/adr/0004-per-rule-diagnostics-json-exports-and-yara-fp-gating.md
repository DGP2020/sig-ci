# ADR-0004: Add Per-Rule Breakdowns, Machine-Readable JSON Reports, and Safe-File YARA Checks

**Date**: 2026-11-28
**Status**: accepted
**Deciders**: Daniel George Philip

## Context

In earlier phases, `sig-ci` told us the overall pass/fail score (for example, "11 out of 12 normal tasks triggered a false alarm"), but engineers still had to hunt through individual rules to find **which specific rule** caused a false alarm or missed an attack. In addition, automated dashboards and security tools need machine-readable output (`.json`) alongside human-readable Markdown tables, and our file scanner (YARA) needed its own set of safe, everyday files (`datasets/benign/artifacts/`) to prove that file-scanning rules do not flag normal scripts or configuration files.

## Decision

We expanded `sig-ci` in five ways for Phase 5 production hardening:
1. **Per-Rule Breakdowns (`src/runner/diff.rs` & `src/runner/gate.rs`)**: Both `diff` and `gate` now record exactly which rule IDs matched which attack events and which safe events or files triggered false alarms, including a per-rule comparison table in Markdown reports.
2. **Machine-Readable JSON Exports (`src/report/json.rs` & `--json-out`)**: The `diff`, `gate`, and `bench` commands now support `--json-out <PATH>`, saving complete, structured JSON reports (even when a quality gate fails) so dashboards and pipelines can read results automatically.
3. **Safe-File YARA False-Alarm Checks (`--benign-artifacts`, `YaraEngine::scan_directory` & `datasets/benign/artifacts/`)**: The `gate` command now scans normal administration scripts, JSON service configs, C plugin loaders, and standard ELF stubs to block overly broad YARA rules that trigger false alarms on safe files, while `bench` adds `--artifacts` and `mean` / `p99` latency tracking.
4. **Stricter Rule Linting & Engine Completeness (`src/runner/validate.rs`, `src/engine/sigma.rs`, `src/engine/normalizer.rs`)**: `validate` now rejects duplicate rule IDs across files, invalid severity levels, and rules missing a `logsource` definition; the Sigma engine adds the `|base64` modifier; and the normalizer adds `ContainerName` and `ContainerId` aliases.
5. **Expanded Detection Corpus (`rules/` & `datasets/`)**: Added paired baseline and tuned rules for SUID privilege escalation / container namespace breakouts (`T1548.001`, `T1611`), systemd persistence / anti-forensic log clearing (`T1543.002`, `T1070.004`), and UPX-packed ELF binaries (`T1027.002`), bringing the corpus to 7 paired Sigma rules (14 total) and 4 YARA rules.

## Alternatives Considered

### Alternative 1: Keep Only Overall Totals in Console and Markdown Output
- **Pros**: Simpler summary data structures.
- **Cons**: When a pull request fails the quality gate in a folder with dozens of rules, engineers have to run manual one-by-one checks to figure out which rule caused the false alarm.
- **Why not**: Recording the exact offending rule ID and sample event/file name directly in the report turns a 15-minute debugging session into a 5-second fix.

### Alternative 2: Rely on External Scripts to Scrape Console Text for CI Automation
- **Pros**: No extra `--json-out` flag needed in the CLI.
- **Cons**: Text scraping breaks whenever table formatting or terminal colors change.
- **Why not**: Native `--json-out` exports using `serde_json` guarantee a stable, well-structured format for downstream automation.

## Consequences

### Positive
- Engineers immediately see which rule ID and which test record or file caused a false alarm or missed detection.
- CI pipelines get both human-friendly GitHub Step Summary tables (`--markdown-out`) and machine-readable artifacts (`--json-out`).
- Both log-activity rules (Sigma) and file-scanning rules (YARA) are now tested against both real threats and safe everyday samples.
- Duplicate rule IDs, invalid severity levels, and missing log sources are caught immediately by `sig-ci validate`.

### Negative
- Summary structures and JSON schemas carry more fields (`rule_breakdowns`, `false_positives_by_rule`, `benign_artifacts_fp`, `p99_ns`).

### Risks
- **Risk**: When a quality gate fails, the program exits early with an error, which could skip writing the diagnostic JSON or Markdown file needed to debug the failure.
- **Mitigation**: `execute_gate` writes both `--markdown-out` and `--json-out` to disk **before** returning a `GateFailed` error, and this behavior is verified by automated tests in `tests/phase5_hardening.rs`.
