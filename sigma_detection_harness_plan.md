# Feasibility Analysis & Implementation Plan: `sig-ci` Detection-as-Code Harness

## 1. Goal Description
The objective of this project is to build **`sig-ci`**, a fast, deterministic Detection-as-Code (DaC) and false-positive (FP) regression CLI harness in **Rust**. It evaluates Linux-focused **Sigma** and **YARA** rules against replayed benign and attack telemetry in CI/CD without requiring external SIEM infrastructure (Elasticsearch, OpenSearch, Splunk, or Wazuh).

This project directly proves and showcases production-grade **Sigma detection engineering skills** on the author's resume (Daniel George Philip, B.Tech CSE 2028), demonstrating:
1. End-to-end mastery of the **Sigma rule specification** (YAML schema v2.x, field modifiers, condition AST, MITRE ATT&CK Linux mappings).
2. **Detection-as-Code engineering**: Automated CI/CD regression gates preventing alert fatigue (false positives) and blind spots (recall regressions).
3. **Differential testing & tuning**: Verifiable reduction of false positives between un-tuned (noisy) and tuned rules on real developer/server telemetry.
4. **Systems engineering in Rust**: Deterministic streaming log evaluation, sub-millisecond evaluation latency, and zero-dependency CI runs.

---

## 2. Feasibility Analysis & User Decisions Summary

### 2.1 Confirmed Architecture Decisions
* **Sigma Engine:** Native Pure-Rust AST parser and recursive boolean condition evaluator in `src/engine/sigma.rs`.
  - Zero Python / SIEM runtime dependencies.
  - Full support for Sigma core modifiers: `|contains`, `|startswith`, `|endswith`, `|re` (regex), `|all`, `|cidr`, and case-insensitive matching.
  - Full support for Sigma conditions: `selection`, `1 of selection*`, `all of them`, `selection and not filter`, nested boolean logic (`and`, `or`, `not`, parentheses).
* **YARA Engine:** **`boreal`** (100% pure Rust drop-in compatible with YARA 4.x rules).
  - Fast build times (seconds instead of minutes), no C compiler toolchain needed, low memory footprint suited for 8 GB RAM.
* **Corpus & Telemetry Scope (Combined Core + Extended):**
  - **Linux Process Execution & Reverse Shells:** e.g., interactive sh/bash via `/dev/tcp`, netcat reverse shells (T1059.004).
  - **Cron & Systemd Persistence:** e.g., suspicious cron modifications, systemd service tampering (T1053.003, T1543.002).
  - **SUID & Sudoers Privilege Escalation:** e.g., GTFOBins SUID execution, `sudoers` edits (T1548.001, T1548.003).
  - **Indicator Removal / Anti-Forensics:** e.g., log file truncation, history wiping (T1070.004).
  - **Container Escapes:** e.g., Docker socket mounting, privileged namespace breakout (T1611).
  - **Suspicious Network Sockets:** e.g., unexpected outbound socket connections from system daemons (T1049, T1071).
  - **Paired Noisy vs. Tuned Rules:** At least 3 explicit pairs demonstrating measurable false-positive reduction on benign developer workloads (`cargo build`, `git`, `apt-get`, `sshd`).

---

## 3. User Review Required

> [!NOTE]
> All core technical decisions have been confirmed by the user. The plan is ready for execution upon review.

---

## 4. Proposed Changes

```mermaid
flowchart TD
    subgraph Input ["Rules & Datasets"]
        RulesSigma["rules/sigma/linux/*.yml\n(Process, PrivEsc, Persistence, Container, Net)"]
        RulesYara["rules/yara/*.yar\n(ELF Anomalies, Web Shells)"]
        DatasetAttack["datasets/attack/events.jsonl\n(Atomic Red Team Linux Traces)"]
        DatasetBenign["datasets/benign/events.jsonl\n(Developer Workstation Baseline)"]
    end

    subgraph CoreEngine ["sig-ci Core Engine (Rust)"]
        Parser["Parser & Linter\n(YAML AST, Sigma Modifiers, Boreal)"]
        Normalizer["Telemetry Normalizer\n(Linux auditd/eBPF/JSON -> Sigma Taxonomy)"]
        EvalEngine["Streaming Evaluation Engine\n(In-memory Boolean Predicates)"]
        DiffRunner["Differential & Gate Evaluator\n(Recall % & FP % Delta Engine)"]
    end

    subgraph OutputCLI ["CLI Outputs & CI Reports"]
        ValidateCmd["sig-ci validate\n(Lint rules, verify ATT&CK tags)"]
        ReplayCmd["sig-ci replay\n(Stream telemetry & print detection hits)"]
        GateCmd["sig-ci gate\n(Fail CI on recall drop or FP spike)"]
        BenchCmd["sig-ci bench\n(Measure events/sec, p50/p95 latency)"]
        ReportMD["CI Markdown Summary\n(Automated PR Comment / Job Summary)"]
    end

    RulesSigma --> Parser
    RulesYara --> Parser
    DatasetAttack --> Normalizer
    DatasetBenign --> Normalizer
    Normalizer --> EvalEngine
    Parser --> EvalEngine
    EvalEngine --> DiffRunner
    DiffRunner --> ValidateCmd
    DiffRunner --> ReplayCmd
    DiffRunner --> GateCmd
    DiffRunner --> BenchCmd
    GateCmd --> ReportMD
```

### Component Breakdown

#### Component 1: Build & Project Configuration
- **[NEW] `Cargo.toml`**: Configures lean, verified dependencies (`clap = "4.6"`, `serde = "1.0"`, `serde_yaml_ng = "0.10"`, `serde_json = "1.0"`, `regex = "1.13"`, `boreal = "1.4"`, `ipnet = "2.12"`, `walkdir = "2.5"`, `colored = "3.1"`, `anyhow = "1.0"`, `thiserror = "2.0"`). Uses `serde_yaml_ng` (actively maintained fork of archived `serde_yaml`) and `boreal 1.4` (pure-Rust YARA engine). Sets release profile with `lto = true`, `opt-level = 3`, `strip = true`.
- **[NEW] `.gitignore`**: Ignores `target/`, temporary files, and test caches.

#### Coding Standards Alignment (`/coding-standards`)
- **KISS, DRY, YAGNI:** Keep AST and evaluator functions small, single-purpose, with shallow nesting and early returns. Share matching/normalizing utilities across runners instead of duplicating logic.
- **Immutability & Type Safety:** Parse Sigma rules and events into immutable typed structs (`SigmaRule`, `NormalizedEvent`, `EvaluationResult`) before running evaluations. Zero `unwrap()` or `expect()` in production paths.
- **Explicit Error Handling:** Domain errors modeled with `thiserror` in `src/error.rs`; CLI propagation via `anyhow`.
- **AAA Unit Testing:** All unit tests structured with explicit Arrange / Act / Assert sections and descriptive test names.

#### Component 2: Core Engine (`src/engine/`)
- **[NEW] `src/engine/mod.rs`**: Exports engine modules.
- **[NEW] `src/engine/sigma.rs`**:
  - Implements Sigma rule parser for Sigma YAML specification (v2.x).
  - Implements condition AST evaluation (`and`, `or`, `not`, parentheses, `1 of selection*`, `all of them`).
  - Implements field modifier engine (`contains`, `startswith`, `endswith`, `re`, `all`, `cidr`).
  - Implements rule validator (checks required fields, ATT&CK tags, logsource, condition syntax).
- **[NEW] `src/engine/normalizer.rs`**:
  - Normalizes heterogeneous Linux event logs (process creation, file events, network sockets, container events) into standard Sigma taxonomy (`Image`, `CommandLine`, `ParentImage`, `User`, `TargetFilename`, `DestinationPort`, `DestinationIp`, `ContainerName`, etc.).
- **[NEW] `src/engine/yara.rs`**:
  - Pure-Rust YARA rule compiler and scanner wrapper using `boreal`.

#### Component 3: Runners & Differential Evaluation (`src/runner/`)
- **[NEW] `src/runner/mod.rs`**: Exports runner modules.
- **[NEW] `src/runner/replay.rs`**: Streams JSONL events, evaluates compiled Sigma rules and YARA artifacts, and captures match events.
- **[NEW] `src/runner/diff.rs`**: Evaluates baseline/un-tuned rules vs. tuned rules against both attack and benign datasets. Computes precision, recall, and false-positive reduction percentage.
- **[NEW] `src/runner/gate.rs`**: CI/CD regression quality gate. Exits non-zero if attack recall drops below `--min-recall` (default 100%) or if false-positive rate exceeds `--max-fp-rate` (default 0.0%).
- **[NEW] `src/runner/benchmark.rs`**: Measures rule compilation time, events/sec evaluation throughput, and p50/p95/p99 evaluation latency distribution.

#### Component 4: CLI Interface, Errors & Reporting (`src/cli.rs`, `src/error.rs`, `src/report/`, `src/main.rs`)
- **[NEW] `src/lib.rs`**: Library crate root exporting `engine`, `runner`, `report`, and `error` modules.
- **[NEW] `src/error.rs`**: Domain-specific errors modeled via `thiserror`.
- **[NEW] `src/cli.rs`**: Clap command-line parser defining `validate`, `replay`, `diff`, `gate`, and `bench` subcommands.
- **[NEW] `src/report/mod.rs`**: Exports reporting modules.
- **[NEW] `src/report/markdown.rs`**: Formats regression results and benchmark tables into GitHub-flavored Markdown for CI summaries and PR comments.
- **[NEW] `src/main.rs`**: Entry point orchestrating commands with colored terminal output and appropriate process exit codes.

#### Component 5: Sigma & YARA Rule Corpus (`rules/`)
- **[NEW] `rules/sigma/linux/proc_creation_lnx_reverse_shell.yml`**: Detects bash/sh/python/nc reverse shell invocations (T1059.004).
- **[NEW] `rules/sigma/linux/proc_creation_lnx_susp_curl.yml`**: [Noisy Baseline] Flags any curl/wget piped to shell.
- **[NEW] `rules/sigma/linux/proc_creation_lnx_susp_curl_tuned.yml`**: [Tuned] Filters legitimate developer build scripts and rustup/nvm installers.
- **[NEW] `rules/sigma/linux/proc_creation_lnx_base64_decode.yml`**: [Noisy Baseline] Flags any `base64 -d` shell command.
- **[NEW] `rules/sigma/linux/proc_creation_lnx_base64_decode_tuned.yml`**: [Tuned] Targets `base64 -d` piped to shells or executed from `/tmp` while filtering CI/build/Docker tooling (T1027).
- **[NEW] `rules/sigma/linux/privesc_lnx_suid_abuse.yml`**: Detects GTFOBins SUID binary execution (T1548.001).
- **[NEW] `rules/sigma/linux/persistence_lnx_crontab_mod.yml`**: [Noisy Baseline] Flags direct crontab modifications.
- **[NEW] `rules/sigma/linux/persistence_lnx_crontab_mod_tuned.yml`**: [Tuned] Filters system maintenance and package updater crons (T1053.003).
- **[NEW] `rules/sigma/linux/persistence_lnx_systemd_tampering.yml`**: Detects malicious systemd unit creation/modification (T1543.002).
- **[NEW] `rules/sigma/linux/indicator_removal_lnx_clear_logs.yml`**: Detects `rm -rf /var/log` or shell history wiping (T1070.004).
- **[NEW] `rules/sigma/linux/container_escape_docker_socket.yml`**: Detects mounting `/var/run/docker.sock` in container or privileged breakouts (T1611).
- **[NEW] `rules/sigma/linux/net_lnx_suspicious_outbound.yml`**: Detects anomalous outbound connections from cron/system daemons (T1071).
- **[NEW] `rules/yara/elf_suspicious_packer.yar`**: Detects UPX-packed or suspicious section headers in Linux ELF binaries.
- **[NEW] `rules/yara/webshell_dropper.yar`**: Detects PHP/Python web shells and dropper stagers.

#### Component 6: Deterministic Telemetry Datasets (`datasets/`)
- **[NEW] `datasets/attack/events.jsonl`**: Curated, reproducible attack event traces mapped directly to Atomic Red Team tests (T1059.004, T1548.001, T1053.003, T1070.004, T1611, T1071).
- **[NEW] `datasets/attack/artifacts/`**: Test file payloads for YARA evaluation (droppers, packed stubs).
- **[NEW] `datasets/benign/events.jsonl`**: Realistic Linux developer workstation & build server traces (`cargo build`, `cargo test`, `git commit/push`, `apt update`, `ssh session`, `systemd-timesyncd`).

#### Component 7: CI/CD & Documentation
- **[NEW] `.github/workflows/ci.yml`**: GitHub Actions workflow running `cargo test`, `cargo clippy`, rule linting, differential FP gating, and benchmark reporting.
- **[NEW] `docs/adr/0001-pure-rust-dac-engine.md`**: Architectural Decision Record documenting why an in-tree pure-Rust engine was chosen over pySigma/heavy SIEMs.
- **[NEW] `docs/adr/0002-deterministic-replay-harness.md`**: ADR detailing deterministic telemetry replay and differential FP gating.
- **[NEW] `README.md`**: Production-grade documentation, architecture diagram, reproduction commands, WSL2/CI test specifications, and verified benchmark table.

---

## 5. Verification Plan

### Automated Tests
1. **Engine Unit & Integration Tests:**
   - Execute: `cargo test`
   - Covers:
     - Sigma YAML parsing and validation.
     - AST evaluation for complex condition strings (`and`, `or`, `not`, parentheses, `1 of ...`).
     - Modifier logic (`contains`, `startswith`, `endswith`, `re`, `all`, case-insensitivity).
     - Boreal YARA compilation and match testing.
     - Telemetry normalization.
2. **Rule Linting & Tag Validation:**
   - Execute: `cargo run -- validate --rules rules/`
   - Checks that all rules pass schema linting and contain valid MITRE ATT&CK tags.
3. **Differential False-Positive & Recall Gate:**
   - Execute: `cargo run -- diff --rules rules/ --attack datasets/attack/events.jsonl --benign datasets/benign/events.jsonl`
   - Verifies that:
     - Untuned rules show high false-positive counts on benign developer traffic.
     - Tuned rules achieve **0 false positives** on benign traffic and **100% recall** on attack traffic.
4. **CI Regression Gate:**
   - Execute: `cargo run -- gate --rules rules/sigma/linux/proc_creation_lnx_susp_curl_tuned.yml --attack datasets/attack/events.jsonl --benign datasets/benign/events.jsonl --min-recall 100 --max-fp 0`
   - Exits with 0 on passing gate; verify that deliberately injecting an FP causes non-zero exit.
5. **High-Performance Benchmarking:**
   - Execute: `cargo run --release -- bench --rules rules/ --dataset datasets/benign/events.jsonl`
   - Measures and logs exact throughput (events/sec) and p50/p95 latency.

### Manual Verification
1. Review terminal output formatting with ANSI colors for high legibility.
2. Review generated Markdown summary to ensure it renders cleanly in GitHub PR summaries.
3. Verify ADRs provide clear justification for detection engineering trade-offs.
