# sig-ci

**An automated safety check for computer security rules.**

Think of `sig-ci` like a quality-control test lab for a building's smoke alarms. Before a security team puts a new alarm rule onto live company servers, `sig-ci` automatically tests it against two things:
1. **Real threats:** Does the alarm actually go off when a real cyberattack happens?
2. **Normal daily work:** Does the alarm stay quiet during normal, everyday employee and server tasks (so staff aren't flooded with false alarms)?

If a rule misses a real threat or creates false alarms, `sig-ci` blocks the update automatically before it ever reaches production.

---

## Why This Matters

- **Fewer False Alarms:** Security teams often get overwhelmed by "false positives" (alarms triggered by normal work, like software updates or password checks). `sig-ci` proves that new rules cut out that noise across both activity logs and scanned files.
- **No Blind Spots:** When engineers tighten a rule to stop false alarms, they might accidentally break its ability to catch a real attack. `sig-ci` catches that mistake immediately and pinpoints the exact rule ID.
- **Fast & Self-Contained:** The tool runs as a single standalone program in seconds—no extra servers, databases, or complex setup needed.

---

## How It Works (Architecture)

```mermaid
flowchart LR
    subgraph Inputs ["1. Rules & Test Data"]
        RulesSigma["Linux Sigma Rules (7 Tuned + 7 Baseline)"]
        RulesYara["YARA File Rules (4 Signatures)"]
        AttackData["Attack Logs (14) & Payloads (4)"]
        BenignData["Safe Logs (16) & Safe Files (4)"]
    end

    subgraph Engine ["2. sig-ci Pure-Rust Engine"]
        Normalizer["Log Normalizer (auditd / syslog / container aliases)"]
        SigmaAST["Sigma AST & Modifiers (contains, re, cidr, base64, all)"]
        Boreal["Boreal YARA Scanner (scan_file & scan_directory)"]
    end

    subgraph Checks ["3. Automated Checks & Reports"]
        CLI["5 CLI Commands (validate, replay, diff, gate, bench)"]
        Reports["Markdown Tables (--markdown-out) & JSON (--json-out)"]
    end

    RulesSigma --> SigmaAST
    RulesYara --> Boreal
    AttackData --> Normalizer
    BenignData --> Normalizer
    Normalizer --> SigmaAST
    AttackData --> Boreal
    BenignData --> Boreal
    SigmaAST --> CLI
    Boreal --> CLI
    CLI --> Reports
```

---

## What It Does (The 5 Checks)

| Command | Plain-English Meaning |
| --- | --- |
| `validate` | **Spelling, Tag & Duplicate Check:** Makes sure every security rule is written properly, has a unique ID, valid severity level, log source, and attack label. |
| `replay` | **Practice Drill:** Plays back recorded computer activity and sample malicious files to see which rules catch them. |
| `diff` | **Before vs. After Comparison:** Compares old "noisy" rules against newly improved rules—overall and rule-by-rule—to measure how many false alarms were removed. |
| `gate` | **Pass / Fail Safety Gate:** Automatically fails the build if real threats are missed or if false alarms (on logs or safe files) go above the allowed limit. |
| `bench` | **Speed Test:** Measures how fast the tool checks incoming activity and files (`mean`, `p50`, `p95`, and `p99` latency) so we know it won't slow down systems. |

---

## Key Results (Verified)

Across our 36 automated tests ([tests/phase4_integration.rs](tests/phase4_integration.rs) and [tests/phase5_hardening.rs](tests/phase5_hardening.rs)):

### 1. Before vs. After Rule Tuning (`sig-ci diff`)

| Metric | "Before" Rules (Untuned) | "After" Rules (Tuned) | Improvement |
| --- | --- | --- | --- |
| **Attack Recall (Threats Caught)** | 14/14 (100.0%) | 14/14 (100.0%) | **+0.0% (No protection lost)** |
| **Benign False Alarms** | 15/16 (93.8%) | 0/16 (0.0%) | **-100.0% false alarms removed** |

### 2. Rule-by-Rule False-Alarm Reduction

| Rule ID | Detection Topic (MITRE ATT&CK) | Before (False Alarms) | After (False Alarms) | Threats Caught |
| --- | --- | --- | --- | --- |
| `...0001` | Curl / Wget Download Piped to Shell (`T1059.004`) | 3 | **0** | 2/2 |
| `...0002` | `/etc/shadow` Credential Access (`T1003.008`) | 2 | **0** | 2/2 |
| `...0003` | Interactive Reverse Shell Execution (`T1059.004`, `T1059.006`) | 2 | **0** | 2/2 |
| `...0004` | Base64 Decode to Shell or Cron Persistence (`T1027`, `T1053.003`) | 2 | **0** | 2/2 |
| `...0005` | Outbound C2 or Stratum Mining Connection (`T1071.001`, `T1496`) | 2 | **0** | 2/2 |
| `...0006` | SUID Privilege Escalation or Container Breakout (`T1548.001`, `T1611`) | 2 | **0** | 2/2 |
| `...0007` | Systemd Persistence or Anti-Forensic Log Clearing (`T1543.002`, `T1070.004`) | 2 | **0** | 2/2 |

### 3. Pass/Fail Quality Gate & Speed Benchmark (`sig-ci gate` & `sig-ci bench`)

- **Combined Threat Recall (Logs + Files):** **18/18 (100.0%)** — 14 attack log records + 4 malicious file payloads (Reverse Shell Dropper, Stratum Miner Config, `LD_PRELOAD` Rootkit Hook, UPX-Packed ELF Binary).
- **Combined Safe-Sample False Alarms:** **0/20 (0.0%)** — 16 normal admin log records + 4 safe everyday files.
- **Engine Speed:** Compiles all 11 production rules (7 Sigma + 4 YARA) in **< 15 ms** and evaluates streaming events at **> 100,000 events/sec** with sub-10 µs `mean`, `p50`, `p95`, and `p99` per-event latency.

---

## What Is Inside This Folder?

```text
sig-ci/
├── .github/workflows/
│   ├── ci.yml                 # Automated checklist that runs on every code change
│   └── release.yml            # Automated multi-platform binary packaging on version tags
├── datasets/
│   ├── attack/                # 14 cyberattack log records and 4 harmful payload files
│   ├── baseline_rules/        # 7 "Before" rules (older, noisier rules used for comparison)
│   └── benign/                # 16 safe everyday server logs and 4 safe files
├── docs/
│   ├── adr/                   # Decision Log: plain-English notes on why we built things this way
│   └── tdd/                   # Test Reports: proof that our automated tests passed
├── rules/
│   ├── sigma/linux/           # 7 "After" rules for spotting suspicious activity on Linux servers
│   └── yara/                  # 4 file-scanning rules for spotting harmful programs or scripts
├── src/                       # The core program code
└── tests/                     # 36 automated unit, integration, and end-to-end hardening tests
```

---

## For Engineers: Quick Commands

```bash
# 1. Run all 36 automated unit, integration, and hardening tests
cargo test --all-targets

# 2. Check all rules for formatting, duplicate IDs, severity levels, and attack labels
cargo run -- validate --rules rules

# 3. Run the practice drill against sample attacks and harmful files
cargo run -- replay --rules rules --events datasets/attack/events.jsonl --artifacts datasets/attack/artifacts

# 4. Compare old noisy rules vs. improved rules (with Markdown and JSON reports)
cargo run -- diff --baseline datasets/baseline_rules --tuned rules/sigma/linux --attack datasets/attack/events.jsonl --benign datasets/benign/events.jsonl --markdown-out target/diff_summary.md --json-out target/diff_summary.json

# 5. Run the strict Pass/Fail gate across both logs and files (100% threats caught, 0% false alarms)
cargo run -- gate --rules rules --attack datasets/attack/events.jsonl --benign datasets/benign/events.jsonl --artifacts datasets/attack/artifacts --benign-artifacts datasets/benign/artifacts --min-recall 100.0 --max-fp 0.0 --json-out target/gate_summary.json

# 6. Run the speed test across activity logs and file artifacts
cargo run -- bench --rules rules --dataset datasets/benign/events.jsonl --artifacts datasets/attack/artifacts --iterations 50 --json-out target/bench_summary.json
```

## Decision Log & Test Reports

- **Architecture Decision Records:** [docs/adr/README.md](docs/adr/README.md) ([ADR-0001](docs/adr/0001-pure-rust-sigma-ast-and-boreal-yara-engine.md) – [ADR-0004](docs/adr/0004-per-rule-diagnostics-json-exports-and-yara-fp-gating.md))
- **TDD Verification Reports:** [Phase 4 Report](docs/tdd/phase4-integration.tdd.md) | [Phase 5 Report](docs/tdd/phase5-hardening.tdd.md)
