# Decision Log (Architecture Decision Records)

This folder is a simple diary of the major choices made while building `sig-ci`. Each note explains **what problem we faced**, **what we decided to do**, **what other options we considered**, and **what the trade-offs are**.

| # | Decision Title | Status | Date |
| --- | --- | --- | --- |
| [0001](0001-pure-rust-sigma-ast-and-boreal-yara-engine.md) | Build a Single Self-Contained Tool Without Extra Software Dependencies | accepted | 2026-11-27 |
| [0002](0002-canonical-jsonl-telemetry-and-deterministic-regression-gating.md) | Use One Standard Log Format and Strict Pass/Fail Quality Checks | accepted | 2026-11-27 |
| [0003](0003-dual-track-rule-corpus-and-e2e-ci-gating.md) | Keep "Before and After" Rule Sets to Prove False Alarms Are Reduced | accepted | 2026-11-28 |
| [0004](0004-per-rule-diagnostics-json-exports-and-yara-fp-gating.md) | Add Per-Rule Breakdowns, Machine-Readable JSON Reports, and Safe-File YARA Checks | accepted | 2026-11-28 |
