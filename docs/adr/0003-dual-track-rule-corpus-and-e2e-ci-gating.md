# ADR-0003: Keep "Before and After" Rule Sets to Prove False Alarms Are Reduced

**Date**: 2026-11-28
**Status**: accepted
**Deciders**: Daniel George Philip

## Context

Writing a security rule that catches a cyberattack is easy if the rule is very broad—for example, alerting every time someone runs `curl` or accesses `/etc/shadow`. However, broad rules flood security teams with false alarms during normal server maintenance (like software updates, health checks, and login checks). On the other hand, adding exceptions to quiet those false alarms can accidentally blind the rule to real attacks unless we measure both side by side.

## Decision

We keep both the "before" and "after" versions of our rules alongside real-world test data:
1. **Improved Production Rules (`rules/sigma/linux/` and `rules/yara/`)**: 5 carefully tuned Linux activity rules (with smart exclusions for safe admin tools) and 3 file-scanning rules for harmful payloads.
2. **Original "Before" Rules (`datasets/baseline_rules/`)**: 5 untuned versions of the same rules, kept specifically so `sig-ci diff` can measure the exact improvement.
3. **Paired Test Data (`datasets/attack/` and `datasets/benign/`)**: Recorded cyberattack examples alongside normal everyday server tasks.
4. **Automated End-to-End Tests (`tests/phase4_integration.rs` & `.github/workflows/ci.yml`)**: Tests that verify the rules, datasets, and program exit codes automatically on every change.

## Alternatives Considered

### Alternative 1: Keep Only the Final Tuned Rules and Tiny Toy Examples
- **Pros**: Slightly fewer files in the project folder.
- **Cons**: Cannot prove how much noise was actually removed, and leaves the main rule folder untested during standard test runs.
- **Why not**: Keeping the "before" rules and realistic everyday tasks proves with real numbers that tuning removes false alarms without losing protection.

### Alternative 2: Test the Program Only With Separate Shell Scripts
- **Pros**: Quick to write for Linux-only workflows.
- **Cons**: Often breaks on Windows and is skipped by Rust's built-in `cargo test` command.
- **Why not**: Writing the end-to-end checks as Rust tests ensures they run cleanly on Windows, Mac, and Linux with one command.

## Consequences

### Positive
- Running `cargo test` automatically verifies the real security rules and datasets in seconds.
- `sig-ci diff` shows clear proof of improvement: false alarms drop from **91.7%** (11 out of 12 normal tasks) to **0.0%** (0 out of 12), while threats caught stays at **100%** (10 out of 10).
- Automated GitHub checks post clean summary tables on every pull request.

### Negative
- When someone adds a new production rule, they should also add a matching attack test record (and a "before" rule if they want to track noise reduction).

### Risks
- **Risk**: A future rule change could accidentally start flagging safe everyday tasks again.
- **Mitigation**: The automated quality gate (`sig-ci gate --min-recall 100.0 --max-fp 0.0`) blocks any change that drops below 100% threat detection or creates even a single false alarm.
