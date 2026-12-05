# ADR-0001: Build a Single Self-Contained Tool Without Extra Software Dependencies

**Date**: 2026-11-27
**Status**: accepted
**Deciders**: Daniel George Philip

## Context

When security teams update detection rules, automated checks need to run quickly and give the exact same result every single time—whether on a developer's laptop (Windows or Mac) or on an automated testing server (Linux). Common existing security tools rely on Python or external C libraries that must be pre-installed and configured separately. When those extra pieces are missing or out of date, builds break or run slowly.

## Decision

We built `sig-ci` as one self-contained program written entirely in Rust (with no external runtime or C library setup required):
1. A built-in reader and evaluator (`src/engine/sigma.rs`) for **Sigma rules** (text checklists that describe suspicious computer activity).
2. A built-in scanner (`src/engine/yara.rs`, powered by the `boreal` library) for **YARA rules** (patterns that spot harmful files).
3. Clear, human-readable error messages (`src/error.rs`) whenever a rule has a typo or broken pattern.

## Alternatives Considered

### Alternative 1: Wrap Existing C-Based File Scanners (`libyara`)
- **Pros**: Uses the most well-known standard scanner directly.
- **Cons**: Requires every laptop and build server to install extra C/C++ compilers and system packages just to run the tool.
- **Why not**: Violates our goal of having one simple program that builds and runs anywhere out of the box.

### Alternative 2: Run Python-Based Rule Tools Behind the Scenes
- **Pros**: Reuses existing open-source Python scripts.
- **Cons**: Requires Python and its packages to be installed everywhere, takes longer to start up, and only translates rules instead of testing them directly against activity records.
- **Why not**: Too slow and fragile across different computers.

## Consequences

### Positive
- Anyone can build and run `sig-ci` on Windows, Mac, or Linux with a single command and no extra setup.
- All patterns are prepared once at startup, allowing the tool to check thousands of records in fractions of a second.
- Broken rules produce clear, predictable error messages instead of crashing unexpectedly.

### Negative
- Our team maintains the built-in Sigma rule reader ourselves instead of relying on an outside library.
- Very rare, older rule features (like multi-minute time-window counting) are intentionally left out to keep the tool fast and simple.

### Risks
- **Risk**: Subtle mistakes in how complex `and` / `or` / `not` rule conditions are evaluated.
- **Mitigation**: Every condition type and matching option is covered by automated tests in `src/engine/sigma.rs`.
