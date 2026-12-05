# ADR-0002: Use One Standard Log Format and Strict Pass/Fail Quality Checks

**Date**: 2026-11-27
**Status**: accepted
**Deciders**: Daniel George Philip

## Context

Computer activity logs come from many different Linux tools (`auditd`, `syslog`, and kernel tracers), and each tool uses different labels for the exact same thing (for example, `exe` vs. `Image` for a program name, or `cmdline` vs. `CommandLine` for what was typed). In addition, when engineers adjust a security rule to stop false alarms, they risk accidentally disabling the rule's ability to catch a real cyberattack.

## Decision

We standardized how logs are read and how quality is checked:
1. **One Simple File Format (`src/engine/normalizer.rs`)**: Test records are stored as simple line-by-line JSON text files (`.jsonl`), where each line represents one computer event. Our reader automatically translates common Linux field nicknames (like `exe`, `cmdline`, `uid`, and `daddr`) into standard rule names so rules work regardless of which log tool recorded the event.
2. **Automatic Pass/Fail Quality Gates (`src/runner/`)**: Every rule update can be automatically checked against both attack samples and safe everyday samples using minimum threat-detection (`--min-recall`) and maximum false-alarm (`--max-fp`) limits. If a rule misses a threshold, the check fails immediately.

## Alternatives Considered

### Alternative 1: Write Separate Custom Readers for Every Raw Server Log Format
- **Pros**: Could read raw log files directly without converting them first.
- **Cons**: Adds lots of complicated parsing code and makes it hard to track which exact event caused a test to pass or fail.
- **Why not**: Line-by-line JSON text is already standard across modern logging tools and is easy for humans to read and review in code changes.

### Alternative 2: Spin Up a Full Security Database (Like Splunk or Elasticsearch) During Testing
- **Pros**: Tests rules inside a full production-style database.
- **Cons**: Requires gigabytes of server software, takes minutes to start up, and can behave inconsistently under load.
- **Why not**: Checking logs directly in memory finishes in milliseconds and gives the exact same answer every time.

## Consequences

### Positive
- Test files are plain text, easy to read, and easy to update when new threats or false alarms are discovered.
- Rules automatically work across different Linux log field names without rewriting the rules.
- Every code change produces clear percentage scores for "threats caught" and "false alarms."

### Negative
- Sample logs must be saved in the line-by-line JSON format before testing.

### Risks
- **Risk**: Log fields might store numbers, true/false values, or lists instead of plain text, causing a rule to miss a match.
- **Mitigation**: Our log reader converts numbers, true/false values, and lists into searchable text automatically so nothing is silently skipped.
