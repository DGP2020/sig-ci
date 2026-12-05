//! Rule validation and linting runner for Sigma YAML and YARA signatures.

use crate::cli::ValidateArgs;
use crate::engine::sigma::load_sigma_rules;
use crate::engine::yara::YaraEngine;
use crate::error::SigCiError;
use anyhow::Result;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const VALID_SIGMA_LEVELS: &[&str] = &["informational", "low", "medium", "high", "critical"];

/// Structured validation result across Sigma and YARA rule directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidateSummary {
    pub sigma_rules: usize,
    pub yara_rules: usize,
}

/// Validates all Sigma and YARA rules under `args.rules`, enforcing duplicate-ID checks,
/// valid severity levels, logsource presence, and MITRE ATT&CK tags when configured.
pub fn execute_validate(args: &ValidateArgs) -> Result<ValidateSummary, SigCiError> {
    let sigma_rules = load_sigma_rules(&args.rules)?;
    let mut seen_ids = HashSet::with_capacity(sigma_rules.len());

    for rule in &sigma_rules {
        if !seen_ids.insert(rule.id.clone()) {
            return Err(SigCiError::SigmaParse {
                path: args.rules.clone(),
                reason: format!(
                    "duplicate Sigma rule ID `{}` found on rule `{}`",
                    rule.id, rule.title
                ),
            });
        }

        if let Some(level) = &rule.level {
            let normalized = level.trim().to_ascii_lowercase();
            if !VALID_SIGMA_LEVELS.contains(&normalized.as_str()) {
                return Err(SigCiError::SigmaParse {
                    path: args.rules.clone(),
                    reason: format!(
                        "Sigma rule `{}` ({}) has invalid severity level `{}`; expected one of: {}",
                        rule.title,
                        rule.id,
                        level,
                        VALID_SIGMA_LEVELS.join(", ")
                    ),
                });
            }
        }

        if args.require_attack_tags {
            if !rule.has_attack_tag() {
                return Err(SigCiError::SigmaParse {
                    path: args.rules.clone(),
                    reason: format!(
                        "Sigma rule `{}` ({}) is missing required MITRE ATT&CK tag (`attack.*`)",
                        rule.title, rule.id
                    ),
                });
            }

            let has_category = rule.category.as_ref().is_some_and(|c| !c.trim().is_empty());
            let has_product = rule.product.as_ref().is_some_and(|p| !p.trim().is_empty());
            if !has_category && !has_product {
                return Err(SigCiError::SigmaParse {
                    path: args.rules.clone(),
                    reason: format!(
                        "Sigma rule `{}` ({}) is missing required `logsource` (`category` or `product`)",
                        rule.title, rule.id
                    ),
                });
            }
        }
    }

    let yara_engine = YaraEngine::from_path(&args.rules)?;

    Ok(ValidateSummary {
        sigma_rules: sigma_rules.len(),
        yara_rules: yara_engine.rule_count,
    })
}

/// Executes the `validate` subcommand and prints formatted results.
pub fn run(args: &ValidateArgs) -> Result<()> {
    let summary = execute_validate(args)?;
    println!(
        "{} Validated {} Sigma rule(s) and {} YARA rule(s) in `{}`",
        "[OK]".green().bold(),
        summary.sigma_rules,
        summary.yara_rules,
        args.rules.display()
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
        dir.push(format!("sig_ci_validate_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_validate_passes_valid_sigma_and_yara_rules() {
        let dir = temp_test_dir("valid");
        let sigma_path = dir.join("rule.yml");
        fs::write(
            &sigma_path,
            r#"
title: Test Sigma Rule
id: 11111111-1111-1111-1111-111111111111
tags:
  - attack.execution
  - attack.t1059.004
logsource:
  category: process_creation
  product: linux
detection:
  sel:
    Image|endswith: '/bash'
  condition: sel
"#,
        )
        .unwrap();

        let yara_path = dir.join("sample.yar");
        fs::write(
            &yara_path,
            r#"
rule SampleYara {
    strings:
        $a = "BADPAYLOAD"
    condition:
        $a
}
"#,
        )
        .unwrap();

        let args = ValidateArgs {
            rules: dir.clone(),
            require_attack_tags: true,
        };
        let summary = execute_validate(&args).expect("validation should succeed");
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(summary.sigma_rules, 1);
        assert_eq!(summary.yara_rules, 1);
    }

    #[test]
    fn test_validate_fails_when_attack_tag_missing_and_required() {
        let dir = temp_test_dir("missing_tag");
        let sigma_path = dir.join("no_tag.yml");
        fs::write(
            &sigma_path,
            r#"
title: Untagged Rule
id: 22222222-2222-2222-2222-222222222222
detection:
  sel:
    Image: '/bin/sh'
  condition: sel
"#,
        )
        .unwrap();

        let args = ValidateArgs {
            rules: dir.clone(),
            require_attack_tags: true,
        };
        let res = execute_validate(&args);
        let _ = fs::remove_dir_all(&dir);

        assert!(matches!(res, Err(SigCiError::SigmaParse { .. })));
    }

    #[test]
    fn test_validate_allows_untagged_rule_when_require_attack_tags_disabled() {
        let dir = temp_test_dir("optional_tag");
        fs::write(
            dir.join("untagged.yml"),
            r#"
title: Untagged Rule Allowed
id: 33333333-3333-3333-3333-333333333333
detection:
  sel:
    Image: '/bin/sh'
  condition: sel
"#,
        )
        .unwrap();

        let args = ValidateArgs {
            rules: dir.clone(),
            require_attack_tags: false,
        };
        let summary = execute_validate(&args).expect("should pass when flag is false");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(summary.sigma_rules, 1);
    }
}
