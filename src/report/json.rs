//! Machine-readable JSON report writer for CI/CD and SIEM integrations.

use crate::error::SigCiError;
use serde::Serialize;
use std::path::Path;

/// Serializes a structured summary to pretty-printed JSON on disk.
pub fn write_json_report<T: Serialize>(path: &Path, summary: &T) -> Result<(), SigCiError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| SigCiError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let mut content = serde_json::to_string_pretty(summary).map_err(|err| SigCiError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::other(err),
    })?;
    content.push('\n');

    std::fs::write(path, content).map_err(|source| SigCiError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct SampleReport {
        status: String,
        passed: bool,
    }

    #[test]
    fn test_write_json_report_persists_valid_json() {
        let mut path = std::env::temp_dir();
        path.push(format!("sig_ci_test_report_{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let report = SampleReport {
            status: "ok".to_string(),
            passed: true,
        };
        write_json_report(&path, &report).expect("should write JSON file");

        let raw = std::fs::read_to_string(&path).expect("should read JSON file");
        let _ = std::fs::remove_file(&path);

        let parsed: SampleReport = serde_json::from_str(&raw).expect("should parse valid JSON");
        assert_eq!(parsed, report);
    }
}
