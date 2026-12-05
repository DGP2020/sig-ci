//! GitHub-flavored Markdown report formatter for CI summaries.

use crate::error::SigCiError;
use std::path::Path;

/// Escapes pipe characters and newlines so table cell values cannot break Markdown table structure.
fn escape_markdown_cell(cell: &str) -> String {
    cell.replace('|', "\\|")
        .replace("\r\n", " ")
        .replace(['\r', '\n'], " ")
}

/// Formats a slice of summary rows into a Markdown table string.
pub fn format_summary_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    if headers.is_empty() {
        return String::new();
    }

    let mut out = String::new();
    out.push_str("| ");
    let escaped_headers: Vec<String> = headers.iter().map(|h| escape_markdown_cell(h)).collect();
    out.push_str(&escaped_headers.join(" | "));
    out.push_str(" |\n");

    out.push_str("| ");
    let sep: Vec<&str> = headers.iter().map(|_| "---").collect();
    out.push_str(&sep.join(" | "));
    out.push_str(" |\n");

    for row in rows {
        out.push_str("| ");
        let escaped_cells: Vec<String> = row.iter().map(|c| escape_markdown_cell(c)).collect();
        out.push_str(&escaped_cells.join(" | "));
        out.push_str(" |\n");
    }

    out
}

/// Writes a Markdown report with a title and table to a file on disk.
pub fn write_markdown_report(
    path: &Path,
    title: &str,
    headers: &[&str],
    rows: &[Vec<String>],
) -> Result<(), SigCiError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| SigCiError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let table = format_summary_table(headers, rows);
    let content = format!("## {title}\n\n{table}");
    std::fs::write(path, content).map_err(|source| SigCiError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_summary_table_renders_gfm() {
        let headers = &["Metric", "Value"];
        let rows = vec![
            vec!["Recall".to_string(), "100.0%".to_string()],
            vec!["False Positives".to_string(), "0.0%".to_string()],
        ];
        let table = format_summary_table(headers, &rows);
        assert!(table.contains("| Metric | Value |"));
        assert!(table.contains("| --- | --- |"));
        assert!(table.contains("| Recall | 100.0% |"));
    }

    #[test]
    fn test_format_summary_table_escapes_pipes_and_newlines() {
        let headers = &["Rule | Name", "Details"];
        let rows = vec![vec!["curl | bash\nnextline".to_string(), "a|b".to_string()]];
        let table = format_summary_table(headers, &rows);
        assert!(table.contains("| Rule \\| Name | Details |"));
        assert!(table.contains("| curl \\| bash nextline | a\\|b |"));
    }

    #[test]
    fn test_write_markdown_report_persists_file() {
        let mut path = std::env::temp_dir();
        path.push("sig_ci_test_report.md");
        let _ = std::fs::remove_file(&path);

        let headers = &["Stage", "Status"];
        let rows = vec![vec!["Gate".to_string(), "PASS".to_string()]];
        write_markdown_report(&path, "CI Gate Summary", headers, &rows)
            .expect("should write markdown file");

        let content = std::fs::read_to_string(&path).expect("should read markdown file");
        let _ = std::fs::remove_file(&path);
        assert!(content.contains("## CI Gate Summary"));
        assert!(content.contains("| Stage | Status |"));
        assert!(content.contains("| Gate | PASS |"));
    }
}
