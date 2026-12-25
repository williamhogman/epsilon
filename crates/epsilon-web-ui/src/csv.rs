//! Pure-Rust deterministic bounded RFC 4180 CSV/TSV parser and HTML table renderer
//! (`ADR 0011`, Spec Section 6.3 & 7.1–7.2).
//!
//! Security invariants:
//! - Strictly linear-time bounded scanning (`MAX_CSV_INPUT_BYTES`, `MAX_CSV_ROWS`,
//!   `MAX_CSV_COLS`, `MAX_CSV_CELL_BYTES`).
//! - Flags spreadsheet formula injection cells (`=`, `+`, `-`, `@`, `\t`, `\r`;
//!   CWE-1236) with warning banners and inline badges.
//! - Escapes all HTML metacharacters and neutralizes Unicode BiDi controls
//!   (Trojan Source CVE-2021-42574).

use std::fmt::Write as _;

use crate::markdown::push_escaped;

/// Maximum data rows retained in a bounded CSV/TSV table preview.
pub const MAX_CSV_ROWS: usize = 500;

/// Maximum columns retained per row in a bounded CSV/TSV table preview.
pub const MAX_CSV_COLS: usize = 64;

/// Maximum UTF-8 bytes retained for a single cell.
pub const MAX_CSV_CELL_BYTES: usize = 4096;

/// Maximum input bytes scanned from a single delimited payload (2 MiB).
pub const MAX_CSV_INPUT_BYTES: usize = 2 * 1024 * 1024;

/// Parsed, bounded CSV/TSV table representation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CsvTable {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub truncated_rows: bool,
    pub truncated_cols: bool,
    pub formula_cell_count: usize,
}

/// Returns `true` when `cell` starts with a spreadsheet formula trigger character
/// (`=`, `+`, `-`, `@`, `\t`, or `\r`) per CWE-1236.
pub fn is_cwe1236_formula_cell(cell: &str) -> bool {
    matches!(
        cell.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    )
}

fn push_bounded_cell(cell: &mut String, chunk: &str) {
    if cell.len() >= MAX_CSV_CELL_BYTES || chunk.is_empty() {
        return;
    }
    let remaining = MAX_CSV_CELL_BYTES - cell.len();
    if chunk.len() <= remaining {
        cell.push_str(chunk);
    } else {
        let mut end = remaining;
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        cell.push_str(&chunk[..end]);
    }
}

/// Parse RFC 4180 delimited text (`b','` for CSV, `b'\t'` for TSV) using a strict
/// linear-time state machine bounded by `max_rows`, `max_cols`, `MAX_CSV_CELL_BYTES`,
/// and `MAX_CSV_INPUT_BYTES`.
pub fn parse_delimited(input: &str, delimiter: u8, max_rows: usize, max_cols: usize) -> CsvTable {
    let delim =
        if delimiter.is_ascii() && delimiter != b'"' && delimiter != b'\r' && delimiter != b'\n' {
            delimiter
        } else {
            b','
        };

    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut truncated_rows = false;
    let bounded = if stripped.len() > MAX_CSV_INPUT_BYTES {
        truncated_rows = true;
        let mut end = MAX_CSV_INPUT_BYTES;
        while end > 0 && !stripped.is_char_boundary(end) {
            end -= 1;
        }
        &stripped[..end]
    } else {
        stripped
    };

    if bounded.is_empty() {
        return CsvTable::default();
    }

    let bytes = bounded.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    let mut headers: Vec<String> = Vec::new();
    let mut has_headers = false;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut truncated_cols = false;
    let mut formula_cell_count = 0usize;

    while i < len {
        // Check row budget before parsing next data record.
        if has_headers && rows.len() >= max_rows {
            truncated_rows = true;
            break;
        }

        let mut record: Vec<String> = Vec::new();
        let mut col_idx = 0usize;

        loop {
            let keep = col_idx < max_cols;
            if !keep {
                truncated_cols = true;
            }
            let mut cell = String::new();

            if i < len && bytes[i] == b'"' {
                // RFC 4180 quoted field: supports escaped "" and embedded delimiters/newlines.
                i += 1;
                while i < len {
                    let chunk_start = i;
                    while i < len && bytes[i] != b'"' {
                        i += 1;
                    }
                    if keep {
                        push_bounded_cell(&mut cell, &bounded[chunk_start..i]);
                    }
                    if i >= len {
                        // Unterminated quote at EOF: terminate gracefully without panicking.
                        break;
                    }
                    // bytes[i] == b'"'
                    if i + 1 < len && bytes[i + 1] == b'"' {
                        if keep {
                            push_bounded_cell(&mut cell, "\"");
                        }
                        i += 2;
                    } else {
                        i += 1; // closing quote
                        break;
                    }
                }
                // Advance past any trailing characters before delimiter or record terminator.
                while i < len && bytes[i] != delim && bytes[i] != b'\r' && bytes[i] != b'\n' {
                    i += 1;
                }
            } else {
                // Unquoted field: scan to delimiter or record terminator.
                let start = i;
                while i < len && bytes[i] != delim && bytes[i] != b'\r' && bytes[i] != b'\n' {
                    i += 1;
                }
                if keep {
                    push_bounded_cell(&mut cell, &bounded[start..i]);
                }
            }

            if keep {
                if is_cwe1236_formula_cell(&cell) {
                    formula_cell_count += 1;
                }
                record.push(cell);
            }
            col_idx += 1;

            if i < len && bytes[i] == delim {
                i += 1;
                // Trailing delimiter at EOF implies one final empty field.
                if i == len {
                    if col_idx < max_cols {
                        record.push(String::new());
                    } else {
                        truncated_cols = true;
                    }
                    break;
                }
                continue;
            }

            // Record terminator (\r\n, \n, \r) or EOF.
            if i < len && bytes[i] == b'\r' {
                i += 1;
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                }
            } else if i < len && bytes[i] == b'\n' {
                i += 1;
            }
            break;
        }

        if !has_headers {
            headers = record;
            has_headers = true;
        } else {
            rows.push(record);
        }
    }

    CsvTable {
        headers,
        rows,
        truncated_rows,
        truncated_cols,
        formula_cell_count,
    }
}

/// Render CSV (`is_tsv = false`) or TSV (`is_tsv = true`) text into an XSS-safe,
/// BiDi-neutralized HTML table with CWE-1236 formula injection warnings.
pub fn render_csv_html(input: &str, is_tsv: bool) -> String {
    let delimiter = if is_tsv { b'\t' } else { b',' };
    let table = parse_delimited(input, delimiter, MAX_CSV_ROWS, MAX_CSV_COLS);

    let mut out = String::with_capacity(input.len().min(65_536) + 256);
    out.push_str(r#"<div class="eps-csv-wrap">"#);

    if table.headers.is_empty() && table.rows.is_empty() {
        out.push_str(r#"<div class="eps-csv-empty">Empty table</div></div>"#);
        return out;
    }

    if table.formula_cell_count > 0 {
        let subject = if table.formula_cell_count == 1 {
            "cell starts"
        } else {
            "cells start"
        };
        let _ = write!(
            out,
            r#"<div class="eps-csv-formula-banner">Warning: {} {subject} with spreadsheet formula characters (CWE-1236). This preview shows the values as text.</div>"#,
            table.formula_cell_count
        );
    }

    let col_count = table
        .headers
        .len()
        .max(table.rows.iter().map(Vec::len).max().unwrap_or(0));

    out.push_str(r#"<div class="eps-csv-table-scroll"><table class="eps-csv-table"><thead><tr><th class="eps-csv-rowno">#</th>"#);
    for col in 0..col_count {
        let cell = table.headers.get(col).map_or("", String::as_str);
        render_csv_cell(&mut out, "th", cell);
    }
    out.push_str("</tr></thead><tbody>");

    for (row_idx, row) in table.rows.iter().enumerate() {
        let _ = write!(out, r#"<tr><td class="eps-csv-rowno">{}</td>"#, row_idx + 1);
        for col in 0..col_count {
            let cell = row.get(col).map_or("", String::as_str);
            render_csv_cell(&mut out, "td", cell);
        }
        out.push_str("</tr>");
    }

    out.push_str("</tbody></table></div>");

    if table.truncated_rows || table.truncated_cols {
        let _ = write!(
            out,
            r#"<div class="eps-csv-truncation">Table preview truncated (capped at {MAX_CSV_ROWS} rows and {MAX_CSV_COLS} columns).</div>"#
        );
    }

    out.push_str("</div>");
    out
}

fn render_csv_cell(out: &mut String, tag: &str, cell: &str) {
    if is_cwe1236_formula_cell(cell) {
        // Keep the prefix in the selected text when the whole cell is copied.
        let warning = "Potential spreadsheet formula (CWE-1236)";
        let _ = write!(
            out,
            r#"<{tag} class="eps-csv-cell eps-csv-formula" data-formula-warning="true"><span role="img" aria-label="{warning}: !"><span class="eps-formula-badge" title="{warning}">!</span></span>"#
        );
    } else {
        let _ = write!(out, r#"<{tag} class="eps-csv-cell">"#);
    }
    push_escaped(out, cell);
    let _ = write!(out, "</{tag}>");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4180_parses_quoted_fields_escaped_quotes_embedded_newlines_and_crlf() {
        let raw = "name,note,amount\r\n\"Alice, Jr.\",\"He said \"\"hi\"\"\nline 2\",42\r\n\"Unterminated,field";
        let tbl = parse_delimited(raw, b',', MAX_CSV_ROWS, MAX_CSV_COLS);
        assert_eq!(tbl.headers, vec!["name", "note", "amount"]);
        assert_eq!(tbl.rows.len(), 2);
        assert_eq!(
            tbl.rows[0],
            vec!["Alice, Jr.", "He said \"hi\"\nline 2", "42"]
        );
        assert_eq!(tbl.rows[1], vec!["Unterminated,field"]);
        assert!(!tbl.truncated_rows);
        assert!(!tbl.truncated_cols);
        assert_eq!(tbl.formula_cell_count, 0);
    }

    #[test]
    fn tsv_and_truncation_bounds_work_deterministically() {
        let mut tsv = String::from("c0\tc1\tc2\tc3\n");
        for i in 0..10 {
            let _ = writeln!(tsv, "r{i}a\tr{i}b\tr{i}c\tr{i}d");
        }
        let tbl = parse_delimited(&tsv, b'\t', 3, 2);
        assert_eq!(tbl.headers, vec!["c0", "c1"]);
        assert_eq!(tbl.rows.len(), 3);
        assert!(tbl.truncated_rows);
        assert!(tbl.truncated_cols);
    }

    #[test]
    fn cwe1236_formula_detection_and_html_warning_rendering() {
        for trigger in [
            "=CMD|' /C calc'!A0",
            "+1+1",
            "-2+3",
            "@SUM(A1:A2)",
            "\t=1+1",
            "\r=1+1",
        ] {
            assert!(
                is_cwe1236_formula_cell(trigger),
                "expected formula trigger: {trigger:?}"
            );
        }
        for safe in ["", "hello", "123", "a=b", "normal text"] {
            assert!(
                !is_cwe1236_formula_cell(safe),
                "unexpected formula trigger: {safe:?}"
            );
        }

        let csv = "item,formula,xss\nnormal,=SUM(A1:A2),\"<script>alert(1)</script>\u{202E}\"\nnext,@HYPERLINK(\"x\"),safe\n";
        let html = render_csv_html(csv, false);
        assert!(html.contains(r#"<div class="eps-csv-wrap">"#));
        assert!(html.contains(r#"<div class="eps-csv-formula-banner">"#));
        assert!(html.contains("2 cells start with spreadsheet formula"));
        assert!(
            html.contains(r#"class="eps-csv-cell eps-csv-formula" data-formula-warning="true""#)
        );
        assert!(html.contains(r#"<span class="eps-formula-badge" title="Potential spreadsheet formula (CWE-1236)">!</span>"#));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains('\u{202E}'));
        assert!(html.contains("[U+202E]"));
    }

    #[test]
    fn render_csv_html_emits_truncation_notice_for_oversized_tables() {
        let mut big = String::from("h1,h2\n");
        for i in 0..(MAX_CSV_ROWS + 5) {
            let _ = writeln!(big, "a{i},b{i}");
        }
        let html = render_csv_html(&big, false);
        assert!(html.contains(r#"<div class="eps-csv-truncation">"#));
    }

    #[test]
    fn formula_banner_uses_singular_for_one_flagged_cell_and_hides_for_none() {
        let single = render_csv_html("amount\n=1+2\n!=1+2\n", false);
        assert!(single.contains("1 cell starts with spreadsheet formula"));
        let literal = render_csv_html("amount\n!=1+2\n", false);
        assert!(!literal.contains("eps-csv-formula-banner"));
        assert!(!literal.contains("eps-formula-badge"));
    }

    #[test]
    fn csv_and_tsv_distinguish_warnings_from_literal_text_in_headers_and_cells() {
        let formula_badge = r#"<span role="img" aria-label="Potential spreadsheet formula (CWE-1236): !"><span class="eps-formula-badge" title="Potential spreadsheet formula (CWE-1236)">!</span></span>"#;
        let bidi_badge = r#"<span role="img" aria-label="Unicode BiDi control neutralized: [U+202E]"><span class="eps-bidi-warn" title="Unicode BiDi control neutralized">[U+202E]</span></span>"#;
        for (is_tsv, separator) in [(false, ","), (true, "\t")] {
            let row = ["=1+2", "!=1+2", "ab\u{202E}cd", "ab[U+202E]cd"].join(separator);
            let html = render_csv_html(&format!("{row}\n{row}\n"), is_tsv);
            assert!(html.contains("2 cells start with spreadsheet formula"));
            assert!(!html.contains("tabindex"));
            assert!(!html.contains('\u{202E}'));
            for tag in ["th", "td"] {
                assert!(html.contains(&format!(
                    r#"<{tag} class="eps-csv-cell eps-csv-formula" data-formula-warning="true">{formula_badge}=1+2</{tag}>"#
                )));
                assert!(html.contains(&format!(r#"<{tag} class="eps-csv-cell">!=1+2</{tag}>"#)));
                assert!(html.contains(&format!(
                    r#"<{tag} class="eps-csv-cell">ab{bidi_badge}cd</{tag}>"#
                )));
                assert!(html.contains(&format!(
                    r#"<{tag} class="eps-csv-cell">ab[U+202E]cd</{tag}>"#
                )));
            }
        }
    }
}
