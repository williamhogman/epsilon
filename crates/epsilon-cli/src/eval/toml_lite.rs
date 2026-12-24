//! Strict, zero-dependency TOML subset parser producing `serde_json::Value`.
//!
//! Supports the declarative `case.toml` format:
//! - `#` comments (outside strings)
//! - `[table]` and `[table.subtable]` headers
//! - `[[array_of_tables]]` headers
//! - basic `"..."` (with escapes), literal `'...'`, multiline `"""..."""` and `'''...'''` strings
//! - signed integers, floats, booleans (`true` / `false`)
//! - single- and multi-line arrays `[...]`
//! - inline tables `{ key = value, ... }`
//!
//! Fails closed on duplicate keys, unterminated literals, or malformed syntax.

use serde_json::{Map, Number, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for TomlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TOML parse error at line {}: {}",
            self.line, self.message
        )
    }
}

impl std::error::Error for TomlError {}

enum TargetPath {
    Root,
    Table(Vec<String>),
    ArrayTable(Vec<String>),
}

pub fn parse_toml(input: &str) -> Result<Value, TomlError> {
    let mut root = Map::new();
    let mut target = TargetPath::Root;
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut line = 1usize;

    // Strip optional UTF-8 BOM.
    if input.starts_with('\u{feff}') {
        pos = '\u{feff}'.len_utf8();
    }

    while pos < bytes.len() {
        skip_ws_and_comments(input, &mut pos, &mut line);
        if pos >= bytes.len() {
            break;
        }
        let b = bytes[pos];
        if b == b'[' {
            let header_line = line;
            if pos + 1 < bytes.len() && bytes[pos + 1] == b'[' {
                pos += 2;
                let path = parse_key_path(input, &mut pos, header_line)?;
                skip_inline_ws(input, &mut pos);
                if !input[pos..].starts_with("]]") {
                    return Err(TomlError {
                        line: header_line,
                        message: "expected closing ']]' for array-of-tables header".to_owned(),
                    });
                }
                pos += 2;
                expect_eol(input, &mut pos, &mut line)?;
                ensure_array_table_slot(&mut root, &path, header_line)?;
                target = TargetPath::ArrayTable(path);
            } else {
                pos += 1;
                let path = parse_key_path(input, &mut pos, header_line)?;
                skip_inline_ws(input, &mut pos);
                if !input[pos..].starts_with(']') {
                    return Err(TomlError {
                        line: header_line,
                        message: "expected closing ']' for table header".to_owned(),
                    });
                }
                pos += 1;
                expect_eol(input, &mut pos, &mut line)?;
                ensure_table_slot(&mut root, &path, header_line)?;
                target = TargetPath::Table(path);
            }
            continue;
        }

        let key_line = line;
        let key_path = parse_key_path(input, &mut pos, key_line)?;
        skip_inline_ws(input, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(TomlError {
                line: key_line,
                message: "expected '=' after key".to_owned(),
            });
        }
        pos += 1;
        skip_inline_ws(input, &mut pos);
        let val = parse_value(input, &mut pos, &mut line)?;
        expect_eol(input, &mut pos, &mut line)?;

        let current_map = resolve_target_mut(&mut root, &target, key_line)?;
        insert_nested_key(current_map, &key_path, val, key_line)?;
    }

    Ok(Value::Object(root))
}

fn skip_inline_ws(input: &str, pos: &mut usize) {
    let bytes = input.as_bytes();
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn skip_ws_and_comments(input: &str, pos: &mut usize, line: &mut usize) {
    let bytes = input.as_bytes();
    while *pos < bytes.len() {
        match bytes[*pos] {
            b' ' | b'\t' | b'\r' => *pos += 1,
            b'\n' => {
                *pos += 1;
                *line += 1;
            }
            b'#' => {
                while *pos < bytes.len() && bytes[*pos] != b'\n' {
                    *pos += 1;
                }
            }
            _ => break,
        }
    }
}

fn expect_eol(input: &str, pos: &mut usize, line: &mut usize) -> Result<(), TomlError> {
    let bytes = input.as_bytes();
    skip_inline_ws(input, pos);
    if *pos >= bytes.len() {
        return Ok(());
    }
    if bytes[*pos] == b'#' {
        while *pos < bytes.len() && bytes[*pos] != b'\n' {
            *pos += 1;
        }
    }
    if *pos >= bytes.len() {
        return Ok(());
    }
    if bytes[*pos] == b'\r' {
        *pos += 1;
    }
    if *pos < bytes.len() && bytes[*pos] == b'\n' {
        *pos += 1;
        *line += 1;
        return Ok(());
    }
    Err(TomlError {
        line: *line,
        message: format!(
            "unexpected trailing token '{}'",
            input[*pos..].lines().next().unwrap_or("")
        ),
    })
}

fn parse_key_path(input: &str, pos: &mut usize, line: usize) -> Result<Vec<String>, TomlError> {
    let mut parts = Vec::new();
    loop {
        skip_inline_ws(input, pos);
        let key = parse_single_key(input, pos, line)?;
        parts.push(key);
        skip_inline_ws(input, pos);
        if *pos < input.len() && input.as_bytes()[*pos] == b'.' {
            *pos += 1;
        } else {
            break;
        }
    }
    if parts.is_empty() {
        return Err(TomlError {
            line,
            message: "empty key".to_owned(),
        });
    }
    Ok(parts)
}

fn parse_single_key(input: &str, pos: &mut usize, line: usize) -> Result<String, TomlError> {
    let bytes = input.as_bytes();
    if *pos >= bytes.len() {
        return Err(TomlError {
            line,
            message: "unexpected end of input while parsing key".to_owned(),
        });
    }
    if bytes[*pos] == b'"' {
        let mut dummy_line = line;
        return parse_basic_string(input, pos, &mut dummy_line);
    }
    if bytes[*pos] == b'\'' {
        return parse_literal_string(input, pos, line);
    }
    let start = *pos;
    while *pos < bytes.len() {
        let c = bytes[*pos];
        if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' {
            *pos += 1;
        } else {
            break;
        }
    }
    if *pos == start {
        let bad = input[*pos..]
            .chars()
            .next()
            .map(|c| c.to_string())
            .unwrap_or_default();
        return Err(TomlError {
            line,
            message: format!("invalid key character at '{bad}'"),
        });
    }
    Ok(input[start..*pos].to_owned())
}

fn parse_value(input: &str, pos: &mut usize, line: &mut usize) -> Result<Value, TomlError> {
    let bytes = input.as_bytes();
    if *pos >= bytes.len() {
        return Err(TomlError {
            line: *line,
            message: "expected value, found EOF".to_owned(),
        });
    }
    if input[*pos..].starts_with("\"\"\"") {
        return Ok(Value::String(parse_multiline_basic_string(
            input, pos, line,
        )?));
    }
    if input[*pos..].starts_with("'''") {
        return Ok(Value::String(parse_multiline_literal_string(
            input, pos, line,
        )?));
    }
    match bytes[*pos] {
        b'"' => Ok(Value::String(parse_basic_string(input, pos, line)?)),
        b'\'' => Ok(Value::String(parse_literal_string(input, pos, *line)?)),
        b'[' => parse_array(input, pos, line),
        b'{' => parse_inline_table(input, pos, line),
        _ => parse_scalar(input, pos, *line),
    }
}

fn parse_basic_string(input: &str, pos: &mut usize, line: &mut usize) -> Result<String, TomlError> {
    let start_line = *line;
    *pos += 1; // opening '"'
    let mut out = String::new();
    let rest = &input[*pos..];
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                *pos += idx + 1;
                return Ok(out);
            }
            '\n' | '\r' => {
                return Err(TomlError {
                    line: start_line,
                    message: "unterminated basic string before newline".to_owned(),
                });
            }
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(TomlError {
                        line: start_line,
                        message: "unterminated escape in string".to_owned(),
                    });
                };
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    other => {
                        return Err(TomlError {
                            line: start_line,
                            message: format!("unsupported escape sequence '\\{other}'"),
                        });
                    }
                }
            }
            c => out.push(c),
        }
    }
    Err(TomlError {
        line: start_line,
        message: "unterminated basic string".to_owned(),
    })
}

fn parse_literal_string(input: &str, pos: &mut usize, line: usize) -> Result<String, TomlError> {
    *pos += 1; // opening '\''
    let start = *pos;
    let bytes = input.as_bytes();
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'\'' => {
                let s = input[start..*pos].to_owned();
                *pos += 1;
                return Ok(s);
            }
            b'\n' | b'\r' => {
                return Err(TomlError {
                    line,
                    message: "unterminated literal string before newline".to_owned(),
                });
            }
            _ => *pos += 1,
        }
    }
    Err(TomlError {
        line,
        message: "unterminated literal string".to_owned(),
    })
}

fn parse_multiline_basic_string(
    input: &str,
    pos: &mut usize,
    line: &mut usize,
) -> Result<String, TomlError> {
    let start_line = *line;
    *pos += 3;
    if input[*pos..].starts_with("\r\n") {
        *pos += 2;
        *line += 1;
    } else if input[*pos..].starts_with('\n') {
        *pos += 1;
        *line += 1;
    }
    let mut out = String::new();
    while *pos < input.len() {
        if input[*pos..].starts_with("\"\"\"") {
            *pos += 3;
            return Ok(out);
        }
        let ch = input[*pos..].chars().next().unwrap();
        if ch == '\\' {
            *pos += 1;
            let Some(esc) = input[*pos..].chars().next() else {
                return Err(TomlError {
                    line: *line,
                    message: "unterminated escape in multiline string".to_owned(),
                });
            };
            match esc {
                'n' => {
                    out.push('\n');
                    *pos += 1;
                }
                'r' => {
                    out.push('\r');
                    *pos += 1;
                }
                't' => {
                    out.push('\t');
                    *pos += 1;
                }
                '\\' => {
                    out.push('\\');
                    *pos += 1;
                }
                '"' => {
                    out.push('"');
                    *pos += 1;
                }
                '\n' | '\r' => {
                    while *pos < input.len() {
                        let b = input.as_bytes()[*pos];
                        if b == b'\n' {
                            *line += 1;
                            *pos += 1;
                        } else if matches!(b, b' ' | b'\t' | b'\r') {
                            *pos += 1;
                        } else {
                            break;
                        }
                    }
                }
                other => {
                    return Err(TomlError {
                        line: *line,
                        message: format!("unsupported escape '\\{other}' in multiline string"),
                    });
                }
            }
        } else {
            if ch == '\n' {
                *line += 1;
            }
            out.push(ch);
            *pos += ch.len_utf8();
        }
    }
    Err(TomlError {
        line: start_line,
        message: "unterminated multiline basic string".to_owned(),
    })
}

fn parse_multiline_literal_string(
    input: &str,
    pos: &mut usize,
    line: &mut usize,
) -> Result<String, TomlError> {
    let start_line = *line;
    *pos += 3;
    if input[*pos..].starts_with("\r\n") {
        *pos += 2;
        *line += 1;
    } else if input[*pos..].starts_with('\n') {
        *pos += 1;
        *line += 1;
    }
    let start = *pos;
    while *pos < input.len() {
        if input[*pos..].starts_with("'''") {
            let s = input[start..*pos].to_owned();
            *pos += 3;
            return Ok(s);
        }
        let ch = input[*pos..].chars().next().unwrap();
        if ch == '\n' {
            *line += 1;
        }
        *pos += ch.len_utf8();
    }
    Err(TomlError {
        line: start_line,
        message: "unterminated multiline literal string".to_owned(),
    })
}

fn parse_array(input: &str, pos: &mut usize, line: &mut usize) -> Result<Value, TomlError> {
    let start_line = *line;
    *pos += 1; // '['
    let mut items = Vec::new();
    loop {
        skip_ws_and_comments(input, pos, line);
        if *pos >= input.len() {
            return Err(TomlError {
                line: start_line,
                message: "unterminated array".to_owned(),
            });
        }
        if input.as_bytes()[*pos] == b']' {
            *pos += 1;
            return Ok(Value::Array(items));
        }
        let item = parse_value(input, pos, line)?;
        items.push(item);
        skip_ws_and_comments(input, pos, line);
        if *pos >= input.len() {
            return Err(TomlError {
                line: start_line,
                message: "unterminated array".to_owned(),
            });
        }
        match input.as_bytes()[*pos] {
            b',' => *pos += 1,
            b']' => {
                *pos += 1;
                return Ok(Value::Array(items));
            }
            _ => {
                return Err(TomlError {
                    line: *line,
                    message: "expected ',' or ']' in array".to_owned(),
                });
            }
        }
    }
}

fn parse_inline_table(input: &str, pos: &mut usize, line: &mut usize) -> Result<Value, TomlError> {
    let start_line = *line;
    *pos += 1; // '{'
    let mut map = Map::new();
    loop {
        skip_inline_ws(input, pos);
        if *pos >= input.len() {
            return Err(TomlError {
                line: start_line,
                message: "unterminated inline table".to_owned(),
            });
        }
        if input.as_bytes()[*pos] == b'}' {
            *pos += 1;
            return Ok(Value::Object(map));
        }
        let key_path = parse_key_path(input, pos, *line)?;
        skip_inline_ws(input, pos);
        if *pos >= input.len() || input.as_bytes()[*pos] != b'=' {
            return Err(TomlError {
                line: *line,
                message: "expected '=' in inline table".to_owned(),
            });
        }
        *pos += 1;
        skip_inline_ws(input, pos);
        let val = parse_value(input, pos, line)?;
        insert_nested_key(&mut map, &key_path, val, *line)?;
        skip_inline_ws(input, pos);
        if *pos >= input.len() {
            return Err(TomlError {
                line: start_line,
                message: "unterminated inline table".to_owned(),
            });
        }
        match input.as_bytes()[*pos] {
            b',' => *pos += 1,
            b'}' => {
                *pos += 1;
                return Ok(Value::Object(map));
            }
            _ => {
                return Err(TomlError {
                    line: *line,
                    message: "expected ',' or '}' in inline table".to_owned(),
                });
            }
        }
    }
}

fn parse_scalar(input: &str, pos: &mut usize, line: usize) -> Result<Value, TomlError> {
    let start = *pos;
    let bytes = input.as_bytes();
    while *pos < bytes.len()
        && !matches!(
            bytes[*pos],
            b' ' | b'\t' | b'\r' | b'\n' | b'#' | b',' | b']' | b'}'
        )
    {
        *pos += 1;
    }
    let token = &input[start..*pos];
    if token.is_empty() {
        return Err(TomlError {
            line,
            message: "expected scalar value".to_owned(),
        });
    }
    if token == "true" {
        return Ok(Value::Bool(true));
    }
    if token == "false" {
        return Ok(Value::Bool(false));
    }
    let cleaned = token.replace('_', "");
    if let Ok(i) = cleaned.parse::<i64>() {
        return Ok(Value::Number(Number::from(i)));
    }
    if let Ok(u) = cleaned.parse::<u64>() {
        return Ok(Value::Number(Number::from(u)));
    }
    if let Ok(f) = cleaned.parse::<f64>()
        && let Some(num) = Number::from_f64(f)
    {
        return Ok(Value::Number(num));
    }
    Err(TomlError {
        line,
        message: format!("invalid TOML scalar '{token}'"),
    })
}

fn ensure_table_slot(
    root: &mut Map<String, Value>,
    path: &[String],
    line: usize,
) -> Result<(), TomlError> {
    let mut cur = root;
    for (idx, seg) in path.iter().enumerate() {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        match entry {
            Value::Object(map) => cur = map,
            Value::Array(arr) if idx + 1 < path.len() => {
                let Some(Value::Object(map)) = arr.last_mut() else {
                    return Err(TomlError {
                        line,
                        message: format!("cannot traverse non-table array '{seg}'"),
                    });
                };
                cur = map;
            }
            _ => {
                return Err(TomlError {
                    line,
                    message: format!("path segment '{seg}' conflicts with non-table value"),
                });
            }
        }
    }
    Ok(())
}

fn ensure_array_table_slot(
    root: &mut Map<String, Value>,
    path: &[String],
    line: usize,
) -> Result<(), TomlError> {
    let mut cur = root;
    for seg in &path[..path.len() - 1] {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        match entry {
            Value::Object(map) => cur = map,
            Value::Array(arr) => {
                let Some(Value::Object(map)) = arr.last_mut() else {
                    return Err(TomlError {
                        line,
                        message: format!("cannot traverse array '{seg}'"),
                    });
                };
                cur = map;
            }
            _ => {
                return Err(TomlError {
                    line,
                    message: format!("path segment '{seg}' is not a table"),
                });
            }
        }
    }
    let leaf = path.last().unwrap();
    let entry = cur
        .entry(leaf.clone())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Value::Array(arr) = entry else {
        return Err(TomlError {
            line,
            message: format!("'{leaf}' was already defined as non-array"),
        });
    };
    arr.push(Value::Object(Map::new()));
    Ok(())
}

fn resolve_target_mut<'a>(
    root: &'a mut Map<String, Value>,
    target: &TargetPath,
    line: usize,
) -> Result<&'a mut Map<String, Value>, TomlError> {
    match target {
        TargetPath::Root => Ok(root),
        TargetPath::Table(path) => {
            let mut cur = root;
            for (idx, seg) in path.iter().enumerate() {
                match cur.get_mut(seg) {
                    Some(Value::Object(map)) => cur = map,
                    Some(Value::Array(arr)) if idx + 1 < path.len() => {
                        let Some(Value::Object(map)) = arr.last_mut() else {
                            return Err(TomlError {
                                line,
                                message: format!("array table '{seg}' is empty"),
                            });
                        };
                        cur = map;
                    }
                    _ => {
                        return Err(TomlError {
                            line,
                            message: format!("table '{seg}' not found"),
                        });
                    }
                }
            }
            Ok(cur)
        }
        TargetPath::ArrayTable(path) => {
            let mut cur = root;
            for seg in &path[..path.len() - 1] {
                match cur.get_mut(seg) {
                    Some(Value::Object(map)) => cur = map,
                    Some(Value::Array(arr)) => {
                        let Some(Value::Object(map)) = arr.last_mut() else {
                            return Err(TomlError {
                                line,
                                message: format!("array table '{seg}' is empty"),
                            });
                        };
                        cur = map;
                    }
                    _ => {
                        return Err(TomlError {
                            line,
                            message: format!("parent table '{seg}' not found"),
                        });
                    }
                }
            }
            let leaf = path.last().unwrap();
            let Some(Value::Array(arr)) = cur.get_mut(leaf) else {
                return Err(TomlError {
                    line,
                    message: format!("array table '{leaf}' missing"),
                });
            };
            let Some(Value::Object(map)) = arr.last_mut() else {
                return Err(TomlError {
                    line,
                    message: format!("array table '{leaf}' has no active element"),
                });
            };
            Ok(map)
        }
    }
}

fn insert_nested_key(
    map: &mut Map<String, Value>,
    path: &[String],
    value: Value,
    line: usize,
) -> Result<(), TomlError> {
    let mut cur = map;
    for seg in &path[..path.len() - 1] {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(next) = entry else {
            return Err(TomlError {
                line,
                message: format!("key '{seg}' conflicts with non-table value"),
            });
        };
        cur = next;
    }
    let leaf = path.last().unwrap();
    if cur.contains_key(leaf) {
        return Err(TomlError {
            line,
            message: format!("duplicate key '{leaf}'"),
        });
    }
    cur.insert(leaf.clone(), value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_tables_arrays_multiline_strings_and_comments() {
        let doc = r#"
# Top comment
id = "case-1"
count = 42
ratio = 0.75
enabled = true
tags = [
  "alpha", # inline comment
  'beta',
]

[meta]
prompt = """
line 1
line "2"
"""
meta_inline = { a = 1, b = "two" }

[[steps]]
kind = "text"
body = "hello"

[[steps]]
kind = "bash"
cmd = '''echo 'hi' && true'''
"#;
        let v = parse_toml(doc).expect("valid toml");
        assert_eq!(v["id"], json!("case-1"));
        assert_eq!(v["count"], json!(42));
        assert_eq!(v["ratio"], json!(0.75));
        assert_eq!(v["enabled"], json!(true));
        assert_eq!(v["tags"], json!(["alpha", "beta"]));
        assert_eq!(v["meta"]["prompt"], json!("line 1\nline \"2\"\n"));
        assert_eq!(v["meta"]["meta_inline"]["b"], json!("two"));
        assert_eq!(v["steps"].as_array().unwrap().len(), 2);
        assert_eq!(v["steps"][1]["cmd"], json!("echo 'hi' && true"));
    }

    #[test]
    fn rejects_duplicate_keys_and_unterminated_strings() {
        assert!(parse_toml("a = 1\na = 2\n").is_err());
        assert!(parse_toml("a = \"unterminated\n").is_err());
        assert!(parse_toml("[unclosed\na = 1\n").is_err());
        // Non-ASCII invalid bare key must return Err cleanly without panicking on UTF-8 slice.
        assert!(parse_toml("é = \"boom\"\n").is_err());
    }
}
