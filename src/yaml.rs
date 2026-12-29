//! Tiny YAML subset parser: enough for mosdns config files.
//! Supports: nested maps, block sequences, scalars (plain/quoted), comments.

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    pub fn as_list(&self) -> Option<&Vec<Value>> {
        match self {
            Value::List(l) => Some(l),
            _ => None,
        }
    }
    pub fn as_map(&self) -> Option<&Vec<(String, Value)>> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Str(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_string_list(&self) -> Vec<String> {
        match self {
            Value::Null => vec![],
            Value::Str(s) => vec![s.clone()],
            Value::List(l) => l
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect(),
            _ => vec![],
        }
    }
}

struct Line {
    indent: usize,
    content: String,
    no: usize,
}

fn strip_comment(s: &str) -> String {
    let mut out = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_space = true;
    for ch in s.chars() {
        if in_double && escaped {
            out.push(ch);
            escaped = false;
            prev_space = false;
            continue;
        }
        match ch {
            '\\' if in_double => {
                escaped = true;
                out.push(ch);
            }
            '\'' if !in_double => {
                in_single = !in_single;
                out.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                out.push(ch);
            }
            '#' if !in_single && !in_double && prev_space => break,
            _ => {
                out.push(ch);
            }
        }
        prev_space = ch == ' ' || ch == '\t';
    }
    out
}

fn unescape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_flow_map(inner: &str) -> Option<Value> {
    let mut pairs: Vec<(String, Value)> = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut parts: Vec<&str> = Vec::new();
    for (i, ch) in inner.char_indices() {
        if in_double && escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '{' | '[' if !in_single && !in_double => depth += 1,
            '}' | ']' if !in_single && !in_double => depth = depth.saturating_sub(1),
            ',' if !in_single && !in_double && depth == 0 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    for part in parts {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let (k, v) = split_key(p)?;
        pairs.push((k, scalar(&v)));
    }
    Some(Value::Map(pairs))
}

fn parse_flow_list(inner: &str) -> Value {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for (i, ch) in inner.char_indices() {
        if in_double && escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '{' | '[' if !in_single && !in_double => depth += 1,
            '}' | ']' if !in_single && !in_double => depth = depth.saturating_sub(1),
            ',' if !in_single && !in_double && depth == 0 => {
                let p = inner[start..i].trim();
                if !p.is_empty() {
                    out.push(scalar(p));
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        out.push(scalar(tail));
    }
    Value::List(out)
}

fn scalar(s: &str) -> Value {
    let t = s.trim();
    if t.is_empty() {
        return Value::Null;
    }
    if t.starts_with('{') && t.ends_with('}') && t.len() >= 2 {
        if let Some(m) = parse_flow_map(&t[1..t.len() - 1]) {
            return m;
        }
    }
    if t.starts_with('[') && t.ends_with(']') && t.len() >= 2 {
        return parse_flow_list(&t[1..t.len() - 1]);
    }
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        return Value::Str(unescape_double_quoted(&t[1..t.len() - 1]));
    }
    if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        return Value::Str(t[1..t.len() - 1].to_string());
    }
    if t == "true" {
        return Value::Bool(true);
    }
    if t == "false" {
        return Value::Bool(false);
    }
    if t == "~" || t == "null" {
        return Value::Null;
    }
    if let Ok(i) = t.parse::<i64>() {
        return Value::Int(i);
    }
    Value::Str(t.to_string())
}

/// Split "key: value" -> (key, value). Returns None if the line is not a mapping entry.
fn split_key(s: &str) -> Option<(String, String)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_double && escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let rest = &s[i + 1..];
                if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                    let raw_key = s[..i].trim();
                    let key = if raw_key.starts_with('"')
                        && raw_key.ends_with('"')
                        && raw_key.len() >= 2
                    {
                        unescape_double_quoted(&raw_key[1..raw_key.len() - 1])
                    } else if raw_key.starts_with('\'')
                        && raw_key.ends_with('\'')
                        && raw_key.len() >= 2
                    {
                        raw_key[1..raw_key.len() - 1].to_string()
                    } else {
                        raw_key.to_string()
                    };
                    if key.is_empty() {
                        return None;
                    }
                    return Some((key, rest.trim().to_string()));
                }
            }
            _ => {}
        }
    }
    None
}

pub fn parse(text: &str) -> Result<Value, String> {
    let mut lines: Vec<Line> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let s = strip_comment(raw);
        let t = s.trim_end();
        if t.trim().is_empty() {
            continue;
        }
        let indent = t.len() - t.trim_start().len();
        lines.push(Line {
            indent,
            content: t.trim_start().to_string(),
            no: i + 1,
        });
    }
    if lines.is_empty() {
        return Ok(Value::Null);
    }
    let mut idx = 0usize;
    let v = parse_block(&lines, &mut idx, lines[0].indent)?;
    if idx < lines.len() {
        return Err(format!(
            "line {}: unexpected indentation: {}",
            lines[idx].no, lines[idx].content
        ));
    }
    Ok(v)
}

fn is_list_item(s: &str) -> bool {
    s == "-" || s.starts_with("- ")
}

fn parse_block(lines: &[Line], idx: &mut usize, indent: usize) -> Result<Value, String> {
    if *idx >= lines.len() {
        return Ok(Value::Null);
    }
    if is_list_item(&lines[*idx].content) {
        parse_list(lines, idx, indent)
    } else {
        parse_map(lines, idx, indent)
    }
}

fn parse_list(lines: &[Line], idx: &mut usize, indent: usize) -> Result<Value, String> {
    let mut out = Vec::new();
    while *idx < lines.len() && lines[*idx].indent == indent && is_list_item(&lines[*idx].content) {
        let content = lines[*idx].content[1..].trim().to_string();
        *idx += 1;
        if content.is_empty() {
            // nested block belonging to this item
            if *idx < lines.len() && lines[*idx].indent > indent {
                let child_indent = lines[*idx].indent;
                out.push(parse_block(lines, idx, child_indent)?);
            } else {
                out.push(Value::Null);
            }
            continue;
        }
        if let Some((k, rest)) = split_key(&content) {
            // inline start of a mapping item; continuation keys are indented deeper
            let mut pairs: Vec<(String, Value)> = Vec::new();
            let val = if rest.is_empty() {
                if *idx < lines.len() && lines[*idx].indent > indent {
                    let child_indent = lines[*idx].indent;
                    parse_block(lines, idx, child_indent)?
                } else {
                    Value::Null
                }
            } else {
                scalar(&rest)
            };
            pairs.push((k, val));

            let cont_indent = if *idx < lines.len()
                && lines[*idx].indent > indent
                && !is_list_item(&lines[*idx].content)
            {
                Some(lines[*idx].indent)
            } else {
                None
            };
            if let Some(ci) = cont_indent {
                let more = parse_map(lines, idx, ci)?;
                if let Value::Map(m) = more {
                    pairs.extend(m);
                }
            }
            out.push(Value::Map(pairs));
        } else {
            out.push(scalar(&content));
        }
    }
    Ok(Value::List(out))
}

fn parse_map(lines: &[Line], idx: &mut usize, indent: usize) -> Result<Value, String> {
    let mut out: Vec<(String, Value)> = Vec::new();
    while *idx < lines.len() && lines[*idx].indent == indent && !is_list_item(&lines[*idx].content)
    {
        let line = &lines[*idx];
        let (k, rest) = match split_key(&line.content) {
            Some(kv) => kv,
            None => {
                return Err(format!(
                    "line {}: cannot parse as mapping entry: {}",
                    line.no, line.content
                ))
            }
        };
        *idx += 1;
        let val = if rest.is_empty() {
            if *idx < lines.len() && lines[*idx].indent > indent {
                let child_indent = lines[*idx].indent;
                parse_block(lines, idx, child_indent)?
            } else {
                Value::Null
            }
        } else {
            scalar(&rest)
        };
        out.push((k, val));
    }
    Ok(Value::Map(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        let s = r#"
log:
  level: info
  file: "/var/log/mosdns.log"

plugins:
  - tag: cache
    type: cache
    args:
      size: 10240
      lazy_cache_ttl: 86400
  - tag: seq
    type: sequence
    args:
      - exec: $hosts
      - matches: qtype 12 65
        exec: reject 0
"#;
        let v = parse(s).unwrap();
        let plugins = v.get("plugins").unwrap().as_list().unwrap();
        assert_eq!(plugins.len(), 2);
        assert_eq!(plugins[0].get("tag").unwrap().as_str().unwrap(), "cache");
        let seq = plugins[1].get("args").unwrap().as_list().unwrap();
        assert_eq!(seq.len(), 2);
        assert_eq!(seq[1].get("matches").unwrap().as_str().unwrap(), "qtype 12 65");
    }

    #[test]
    fn flow_map_and_escaped_quotes() {
        let s = r#"
plugins:
  - tag: srv
    type: udp_server
    args: { entry: main, listen: "192.168.21.1:53" }
  - tag: note
    type: hosts
    args:
      text: "a\"b\\c # not comment"
"#;
        let v = parse(s).unwrap();
        let plugins = v.get("plugins").unwrap().as_list().unwrap();
        let args = plugins[0].get("args").unwrap();
        assert_eq!(args.get("entry").unwrap().as_str().unwrap(), "main");
        assert_eq!(args.get("listen").unwrap().as_str().unwrap(), "192.168.21.1:53");
        let text = plugins[1].get("args").unwrap().get("text").unwrap().as_str().unwrap();
        assert_eq!(text, "a\"b\\c # not comment");
    }

    #[test]
    fn unexpected_indentation_errors() {
        let s = "log:\n  level: info\n    bad: 1\n";
        assert!(parse(s).is_err());
    }

    #[test]
    fn escaped_double_quoted_key_and_flow_list() {
        let s = "\"a\\\"b: c\": [1, \"x,y\", true]\n";
        let v = parse(s).unwrap();
        let list = v.get("a\"b: c").unwrap().as_list().unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].as_int(), Some(1));
        assert_eq!(list[1].as_str(), Some("x,y"));
        assert_eq!(list[2].as_bool(), Some(true));
    }
}
