//! Repository policy checks for the Cargo manifest, Rust sources, and dashboard.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use oxc_allocator::Allocator;
use oxc_parser::{Parser, config::TokensParserConfig};
use oxc_span::SourceType;
use regex::Regex;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid policy regex")
}

fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(repo_path(relative))
        .unwrap_or_else(|e| panic!("{relative} must be readable: {e}"))
}

fn files_under(directory: &str, recursive: bool) -> Vec<PathBuf> {
    fn visit(directory: &Path, recursive: bool, files: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).expect("read policy directory") {
            let entry = entry.expect("read directory entry");
            let kind = entry.file_type().expect("read directory entry type");
            if kind.is_dir() && recursive {
                visit(&entry.path(), true, files);
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
    }

    let root = repo_path("");
    let mut files = Vec::new();
    visit(&root.join(directory), recursive, &mut files);
    for file in &mut files {
        *file = file
            .strip_prefix(&root)
            .expect("repository file")
            .to_owned();
    }
    files.sort();
    files
}

fn rust_files(directory: &str) -> impl Iterator<Item = PathBuf> {
    files_under(directory, true)
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
}

// Cargo validates the document before running this test. Read the policy keys
// from TOML tokens so comments, quoted keys, and multiline arrays are handled.
fn manifest_tokens(source: &str) -> Vec<&str> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r#"(?s)"""(?:\\.|.)*?""""{0,2}|'''.*?'''\x27{0,2}"#,
            r#"|"(?:\\.|[^"\\])*"|'[^']*'|\#[^\n]*|\n|[^\s\[\]{}.,="'#]+|[\[\]{}.,=]"#
        ))
    });
    TOKEN
        .find_iter(source)
        .map(|token| token.as_str())
        .filter(|token| !token.starts_with('#'))
        .collect()
}

fn toml_text(token: &str) -> String {
    if token.starts_with('"') {
        serde_json::from_str(token).unwrap_or_else(|_| token.to_owned())
    } else {
        token.trim_matches('\'').to_owned()
    }
}

fn value_end(tokens: &[&str], separators: &[&str]) -> usize {
    let mut depth = 0;
    for (index, token) in tokens.iter().enumerate() {
        if depth == 0 && separators.contains(token) {
            return index;
        }
        match *token {
            "[" | "{" | "(" => depth += 1,
            "]" | "}" | ")" => depth -= 1,
            token if token.starts_with('`') && token.ends_with("${") => depth += 1,
            token if token.starts_with('}') && token.ends_with('`') => depth -= 1,
            _ => (),
        }
    }
    tokens.len()
}

fn toml_path(tokens: &[&str]) -> impl Iterator<Item = String> {
    tokens
        .iter()
        .filter(|token| **token != ".")
        .map(|token| toml_text(token))
}

fn manifest_values<'a>(tokens: &'a [&'a str]) -> BTreeMap<Vec<String>, &'a [&'a str]> {
    fn insert_values<'a>(
        mut tokens: &'a [&'a str],
        prefix: &[String],
        separators: &[&str],
        values: &mut BTreeMap<Vec<String>, &'a [&'a str]>,
    ) {
        let mut prefix = prefix.to_vec();
        while let Some((first, rest)) = tokens.split_first() {
            if separators.contains(first) || *first == "\n" {
                tokens = rest;
            } else if *first == "[" {
                let end = rest
                    .iter()
                    .position(|token| *token == "\n")
                    .unwrap_or(rest.len());
                let header = &rest[..end];
                prefix = if header.first() == Some(&"[") {
                    // An array of tables cannot declare a manifest policy key.
                    vec!["[[".to_owned()]
                } else {
                    toml_path(&header[..header.len() - 1]).collect()
                };
                tokens = &rest[end..];
            } else {
                let equals = tokens
                    .iter()
                    .position(|token| *token == "=")
                    .expect("TOML assignment");
                let key: Vec<_> = prefix
                    .iter()
                    .cloned()
                    .chain(toml_path(&tokens[..equals]))
                    .collect();
                let tail = &tokens[equals + 1..];
                let end = value_end(tail, separators);
                let value = &tail[..end];
                values.insert(key.clone(), value);
                if let ["{", fields @ .., "}"] = value {
                    insert_values(fields, &key, &[","], values);
                }
                tokens = &tail[end..];
            }
        }
    }

    let mut values = BTreeMap::new();
    insert_values(tokens, &[], &["\n"], &mut values);
    values
}

fn manifest_policy(source: &str) -> Vec<String> {
    let tokens = manifest_tokens(source);
    let values = manifest_values(&tokens);
    let get = |path: &[&str]| {
        values
            .get(&path.iter().map(ToString::to_string).collect::<Vec<_>>())
            .copied()
    };
    let level = |value: Option<&[&str]>| match value {
        Some([token]) => toml_text(token),
        _ => String::new(),
    };
    let lint_level = |lint| {
        level(get(&["lints", "clippy", lint, "level"]).or_else(|| get(&["lints", "clippy", lint])))
    };
    let mut violations = Vec::new();
    if level(get(&["package", "edition"])) != "2024" {
        violations.push("package.edition must be 2024".to_owned());
    }
    if get(&["package", "rust-version"]).is_some() {
        violations.push("package.rust-version must be absent".to_owned());
    }
    if level(
        get(&["lints", "rust", "unsafe_code", "level"])
            .or_else(|| get(&["lints", "rust", "unsafe_code"])),
    ) != "forbid"
    {
        violations.push("lints.rust.unsafe_code must be forbid".to_owned());
    }
    for lint in ["all", "pedantic"] {
        if lint_level(lint) != "warn" {
            violations.push(format!("lints.clippy.{lint} must be warn"));
        }
    }
    for key in values.keys() {
        if let [lints, clippy, lint] | [lints, clippy, lint, _] = key.as_slice()
            && lints == "lints"
            && clippy == "clippy"
            && (key.len() == 3 || get(&["lints", "clippy", lint]).is_none())
            && lint_level(lint) == "allow"
        {
            violations.push(format!("lints.clippy.{lint} must not be allow"));
        }
    }
    for dependency in ["sea-orm", "sea-schema"] {
        let features = get(&["dependencies", dependency, "features"]).unwrap_or_default();
        if level(get(&["dependencies", dependency, "default-features"])) != "false" {
            violations.push(format!("{dependency} must disable default features"));
        }
        for feature in ["sqlx-mysql", "sqlx-postgres", "sqlx-sqlite"] {
            if !features.iter().any(|token| toml_text(token) == feature) {
                violations.push(format!("{dependency} is missing {feature}"));
            }
        }
    }
    for forbidden in ["chrono", "chrono-tz", "sea-orm-migration"] {
        if values.iter().any(|(path, value)| {
            path.windows(2).any(|pair| {
                matches!(
                    pair[0].as_str(),
                    "dependencies" | "dev-dependencies" | "build-dependencies"
                ) && pair[1] == forbidden
            }) || (path.last().is_some_and(|key| key == "package")
                && level(Some(value)) == forbidden)
        }) {
            violations.push(format!("forbidden dependency {forbidden}"));
        }
    }
    if tokens.iter().any(|token| {
        matches!(
            toml_text(token).as_str(),
            "local-offset" | "time/local-offset" | "time?/local-offset"
        )
    }) {
        violations.push("time must omit local-offset".to_owned());
    }
    violations
}

#[test]
fn cargo_manifest_enforces_ecosystem_policy() {
    let violations = manifest_policy(&read("Cargo.toml"));
    assert_eq!(
        violations,
        Vec::<String>::new(),
        "{}",
        violations.join("\n")
    );
}

#[test]
fn manifest_policy_rejects_drift() {
    let manifest = r#"
        [package]
        edition = '2024' # A comment is not a key.
        [lints.rust]
        unsafe_code = "forbid"
        [lints.clippy]
        all = { priority = -2, level = 'warn' }
        pedantic = "warn"
        [dependencies.sea-orm]
        default-features = false
        features = ["sqlx-sqlite", # Keep database support in sync.
            "sqlx-postgres", "sqlx-mysql"]
        [dependencies]
        sea-schema = { default-features = false, features = ['sqlx-postgres', 'sqlx-sqlite', 'sqlx-mysql'] }
        time = { features = ["serde"] }
    "#;
    assert_eq!(manifest_policy(manifest), Vec::<String>::new());
    for (before, after, diagnostic) in [
        ("'2024'", "'2021'", "package.edition"),
        (
            "'2024'",
            "'2024'\nrust-version = '1.95'",
            "package.rust-version",
        ),
        ("forbid", "warn", "unsafe_code"),
        ("level = 'warn'", "level = 'allow'", "clippy.all"),
        (
            "pedantic = \"warn\"",
            "pedantic = \"deny\"",
            "clippy.pedantic",
        ),
        (
            "pedantic = \"warn\"",
            "pedantic = \"warn\"\nneedless_pass_by_value.level = 'allow'",
            "clippy.needless_pass_by_value",
        ),
        ("'sqlx-sqlite'", "'with-uuid'", "missing sqlx-sqlite"),
        (
            "default-features = false",
            "default-features = true",
            "disable default features",
        ),
        ("time = ", "chrono = ", "forbidden dependency chrono"),
        (
            "time = ",
            "t = { package = 'sea-orm-migration' }\ntime = ",
            "forbidden dependency sea-orm-migration",
        ),
        (
            r#""serde""#,
            r#""serde", "local-offset""#,
            "time must omit local-offset",
        ),
    ] {
        let violations = manifest_policy(&manifest.replace(before, after));
        assert!(
            violations.iter().any(|error| error.contains(diagnostic)),
            "{violations:?}"
        );
    }
}

struct RustSource<'a> {
    code: String,
    strings: Vec<(Range<usize>, &'a str)>,
}

fn quoted_end(bytes: &[u8], quote: u8) -> usize {
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            byte if byte == quote => return index + 1,
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    bytes.len()
}

fn block_comment_end(bytes: &[u8]) -> usize {
    let mut depth = 1;
    let mut index = 2;
    while depth > 0 && index + 1 < bytes.len() {
        match &bytes[index..index + 2] {
            b"/*" => {
                depth += 1;
                index += 2;
            }
            b"*/" => {
                depth -= 1;
                index += 2;
            }
            _ => index += 1,
        }
    }
    if depth == 0 { index } else { bytes.len() }
}

fn rust_source(source: &str) -> RustSource<'_> {
    static RAW_OPENING: LazyLock<Regex> = LazyLock::new(|| regex(r#"^(?:br|cr|r)(#*)""#));
    static CHARACTER: LazyLock<Regex> =
        LazyLock::new(|| regex(r"^'(?:[^'\\\r\n]|\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|.))'"));
    let bytes = source.as_bytes();
    let mut code = bytes.to_vec();
    let mut strings = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let tail = &bytes[index..];
        let mut content = None;
        let length = match tail {
            [b'/', b'/', ..] => tail
                .iter()
                .position(|byte| *byte == b'\n')
                .unwrap_or(tail.len()),
            [b'/', b'*', ..] => block_comment_end(tail),
            [b'"', ..] => {
                let end = quoted_end(tail, b'"');
                content = Some(1..end.saturating_sub(1).max(1));
                end
            }
            [b'\'', ..] => CHARACTER.find(&source[index..]).map_or(0, |m| m.end()),
            [b'r' | b'b' | b'c', ..]
                if index == 0
                    || !matches!(bytes[index - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | 128..=255) =>
            {
                RAW_OPENING.captures(&source[index..]).map_or(0, |opening| {
                    let start = opening.get(0).expect("raw opening").end();
                    let delimiter = format!("\"{}", &opening[1]);
                    let end = source[index + start..]
                        .find(&delimiter)
                        .map_or(tail.len(), |offset| start + offset);
                    content = Some(start..end);
                    (end + delimiter.len()).min(tail.len())
                })
            }
            _ => 0,
        };
        if length == 0 {
            index += 1;
            continue;
        }
        let span = index..index + length;
        if let Some(content) = content {
            strings.push((
                span.clone(),
                &source[index + content.start..index + content.end],
            ));
        }
        for byte in &mut code[span] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        if tail[0] == b'\'' {
            // Keep a placeholder for a character token while hiding its contents.
            code[index] = b'_';
        }
        index += length;
    }
    RustSource {
        code: String::from_utf8(code).expect("source masking preserves UTF-8"),
        strings,
    }
}

fn closing_delimiter(code: &str, open: usize, opening: u8, closing: u8) -> Option<usize> {
    let mut depth = 0;
    for (index, byte) in code.bytes().enumerate().skip(open) {
        if byte == opening {
            depth += 1;
        }
        if byte == closing {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn test_module_offset(rust: &RustSource<'_>) -> Result<Option<usize>, &'static str> {
    static CFG_TEST: LazyLock<Regex> =
        LazyLock::new(|| regex(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]"));
    static MODULE: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*mod\s+tests\s*\{"));
    let code = &rust.code;
    let mut depth = 0;
    let mut previous = 0;
    for cfg in CFG_TEST.find_iter(code) {
        for byte in code[previous..cfg.start()].bytes() {
            match byte {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => (),
            }
        }
        previous = cfg.end();
        if depth != 0 {
            continue;
        }
        let module = MODULE
            .find(&code[cfg.end()..])
            .ok_or("top-level cfg(test) must precede mod tests")?;
        let close = closing_delimiter(code, cfg.end() + module.end() - 1, b'{', b'}')
            .ok_or("mod tests has no closing brace")?;
        if !code[close + 1..].trim().is_empty()
            || rust.strings.iter().any(|(span, _)| span.start > close)
        {
            return Err("only comments and whitespace may follow mod tests");
        }
        return Ok(Some(cfg.start()));
    }
    Ok(None)
}

#[test]
fn every_source_file_places_its_test_module_last() {
    for path in rust_files("src") {
        let source = read(path.to_str().expect("UTF-8 path"));
        if let Err(error) = test_module_offset(&rust_source(&source)) {
            panic!("{}: {error}", path.display());
        }
    }
}

#[test]
fn test_module_check_rejects_misplaced_tests() {
    for source in [
        "#[cfg(test)] fn test_helper() {}",
        "#[cfg(test)] mod tests { fn f() {} } fn production() {}",
        "#[cfg(test)] mod tests { fn missing_closing_brace() {}",
        "#[cfg(test)] mod tests {} \"trailing literal\"",
        "#[cfg(test)] mod tests {} 'x'",
    ] {
        assert!(
            test_module_offset(&rust_source(source)).is_err(),
            "{source}"
        );
    }
    let source = r##"fn production() {} #[cfg(test)] mod tests { const TEXT: &str = r#"}"#; /* { /* } */ { */ } // }"##;
    assert_eq!(
        test_module_offset(&rust_source(source)),
        Ok(source.find("#[cfg(test)]"))
    );
}

fn entity_model_with_bool_fields(code: &str, attributes: &str) -> bool {
    static DERIVE: LazyLock<Regex> =
        LazyLock::new(|| regex(r"#\s*\[\s*derive\s*\([^)]*\bDeriveEntityModel\s*[,)]"));
    static MODEL: LazyLock<Regex> =
        LazyLock::new(|| regex(r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+Model\s*\{"));
    static BOOL_FIELD: LazyLock<Regex> = LazyLock::new(|| regex(r"\b\w+\s*:\s*bool\s*(?:,|$)"));
    if !DERIVE.is_match(attributes) {
        return false;
    }
    let Some(model) = MODEL.find(code) else {
        return false;
    };
    let Some(end) = closing_delimiter(code, model.end() - 1, b'{', b'}') else {
        return false;
    };
    BOOL_FIELD.find_iter(&code[model.end()..end]).count() >= 4
}

fn clippy_attribute_violations(rust: &RustSource<'_>) -> Vec<usize> {
    static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| regex(r"#\s*(!\s*)?\["));
    static LINT: LazyLock<Regex> =
        LazyLock::new(|| regex(concat!(r"\b(", "allow", "|", "expect", r")\s*\(([^)]*)\)")));
    static CLIPPY: LazyLock<Regex> = LazyLock::new(|| regex(concat!(r"\bclippy", r"\s*::")));
    static EXPECTED: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"^\s*clippy",
            r"\s*::\s*struct_excessive_bools\s*,\s*reason\s*(=)\s*,?\s*$"
        ))
    });
    let code = &rust.code;
    let attributes: Vec<_> = ATTRIBUTE
        .captures_iter(code)
        .filter_map(|capture| {
            let header = capture.get(0)?;
            let end = closing_delimiter(code, header.end() - 1, b'[', b']')?;
            Some((
                header.start()..end + 1,
                header.end()..end,
                capture.get(1).is_some(),
            ))
        })
        .collect();
    let mut violations = Vec::new();
    for (index, (span, body, inner)) in attributes.iter().enumerate() {
        let contents = &code[body.clone()];
        let Some(lint) = LINT
            .captures_iter(contents)
            .find(|lint| CLIPPY.is_match(&lint[2]))
        else {
            continue;
        };
        let direct = contents.trim() == &lint[0];
        if !direct && !contents.trim_start().starts_with("cfg_attr") {
            continue;
        }
        let mut start = span.start;
        let mut end = span.end;
        for (previous, _, _) in attributes[..index].iter().rev() {
            if previous.end > start || !code[previous.end..start].trim().is_empty() {
                break;
            }
            start = previous.start;
        }
        for (following, _, _) in &attributes[index + 1..] {
            if following.start < end || !code[end..following.start].trim().is_empty() {
                break;
            }
            end = following.end;
        }
        let arguments = lint.get(2).expect("lint arguments");
        let valid_reason = EXPECTED
            .captures(arguments.as_str())
            .is_some_and(|expected| {
                let equals = expected.get(1).expect("reason assignment").end();
                let reason_start = body.start + arguments.start() + equals;
                let reason_end = body.start + arguments.end();
                let mut reasons = rust
                    .strings
                    .iter()
                    .filter(|(span, _)| span.start >= reason_start && span.end <= reason_end);
                reasons
                    .next()
                    .is_some_and(|(_, text)| !text.trim().is_empty())
                    && reasons.next().is_none()
            });
        if *inner
            || !direct
            || &lint[1] != "expect"
            || !valid_reason
            || !entity_model_with_bool_fields(&code[end..], &code[start..end])
        {
            violations.push(span.start);
        }
    }
    violations
}

#[test]
fn rust_sources_do_not_suppress_clippy_lints() {
    for path in rust_files("src").chain(rust_files("tests")) {
        let source = read(path.to_str().expect("UTF-8 path"));
        let violations = clippy_attribute_violations(&rust_source(&source));
        assert_eq!(
            violations,
            Vec::<usize>::new(),
            "{}: forbidden Clippy attributes at byte offsets {violations:?}",
            path.display()
        );
    }
}

#[test]
fn clippy_policy_rejects_suppressions_outside_the_entity_exception() {
    let permitted = concat!(
        "#[derive(Debug, DeriveEntityModel)]\n",
        "#[",
        "expect(clippy::",
        "struct_excessive_bools, reason = \"matches schema\")]\n",
        "pub struct Model { a: bool, b: bool, c: bool, d: bool }",
    );
    assert_eq!(
        clippy_attribute_violations(&rust_source(permitted)),
        Vec::<usize>::new()
    );
    for source in [
        concat!("#[", "allow(clippy::", "all)] fn f() {}").to_owned(),
        concat!("#![", "allow(clippy::", "all)]").to_owned(),
        concat!("#![", "expect(clippy::", "all)]").to_owned(),
        concat!("#[cfg_attr(test, ", "allow(clippy::", "all))] fn f() {}").to_owned(),
        concat!("#[", "expect(clippy::", "all, reason = \"no\")] fn f() {}").to_owned(),
        permitted.replace("struct Model", "struct Other"),
        permitted.replace("DeriveEntityModel", "Clone"),
        permitted.replace("d: bool", "d: u8"),
        permitted.replace(", reason = \"matches schema\"", ""),
    ] {
        assert_ne!(
            clippy_attribute_violations(&rust_source(&source)),
            Vec::<usize>::new(),
            "{source}"
        );
    }
}

fn production_code_violations(code: &str) -> Vec<&str> {
    static FORBIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"\.\s*(?:unwrap|expect)\s*\(",
            r"|\b(?:panic|todo|unimplemented|dbg)\s*!\s*[(\[{]",
            r"|\bunsafe",
            r"\s*(?:\{|\b(?:fn|impl)\b)",
        ))
    });
    FORBIDDEN.find_iter(code).map(|m| m.as_str()).collect()
}

#[test]
fn rust_production_code_is_panic_free_and_safe() {
    for path in rust_files("src") {
        let source = read(path.to_str().expect("UTF-8 path"));
        let rust = rust_source(&source);
        let end = test_module_offset(&rust)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
            .unwrap_or(rust.code.len());
        let violations = production_code_violations(&rust.code[..end]);
        assert_eq!(
            violations,
            Vec::<&str>::new(),
            "{}: forbidden Rust constructs {violations:?}",
            path.display()
        );
    }
}

#[test]
fn production_check_rejects_panics_and_unsafe_code() {
    for source in [
        concat!("value.", "unwrap /* comment */ ()"),
        concat!("value.", "expect(\"message\")"),
        concat!("panic", "!(\"message\")"),
        concat!("todo", "!()"),
        concat!("unimplemented", "!()"),
        concat!("dbg", "!(value)"),
        concat!("unsafe", " { operation(); }"),
        concat!("unsafe", " fn f() {}"),
        concat!("unsafe", " impl Trait for Type {}"),
    ] {
        assert_eq!(
            production_code_violations(&rust_source(source).code).len(),
            1,
            "{source}"
        );
    }
    let ignored = concat!(
        "// value.",
        "unwrap()\n",
        "/* outer /* ",
        "panic!() */ ",
        "todo!() */\n",
        "let cooked = \"\\\"value.",
        "expect()\";\n",
        "let raw = r##\"unsafe",
        " { } \"#\"##;\n",
        "let character = '\"'; let label = 'x';",
    );
    assert_eq!(
        production_code_violations(&rust_source(ignored).code),
        Vec::<&str>::new()
    );
}

const RAW_SQL_MARKERS: &str = concat!(
    r"\bStatement",
    r"\s*::\s*from_\w*\b",
    r"|\b(?:execute_raw|query_raw|query_one_raw|query_all_raw|execute_unprepared|from_raw_sql)\b",
    r"|\bExpr",
    r"\s*::\s*cust\w*\b",
);
const DML_SHAPES: &str = concat!(
    r"(?is)\b(?:INSERT",
    r"(?:\s|\\[nrt])+INTO\b|DELETE",
    r"(?:\s|\\[nrt])+FROM\b",
    r"|UPDATE",
    r"\b[^;]*?(?:\b|\\[nrt])SET\b|SELECT",
    r"\b[^;]*?(?:\b|\\[nrt])FROM\b)",
    r"|^\s*(?:SELECT(?:\s|\\[nrt])+\S|PRAGMA\s+\w+|",
    r"(?:CREATE|ALTER|DROP|TRUNCATE)\s+(?:TABLE|INDEX|VIEW)\b|",
    r"WITH\s+\w+\s+AS\s*\(|REPLACE\s+INTO\b)",
);
fn raw_sql_violations<'a>(rust: &'a RustSource<'_>, end: usize) -> Vec<&'a str> {
    static MARKER: LazyLock<Regex> = LazyLock::new(|| regex(RAW_SQL_MARKERS));
    static DML: LazyLock<Regex> = LazyLock::new(|| regex(DML_SHAPES));
    let code_matches = MARKER.find_iter(&rust.code[..end]);
    let string_matches = rust
        .strings
        .iter()
        .take_while(|(span, _)| span.start < end)
        .flat_map(|(_, text)| DML.find_iter(text));
    code_matches
        .chain(string_matches)
        .map(|m| m.as_str())
        .collect()
}

// Mask exactly the readiness call, including its literal argument, in its owning function.
fn without_readiness_probe(source: &str) -> String {
    let rust = rust_source(source);
    let function = "pub async fn check_ready(db: &DatabaseConnection) -> Result<(), DbErr> {";
    let start = rust.code.find(function).expect("check_ready function");
    let open = start + function.len() - 1;
    let end = closing_delimiter(&rust.code, open, b'{', b'}').expect("check_ready body");
    let call = r#"db.query_one_raw(Statement::from_string(backend, "SELECT 1".to_owned()))"#;
    let body = &source[open + 1..end];
    let calls: Vec<_> = body.match_indices(call).collect();
    assert_eq!(
        calls.len(),
        1,
        "check_ready must have a single SELECT 1 call"
    );
    let call_start = open + 1 + calls[0].0;
    let call_end = call_start + call.len();
    assert!(rust.strings.iter().any(|(span, text)| {
        span.start >= call_start && span.end <= call_end && *text == "SELECT 1"
    }));
    format!(
        "{}{}{}",
        &source[..call_start],
        " ".repeat(call.len()),
        &source[call_end..]
    )
}

#[test]
fn production_uses_typed_queries_outside_the_readiness_probe() {
    for path in rust_files("src") {
        let mut source = read(path.to_str().expect("UTF-8 path"));
        if path == Path::new("src/db.rs") {
            source = without_readiness_probe(&source);
        }
        let rust = rust_source(&source);
        let violations = raw_sql_violations(&rust, rust.code.len());
        assert_eq!(
            violations,
            Vec::<&str>::new(),
            "{}: raw SQL {violations:?}",
            path.display()
        );
    }
}

#[test]
fn raw_sql_check_rejects_raw_apis_and_dml_literals() {
    for source in [
        concat!("Statement::", "from_string(db, query)"),
        concat!("Statement::", "from_sql_and_values(db, query, values)"),
        concat!("db.execute_", "raw(statement)"),
        concat!("db.query_", "raw(statement)"),
        concat!("db.query_one_", "raw(statement)"),
        concat!("db.query_all_", "raw(statement)"),
        concat!("db.execute_", "unprepared(query)"),
        concat!("Entity::from_", "raw_sql(statement)"),
        concat!("Expr::", "cust_with_values(query, values)"),
        concat!("\"insert", " into records values (1)\""),
        concat!("\"UPDATE", " records\\nSET active = true\""),
        concat!("r#\"SELECT", " *\nFROM records\"#"),
        concat!("\"DELETE", " FROM records\""),
        concat!("\"SELECT", " 1\""),
        concat!("\"PRAGMA", " optimize\""),
    ] {
        let rust = rust_source(source);
        assert_eq!(raw_sql_violations(&rust, source.len()).len(), 1, "{source}");
    }
    let source = concat!(
        "// SELECT",
        " * FROM records\n\"Statement::",
        "from_string\""
    );
    assert_eq!(
        raw_sql_violations(&rust_source(source), source.len()),
        Vec::<&str>::new()
    );
}

fn syntax_errors(relative: &str, source: &str) -> Vec<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::cjs()).parse();
    parsed
        .diagnostics
        .iter()
        .map(|error| {
            let offset = (error
                .labels
                .first()
                .map_or(0, oxc_span::LabeledSpan::offset) as usize)
                .min(source.len());
            let prefix = &source.as_bytes()[..offset];
            let line = prefix.split(|byte| *byte == b'\n').count();
            let column = prefix
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(offset + 1, |newline| offset - newline);
            format!("{relative}:{line}:{column} {error}")
        })
        .collect()
}

#[test]
fn dashboard_assets_exist() {
    for path in ["static/app.js", "static/index.html", "static/style.css"] {
        assert!(repo_path(path).is_file(), "missing dashboard asset {path}");
    }
}

#[test]
fn app_js_parses_without_syntax_errors() {
    let errors = syntax_errors("static/app.js", &read("static/app.js"));
    assert_eq!(errors, Vec::<String>::new(), "{}", errors.join("\n"));
}

#[test]
fn the_syntax_check_rejects_broken_javascript() {
    let errors = syntax_errors("fixture.js", "const ok = true;\nconst broken = ;");
    assert!(
        errors
            .iter()
            .any(|error| error.starts_with("fixture.js:2:")),
        "{errors:?}"
    );
}

fn js_tokens(source: &str) -> Vec<&str> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs())
        .with_config(TokensParserConfig)
        .parse();
    parsed
        .tokens
        .iter()
        .map(|token| &source[token.start() as usize..token.end() as usize])
        .collect()
}

fn quoted_capture<'a>(captures: &regex::Captures<'a>) -> &'a str {
    captures
        .iter()
        .skip(1)
        .flatten()
        .next()
        .expect("quoted value")
        .as_str()
}

fn html_ids(source: &str) -> impl Iterator<Item = &str> {
    static ID: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?:^|[\s<])id\s*=\s*(?:"([^"]+)"|'([^']+)')"#));
    ID.captures_iter(source)
        .map(|captures| quoted_capture(&captures))
        .filter(|id| !id.contains("${"))
}

fn missing_dom_ids<'a>(html: &'a str, js: &'a str) -> BTreeSet<&'a str> {
    static ASSIGNED: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"\.id\s*=\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)"#));
    static LOOKUP: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"\b(?:el|getElementById)\s*\(\s*(?:"([^"]+)"|'([^']+)')\s*\)"#));
    let declared: BTreeSet<_> = html_ids(html)
        .chain(html_ids(js))
        .chain(
            ASSIGNED
                .captures_iter(js)
                .map(|captures| quoted_capture(&captures)),
        )
        .filter(|id| !id.contains("${"))
        .collect();
    LOOKUP
        .captures_iter(js)
        .map(|captures| quoted_capture(&captures))
        .filter(|id| !id.contains("${") && !declared.contains(id))
        .collect()
}

#[test]
fn every_get_element_by_id_target_is_declared_in_html_or_rendered_by_js() {
    let html = read("static/index.html");
    let js = read("static/app.js");
    let missing = missing_dom_ids(&html, &js);
    assert!(
        missing.is_empty(),
        "DOM lookups have no declared IDs: {missing:?}"
    );
}

#[test]
fn dom_id_check_rejects_missing_single_and_double_quoted_ids() {
    let js = r#"
        el('single-el'); el("double-el");
        document.getElementById('single-get'); document.getElementById("double-get");
        panel("no"); model('no'); el('${dynamic}');
        el('html'); el("rendered"); el('assigned');
        node.innerHTML = `<div id='rendered'></div>`; node.id = "assigned";
    "#;
    assert_eq!(
        missing_dom_ids(r#"<div id="html"></div>"#, js),
        BTreeSet::from(["single-el", "double-el", "single-get", "double-get"])
    );
}

fn missing_tab_panels(html: &str) -> BTreeSet<String> {
    static TAB: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?:^|\s)data-tab\s*=\s*(?:"([\w-]+)"|'([\w-]+)')"#));
    let ids: BTreeSet<_> = html_ids(html).collect();
    TAB.captures_iter(html)
        .map(|captures| format!("tab-{}", quoted_capture(&captures)))
        .filter(|panel| !ids.contains(panel.as_str()))
        .collect()
}

#[test]
fn every_tab_button_in_index_html_has_a_matching_panel() {
    let missing = missing_tab_panels(&read("static/index.html"));
    assert!(missing.is_empty(), "missing tab panels: {missing:?}");
}

#[test]
fn tab_pairing_rejects_a_missing_panel() {
    let html = r#"<button data-tab="keys"></button><button data-tab='rules'></button><div id='tab-rules'></div>"#;
    assert_eq!(
        missing_tab_panels(html),
        BTreeSet::from(["tab-keys".to_owned()])
    );
}

fn root_relative_fetches(source: &str) -> Vec<&str> {
    static FETCH: LazyLock<Regex> = LazyLock::new(|| regex(r#"\bfetch\s*\(\s*['"`]/"#));
    FETCH.find_iter(source).map(|call| call.as_str()).collect()
}

#[test]
fn every_fetch_goes_through_the_mount_prefix_aware_request_base() {
    let js = read("static/app.js");
    let violations = root_relative_fetches(&js);
    assert_eq!(
        violations,
        Vec::<&str>::new(),
        "root-relative fetch calls: {violations:?}"
    );
    let tokens = js_tokens(&js);
    let fetches: Vec<_> = tokens
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| *pair == ["fetch", "("])
        .collect();
    assert_ne!(
        fetches,
        Vec::new(),
        "app.js must issue requests through fetch"
    );
    for (index, _) in fetches {
        assert_eq!(
            tokens.get(index + 2..index + 7),
            Some(["this", ".", "requestBase", "+", "path"].as_slice()),
            "fetch must use this.requestBase + path"
        );
    }
    let mount_prefix = regex(
        r"(?s)\bfunction\s+detectMountPrefix\s*\(\s*\)\s*\{[^}]*\bwindow\s*\.\s*location\s*\.\s*pathname\b",
    );
    let request_base = regex(
        r"\bthis\s*\.\s*requestBase\s*=\s*(?:detectMountPrefix\s*\(\s*\)|window\s*\.\s*location\s*\.\s*pathname\b)",
    );
    assert!(
        request_base.is_match(&js) && mount_prefix.is_match(&js),
        "this.requestBase must derive from window.location.pathname"
    );
}

#[test]
fn subpath_check_rejects_root_relative_fetches_with_whitespace() {
    let js = "fetch ('/api/keys'); fetch\n(\n  \"/api/keys\"); fetch( `/api/keys`); fetch(this.requestBase + path);";
    assert_eq!(root_relative_fetches(js).len(), 3);
}

#[test]
fn the_signed_message_includes_the_signing_base() {
    let js = read("static/app.js");
    let template = regex::escape(r"`${method}\n${this.signingBase}${path}\n${timestamp}\n${body}`");
    let canonical = regex(&format!(r"\bconst\s+canonical\s*=\s*{template}"));
    let signs_canonical =
        regex(r"\bhmacSha256Hex\s*\(\s*this\s*\.\s*signingSecret\s*,\s*canonical\s*\)");
    assert!(
        canonical.is_match(&js) && signs_canonical.is_match(&js),
        "the CANONICAL_V1 message must be built over this.signingBase"
    );
}

const HTML_TAG_TAIL: &str = r#"(?:[^>"']|"[^"]*"|'[^']*')*>"#;

fn html_attributes(tag: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
        regex(r#"\s+([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?"#)
    });
    ATTRIBUTE.captures_iter(tag).map(|attr| {
        (
            attr.get(1).expect("attribute name").as_str(),
            attr.iter()
                .skip(2)
                .flatten()
                .next()
                .map(|value| value.as_str()),
        )
    })
}

#[test]
fn login_form_exposes_an_optional_api_base_override_field() {
    let html = read("static/index.html");
    let input = regex(&format!(r"(?i)<input\b{HTML_TAG_TAIL}"));
    let field = input
        .find_iter(&html)
        .find(|tag| {
            html_attributes(tag.as_str()).any(|(name, value)| {
                name.eq_ignore_ascii_case("id") && value == Some("login-api-base")
            })
        })
        .expect("index.html must have an #login-api-base input");
    assert!(
        html_attributes(field.as_str()).all(|(name, _)| !name.eq_ignore_ascii_case("required")),
        "#login-api-base must be optional"
    );
}

fn literal_text(token: &str) -> Option<&str> {
    let first = token.as_bytes().first()?;
    if matches!(first, b'\'' | b'"' | b'`') {
        Some(
            token[1..]
                .strip_suffix(char::from(*first))
                .unwrap_or(&token[1..]),
        )
    } else {
        None
    }
}

fn key_route(token: &str) -> bool {
    literal_text(token)
        .and_then(|path| path.strip_prefix("/api/keys"))
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(['/', '?']))
}

fn master_property(tokens: &[&str]) -> bool {
    tokens.iter().enumerate().any(|(index, token)| {
        let next = tokens.get(index + 1).copied();
        let previous = index.checked_sub(1).and_then(|i| tokens.get(i)).copied();
        let property = *token == "is_master" || literal_text(token) == Some("is_master");
        property
            && match (previous, next) {
                (Some("{" | ","), Some(":" | "," | "}")) | (Some("."), Some("=")) => true,
                (Some("["), Some("]")) => {
                    tokens.get(index + 2) == Some(&"=") || tokens.get(index + 2) == Some(&":")
                }
                _ => false,
            }
    })
}

fn payload_includes_master(tokens: &[&str], payload: &[&str], call: usize) -> bool {
    if master_property(payload)
        || payload
            .windows(2)
            .any(|pair| pair[0] == "..." && payload_includes_master(tokens, &pair[1..], call))
        || payload.windows(5).any(|pair| {
            pair[..4] == ["JSON", ".", "stringify", "("]
                && payload_includes_master(tokens, &pair[4..], call)
        })
    {
        return true;
    }
    let [name] = payload else {
        return false;
    };
    let Some((binding, _)) = tokens[..call]
        .windows(3)
        .enumerate()
        .rev()
        .find(|(index, window)| {
            matches!(window[0], "const" | "let" | "var")
                && window[1] == *name
                && window[2] == "="
                && value_end(&tokens[*index..call], &["}"]) == call - index
        })
    else {
        return false;
    };
    let initializer = &tokens[binding + 3..call];
    let end = value_end(initializer, &[";", ","]);
    let mutations = &initializer[end..];
    payload_includes_master(tokens, &initializer[..end], binding)
        || mutations.iter().enumerate().any(|(index, token)| {
            token == name
                && match &mutations[index + 1..] {
                    [".", "is_master", "=", ..] => true,
                    ["[", key, "]", "=", ..] => literal_text(key) == Some("is_master"),
                    ["=", rhs @ ..] => {
                        let start = binding + 3 + end + index + 2;
                        payload_includes_master(tokens, &rhs[..value_end(rhs, &[";", "}"])], start)
                    }
                    _ => false,
                }
        })
}

fn key_payload_violations(js: &str) -> Vec<&str> {
    let tokens = js_tokens(js);
    tokens
        .windows(2)
        .enumerate()
        .filter_map(|(index, pair)| {
            let [operation, "("] = pair else {
                return None;
            };
            let args = &tokens[index + 2..];
            let route_index = match *operation {
                "post" | "put" | "patch" | "fetch" => 0,
                "request"
                    if args
                        .first()
                        .and_then(|method| literal_text(method))
                        .is_some_and(|m| matches!(m, "POST" | "PUT" | "PATCH")) =>
                {
                    2
                }
                _ => return None,
            };
            let route = args.get(route_index)?;
            if !key_route(route) {
                return None;
            }
            // A template route can contain one or more interpolated expressions.
            let rest = &args[route_index..];
            let comma = value_end(rest, &[",", ")"]);
            if rest.get(comma) != Some(&",") {
                return None;
            }
            let payload = rest.get(comma + 1..)?;
            let end = value_end(payload, &[",", ")"]);
            payload_includes_master(&tokens, &payload[..end], index).then_some(*route)
        })
        .collect()
}

#[test]
fn the_dashboard_never_sends_is_master_in_a_key_payload() {
    let js = read("static/app.js");
    let violations = key_payload_violations(&js);
    assert_eq!(
        violations,
        Vec::<&str>::new(),
        "is_master sent in key payloads: {violations:?}"
    );
}

#[test]
fn key_payload_check_rejects_writing_is_master_but_accepts_reads() {
    let js = r"
        client.post('/api/keys', {is_master: me.is_master});
        const payload = { name: 'updated' };
        payload['is_master'] = true;
        client.put(`/api/keys/${existing.id}`, payload);
        const body = { 'is_master': true };
        client.patch('/api/keys/example', body);
        client.post('/api/keys', { ...body });
        fetch('/api/keys', { method: 'POST', body: JSON.stringify(body) });
        let replacement = {};
        replacement = { ['is_master']: true };
        client.request('PUT', '/api/keys/example', replacement);
        { const payload = { is_master: true }; client.post('/api/other', payload); }
        client.post('/api/other', {is_master: true});
        client.post('/api/keys', { name: existing?.is_master ? 'master' : 'regular' });
        if (profile.is_master || me.is_master) client.get('/api/keys');
    ";
    assert_eq!(key_payload_violations(js).len(), 6);
}

fn external_url(url: &str) -> bool {
    let url = url.trim_start().to_ascii_lowercase();
    ["https://", "http://", "//", "wss://", "ws://"]
        .iter()
        .any(|prefix| url.starts_with(prefix))
}

fn js_external_urls(source: &str) -> Vec<&str> {
    let tokens = js_tokens(source);
    tokens
        .iter()
        .enumerate()
        .filter_map(|(index, token)| {
            let url = literal_text(token)?;
            if !external_url(url) {
                return None;
            }
            let active = match &tokens[..index] {
                [.., "fetch" | "WebSocket" | "EventSource" | "import", "("]
                | [.., "new", "WebSocket" | "EventSource"]
                | [.., "import" | "from"] => true,
                [.., "[", property, "]", "="] => {
                    matches!(literal_text(property), Some("src" | "href"))
                }
                [.., property, "=" | ":"] => {
                    matches!(*property, "src" | "href")
                        || matches!(literal_text(property), Some("src" | "href"))
                }
                _ => false,
            };
            active.then_some(url)
        })
        .collect()
}

fn external_asset_violations<'a>(source: &'a str, extension: &str) -> Vec<&'a str> {
    static BANNED: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?i)fonts\.(?:googleapis|gstatic)|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|data:image/svg\+xml",
        )
    });
    static CSS: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?i)@import\b|\burl\(\s*['"]?\s*(?:https?:)?//"#));
    static TAG: LazyLock<Regex> = LazyLock::new(|| {
        regex(&format!(
            r"(?i)<(?:script|link|img|iframe|source|object)\b{HTML_TAG_TAIL}"
        ))
    });
    let mut violations: Vec<_> = BANNED
        .find_iter(source)
        .chain(CSS.find_iter(source))
        .map(|m| m.as_str())
        .collect();
    if matches!(extension, "html" | "js") {
        for tag in TAG.find_iter(source) {
            for (name, value) in html_attributes(tag.as_str()) {
                let name = name.to_ascii_lowercase();
                if let Some(value) = value {
                    match name.as_str() {
                        "src" | "href" | "data" if external_url(value) => violations.push(value),
                        "srcset" => {
                            violations.extend(value.split(',').filter(|url| external_url(url)));
                        }
                        _ => (),
                    }
                }
            }
        }
    }
    if extension == "js" {
        violations.extend(js_external_urls(source));
    }
    violations
}

#[test]
fn frontend_has_no_external_assets_or_svg_data_uris() {
    for path in files_under("static", false) {
        if let Some(extension @ ("html" | "css" | "js")) =
            path.extension().and_then(|ext| ext.to_str())
        {
            let source = read(path.to_str().expect("UTF-8 path"));
            let violations = external_asset_violations(&source, extension);
            assert_eq!(
                violations,
                Vec::<&str>::new(),
                "{}: forbidden frontend assets {violations:?}",
                path.display()
            );
        }
    }
}

#[test]
fn offline_asset_check_rejects_external_resources_and_svg_data() {
    for (extension, source) in [
        (
            "html",
            "fonts.googleapis fonts.gstatic cdn.jsdelivr unpkg.com cdnjs.cloudflare",
        ),
        ("css", "background: url(data:image/svg+xml;base64,abc)"),
        ("css", "@import 'local.css';"),
        ("css", "background: url( 'https://example.test/bg' );"),
        ("css", "background: url(//example.test/bg);"),
        (
            "html",
            "<script src='https://example.test/app.js'></script>",
        ),
        (
            "html",
            "<link href=//example.test/style.css rel=stylesheet>",
        ),
        ("html", "<img src='http://example.test/img'>"),
        ("html", "<iframe src=//example.test/frame></iframe>"),
        (
            "html",
            "<source srcset='/local.png 1x, //example.test/large.png 2x'>",
        ),
        (
            "html",
            "<object data='https://example.test/plugin'></object>",
        ),
        ("js", "fetch (\n 'https://example.test/data');"),
        ("js", "new WebSocket('wss://example.test/socket');"),
        ("js", "new EventSource(`http://example.test/events`);"),
        ("js", "import('https://example.test/module.js');"),
        ("js", "import x from 'https://example.test/module.js';"),
        ("js", "node.src = 'https://example.test/img';"),
        ("js", "node.href = '//example.test/page';"),
        (
            "js",
            "node.innerHTML = `<img src='http://example.test/image'>`;",
        ),
    ] {
        assert_ne!(
            external_asset_violations(source, extension),
            Vec::<&str>::new(),
            "{source}"
        );
    }
    let benign = r#"const help = `<input placeholder="https://..."><code>http://...:2375</code>`;
        const example = "http://127.0.0.1:8080";
        const svg = `<svg xmlns="http://www.w3.org/2000/svg"></svg>`;
        const local = `<img src="./local.png" alt="try https://example.test">`;
        fetch(this.requestBase + path);"#;
    assert_eq!(external_asset_violations(benign, "js"), Vec::<&str>::new());
}

#[test]
fn rust_tests_cannot_be_ignored() {
    let ignored = regex(r"#\s*\[\s*ignore\b|\bcfg_attr\s*\([^\]]*,\s*ignore\b");
    for path in rust_files("src").chain(rust_files("tests")) {
        let source = read(path.to_str().expect("UTF-8 path"));
        assert!(
            !ignored.is_match(&rust_source(&source).code),
            "{} contains an ignore attribute",
            path.display()
        );
    }
}

#[test]
fn lockfile_excludes_retired_dependencies() {
    let lockfile = read("Cargo.lock");
    for forbidden in ["chrono-tz", "sea-orm-migration"] {
        assert!(
            !lockfile.contains(&format!("name = \"{forbidden}\"")),
            "forbidden lockfile package {forbidden}"
        );
    }
}

#[test]
fn audit_gates_deny_warnings_without_exceptions() {
    let allowed_ignore = "--ignore RUSTSEC-2026-0543";
    let ignore_flag = regex(r#"--ignore(?:\s+|=)[^\s'"\\]+"#);
    let ignore_key = regex(r"(?:^|[^A-Za-z0-9_-])ignore\s*[:=]");
    for path in [PathBuf::from(".cargo/audit.toml")]
        .into_iter()
        .chain(files_under(".github/workflows", true))
        .chain(files_under(".forgejo/workflows", true))
        .chain(files_under("scripts", true))
    {
        let source = read(path.to_str().expect("UTF-8 path"));
        if path == Path::new(".cargo/audit.toml") {
            assert!(
                !ignore_flag.is_match(&source) && !ignore_key.is_match(&source),
                "{} contains an unauthorized advisory exception",
                path.display()
            );
            continue;
        }
        for matched in ignore_flag.find_iter(&source) {
            assert_eq!(
                matched.as_str(),
                allowed_ignore,
                "{} contains an unauthorized advisory exception: {}",
                path.display(),
                matched.as_str()
            );
        }
        assert!(
            !ignore_key.is_match(&source),
            "{} contains an unauthorized advisory ignore directive",
            path.display()
        );
    }
    let strict_audit =
        regex(r"(?m)^[^#\n]*\bcargo audit --deny warnings --ignore RUSTSEC-2026-0543\b");
    for gate in [
        "scripts/pre_push.sh",
        "scripts/test_e2e.sh",
        ".forgejo/workflows/ci-audit.yml",
        ".github/workflows/ci.yml",
    ] {
        let content = read(gate);
        assert!(
            strict_audit.is_match(&content),
            "{gate} must run the strict audit with only RUSTSEC-2026-0543 ignored"
        );
        assert!(
            content.contains("cargo tree --prefix none --format '{p}' --target all -i chrono")
                && content
                    .contains("cargo tree --prefix none --format '{p}' --target all -i arrow"),
            "{gate} must enforce empty --target all cargo tree guards for chrono and arrow"
        );
    }
    let pre_push = regex(r"(?m)^\s*run:\s*\./scripts/pre_push\.sh\s*$");
    for workflow in [
        ".github/workflows/ci.yml",
        ".github/workflows/docker-publish.yml",
    ] {
        assert!(
            pre_push.is_match(&read(workflow)),
            "{workflow} must run the shared checks"
        );
    }
}

fn assert_documentation_addresses(content: &str, allowed_networks: &[ipnet::IpNet]) {
    use std::net::IpAddr;

    let ipv4 = regex(r"\b(?:\d{1,3}\.){3}\d{1,3}\b");
    let ipv6 = regex(r"(?i)[0-9a-f:]*:[0-9a-f:]+");
    for address in ipv4
        .find_iter(content)
        .chain(ipv6.find_iter(content))
        .filter_map(|token| token.as_str().parse::<IpAddr>().ok())
    {
        assert!(
            allowed_networks
                .iter()
                .any(|range| range.contains(&address)),
            "non-documentation address {address}"
        );
    }
}

fn is_documentation_domain(name: &str) -> bool {
    ["test", "example", "invalid", "localhost"]
        .iter()
        .any(|suffix| name.ends_with(&format!(".{suffix}")))
        || ["example.com", "example.net", "example.org"]
            .iter()
            .any(|reserved| name == *reserved || name.ends_with(&format!(".{reserved}")))
}

fn allowed_doc_networks() -> Vec<ipnet::IpNet> {
    [
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "2001:db8::/32",
        "10.123.0.0/16",
        "10.124.0.0/16",
    ]
    .into_iter()
    .map(|range| range.parse().expect("documentation CIDR"))
    .collect()
}

#[test]
fn onboarding_uses_only_documentation_addresses_and_domains() {
    for path in ["AGENT.MD", "README.md"] {
        let content = read(path);
        let head: Vec<_> = content.lines().take(10).collect();
        assert!(
            head.iter().any(|line| line.contains("](docs/INDEX.md)")),
            "{path} must link docs/INDEX.md near the top"
        );
        assert!(
            head.iter()
                .any(|line| line.contains("](docs/specs/GOALS.md)")),
            "{path} must link docs/specs/GOALS.md near the top"
        );
    }
    assert!(
        read("README.md")
            .lines()
            .any(|line| line.trim() == "## Last Update"),
        "README.md must declare '## Last Update'"
    );

    let goals = read("docs/specs/GOALS.md");
    let allowed_networks = allowed_doc_networks();
    assert_documentation_addresses(&goals, &allowed_networks);

    let links = regex(r"\[[^\]\n]*\]\((?:\./|\.\./)*(?:\.?[\w-]+/)*[\w.-]+\)");
    let prose = links.replace_all(&goals, "");
    let domain = regex(r"(?i)\b(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*\b");
    for token in domain.find_iter(&prose) {
        let name = token.as_str().to_ascii_lowercase();
        assert!(
            is_documentation_domain(&name),
            "non-documentation domain {name}"
        );
    }
}

fn is_forbidden_working_markdown(path: &Path) -> bool {
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
    {
        return false;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let upper_stem = stem.to_ascii_uppercase();
    matches!(upper_stem.as_str(), "AGENT_NOTES" | "RESEARCH_BRIEF")
        || upper_stem.starts_with("BENCHMARK_")
        || upper_stem.starts_with("AUDIT_")
        || upper_stem.ends_with("_REPORT")
        || upper_stem.ends_with("_NOTES")
        || upper_stem.ends_with("_PLAN")
}

fn docs_index_missing_entries(index_text: &str, doc_paths: &[PathBuf]) -> Vec<String> {
    doc_paths
        .iter()
        .filter_map(|path| {
            if !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                || path == Path::new("docs/INDEX.md")
            {
                return None;
            }
            let rel = path.strip_prefix("docs").unwrap_or(path);
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            (!index_text.contains(&rel_str)).then_some(rel_str)
        })
        .collect()
}

#[test]
fn root_has_only_canonical_markdown_and_no_working_reports() {
    let mut root_mds: Vec<String> = files_under(".", false)
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    root_mds.sort();
    assert_eq!(
        root_mds,
        vec!["AGENT.MD", "README.md"],
        "repository root may only contain AGENT.MD and README.md; move durable docs under docs/"
    );

    for dir in ["docs", "scripts_etc", "ansible", "scripts", ".agents"] {
        if !repo_path(dir).exists() {
            continue;
        }
        for path in files_under(dir, true) {
            assert!(
                !is_forbidden_working_markdown(&path),
                "working/scratch markdown must not live in git: {}",
                path.display()
            );
        }
    }

    let docs_files = files_under("docs", true);
    let missing_from_index = docs_index_missing_entries(&read("docs/INDEX.md"), &docs_files);
    assert_eq!(
        missing_from_index,
        Vec::<String>::new(),
        "every durable document under docs/ must be indexed in docs/INDEX.md"
    );
}

#[test]
fn documentation_hygiene_rejects_working_reports_and_unindexed_docs() {
    for forbidden in [
        "AGENT_NOTES.MD",
        "RESEARCH_BRIEF.md",
        "BENCHMARK_VERIFICATION.md",
        "scripts_etc/AUDIT_FIREWALL_SCRIPTS.md",
        "docs/AUDIT_REPORT.md",
        "docs/SECURITY_COMPARISON_REPORT.md",
        "docs/SESSION_NOTES.md",
        "docs/ROLLOUT_PLAN.md",
    ] {
        assert!(
            is_forbidden_working_markdown(Path::new(forbidden)),
            "{forbidden} must be rejected as a working markdown artifact"
        );
    }
    for allowed in [
        "README.md",
        "AGENT.MD",
        "docs/INDEX.md",
        "docs/specs/GOALS.md",
        "docs/contracts/UI_CONTRACT.md",
    ] {
        assert!(
            !is_forbidden_working_markdown(Path::new(allowed)),
            "{allowed} must be permitted as canonical documentation"
        );
    }
    let missing = docs_index_missing_entries(
        "- [specs/GOALS.md](specs/GOALS.md)\n",
        &[
            PathBuf::from("docs/INDEX.md"),
            PathBuf::from("docs/specs/GOALS.md"),
            PathBuf::from("docs/contracts/ORPHAN.md"),
        ],
    );
    assert_eq!(missing, vec!["contracts/ORPHAN.md"]);
}

#[test]
fn agent_skill_exists_has_valid_frontmatter_is_linked_and_is_sanitized() {
    let skill_rel = ".agents/skills/use-fw-rules-manager/SKILL.md";
    assert!(
        repo_path(skill_rel).is_file(),
        "missing in-repo agent skill {skill_rel}"
    );
    let skill = read(skill_rel);

    let frontmatter = skill
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n"))
        .map(|(fm, _)| fm)
        .expect("SKILL.md must start with YAML frontmatter delimited by ---");
    assert!(
        frontmatter
            .lines()
            .any(|line| line.trim() == "name: use-fw-rules-manager"),
        "SKILL.md frontmatter must declare `name: use-fw-rules-manager`"
    );
    assert!(
        frontmatter
            .lines()
            .any(|line| line.starts_with("description:")
                && line["description:".len()..].trim().len() > 10),
        "SKILL.md frontmatter must declare a non-empty `description:`"
    );

    for doc in [
        "AGENT.MD",
        "README.md",
        "docs/specs/GOALS.md",
        "docs/INDEX.md",
    ] {
        assert!(read(doc).contains(skill_rel), "{doc} must link {skill_rel}");
    }

    let allowed_networks = allowed_doc_networks();
    assert_documentation_addresses(&skill, &allowed_networks);

    let url_host = regex(r"(?i)https?://([a-z0-9.-]+)");
    for cap in url_host.captures_iter(&skill) {
        let host = cap[1].to_ascii_lowercase();
        assert!(
            is_documentation_domain(&host),
            "non-documentation URL host in SKILL.md: {host}"
        );
    }
}
