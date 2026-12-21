use super::ConfigError;

/// Interpolate `${VAR}` and `${VAR:-default}` placeholders using process environment variables.
/// Supports `$$` escaping so literal `${...}` sequences can be written as `$${...}`.
pub fn interpolate_env(input: &str) -> String {
    interpolate_env_with(input, |name| std::env::var(name).ok())
}

/// Interpolate `${VAR}` and `${VAR:-default}` placeholders using a caller-supplied lookup function.
/// Supports `$$` escaping so literal `${...}` sequences can be written as `$${...}`.
pub fn interpolate_env_with<F>(input: &str, mut lookup: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            out.push('$');
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(end_rel) = input[i + 2..].find('}') {
                let expr = &input[i + 2..i + 2 + end_rel];
                let (var_name, default_val) = match expr.split_once(":-") {
                    Some((k, d)) => (k.trim(), Some(d)),
                    None => (expr.trim(), None),
                };
                if !var_name.is_empty() {
                    match lookup(var_name) {
                        Some(val) if !val.is_empty() => out.push_str(&val),
                        _ => {
                            if let Some(def) = default_val {
                                out.push_str(def);
                            }
                        }
                    }
                    i += 2 + end_rel + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// YAML-aware environment variable interpolation for `GatewayConfig::from_yaml_str`:
/// - Never expands `${VAR}` inside YAML `#` comments (preventing newline breakout injection).
/// - Escapes `\`, `"`, `\n`, `\r`, `\t`, and control characters inside double-quoted scalars so
///   secrets containing special characters are never silently mutated or able to break out of quotes.
/// - Escapes `'` -> `''` and rejects control/newline chars inside single-quoted scalars.
/// - Rejects newlines / NUL in unquoted plain scalars (preventing multi-line YAML injection).
/// - Supports `${VAR}`, `${VAR:-default}`, `${VAR:?error_message}`, and `$$` literal escaping.
pub(super) fn interpolate_yaml_env_with<F>(
    input: &str,
    mut lookup: F,
) -> Result<String, ConfigError>
where
    F: FnMut(&str) -> Option<String>,
{
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LexState {
        Plain,
        DoubleQuote,
        SingleQuote,
        Comment,
        BlockScalar {
            parent_indent: usize,
            content_indent: Option<usize>,
        },
    }

    enum ResolvedPlaceholder<'a> {
        FromEnv(String),
        DefaultLiteral(&'a str),
    }

    #[inline]
    fn is_valid_env_ident(name: &str) -> bool {
        let mut bytes = name.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }

    struct ScannedPlaceholder<'a> {
        next_i: usize,
        var_name: &'a str,
        op_and_arg: Option<(&'a str, &'a str)>,
    }

    /// Scan a `${VAR}`, `${VAR:-default}`, or `${VAR:?msg}` placeholder starting at `i` (`"${"`).
    /// Returns `Some(ScannedPlaceholder)` only when `var_name` is a valid identifier and a matching
    /// `}` closes before an unescaped newline or enclosing quote.
    fn scan_placeholder(
        input: &str,
        start: usize,
        state: LexState,
    ) -> Option<ScannedPlaceholder<'_>> {
        let bytes = input.as_bytes();
        let mut p = start + 2;
        let name_start = p;
        while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
            p += 1;
        }
        let var_name = &input[name_start..p];
        if !is_valid_env_ident(var_name) || p >= bytes.len() {
            return None;
        }
        if bytes[p] == b'}' {
            return Some(ScannedPlaceholder {
                next_i: p + 1,
                var_name,
                op_and_arg: None,
            });
        }
        let op = if p + 1 < bytes.len() && bytes[p] == b':' && matches!(bytes[p + 1], b'-' | b'?') {
            let op_str = &input[p..p + 2];
            p += 2;
            op_str
        } else {
            return None;
        };

        let arg_start = p;
        let mut brace_depth = 0usize;
        while p < bytes.len() {
            let b = bytes[p];
            if b == b'\n' || b == b'\r' {
                return None;
            }
            match state {
                LexState::DoubleQuote => {
                    if b == b'\\' && p + 1 < bytes.len() {
                        let next_ch = input[p + 1..].chars().next()?;
                        p += 1 + next_ch.len_utf8();
                        continue;
                    }
                    if b == b'"' {
                        return None;
                    }
                }
                LexState::SingleQuote if b == b'\'' => {
                    if p + 1 < bytes.len() && bytes[p + 1] == b'\'' {
                        p += 2;
                        continue;
                    }
                    return None;
                }
                _ => {}
            }
            if b == b'{' {
                brace_depth += 1;
                p += 1;
            } else if b == b'}' {
                if brace_depth == 0 {
                    return Some(ScannedPlaceholder {
                        next_i: p + 1,
                        var_name,
                        op_and_arg: Some((op, &input[arg_start..p])),
                    });
                }
                brace_depth -= 1;
                p += 1;
            } else {
                let ch = input[p..].chars().next()?;
                p += ch.len_utf8();
            }
        }
        None
    }

    fn resolve_scanned<'a, F>(
        var_name: &str,
        op_and_arg: Option<(&str, &'a str)>,
        lookup: &mut F,
    ) -> Result<ResolvedPlaceholder<'a>, ConfigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        match op_and_arg {
            Some((":?", msg)) => match lookup(var_name) {
                Some(val) if !val.is_empty() => Ok(ResolvedPlaceholder::FromEnv(val)),
                _ => {
                    let detail = if msg.trim().is_empty() {
                        format!("required environment variable '{var_name}' is not set or empty")
                    } else {
                        format!("environment variable '{var_name}': {}", msg.trim())
                    };
                    Err(ConfigError::Validation(vec![detail]))
                }
            },
            Some((":-", default_lit)) => match lookup(var_name) {
                Some(val) if !val.is_empty() => Ok(ResolvedPlaceholder::FromEnv(val)),
                _ => Ok(ResolvedPlaceholder::DefaultLiteral(default_lit)),
            },
            _ => match lookup(var_name) {
                Some(val) if !val.is_empty() => Ok(ResolvedPlaceholder::FromEnv(val)),
                _ => Ok(ResolvedPlaceholder::DefaultLiteral("")),
            },
        }
    }

    /// Return `true` only when `bytes[idx]` sits at a valid YAML scalar-start boundary (start of
    /// line after indentation, after flow delimiters `[` / `{` / `,` when inside a flow collection
    /// `flow_depth > 0`, after `:` value separator, or after leading sequence/key indicators
    /// `- ` / `? `). Plain-scalar text in block context (e.g. `X-Note: Hello, 'world` or
    /// `X-Note: rock 'n roll`) returns `false` so mid-scalar quotes or `|`/`>` never desynchronize
    /// lexer state.
    fn is_scalar_start(bytes: &[u8], line_start: usize, idx: usize, flow_depth: usize) -> bool {
        let mut p = idx;
        while p > line_start && matches!(bytes[p - 1], b' ' | b'\t') {
            p -= 1;
        }
        if p == line_start {
            return true;
        }
        match bytes[p - 1] {
            b'[' | b'{' | b',' => flow_depth > 0,
            b':' => p < idx || (p >= 2 && matches!(bytes[p - 2], b'"' | b'\'' | b']' | b'}')),
            b'-' => {
                p < idx
                    && bytes[line_start..p - 1]
                        .iter()
                        .all(|&c| matches!(c, b' ' | b'\t' | b'-' | b'?'))
            }
            b'?' => {
                if p >= idx {
                    return false;
                }
                if bytes[line_start..p - 1]
                    .iter()
                    .all(|&c| matches!(c, b' ' | b'\t' | b'-' | b'?'))
                {
                    return true;
                }
                if flow_depth > 0 {
                    let mut q = p - 1;
                    while q > line_start && matches!(bytes[q - 1], b' ' | b'\t') {
                        q -= 1;
                    }
                    return q > line_start && matches!(bytes[q - 1], b'{' | b',');
                }
                false
            }
            _ => false,
        }
    }

    /// Compute the enclosing parent indentation for a YAML block scalar header at `idx`.
    /// For sequence-item mappings (`  - path: |-`), the mapping key begins at column 4 (after `- `),
    /// whereas for direct sequence items (`  - |-`) or plain mappings (`  path: |-`), the parent
    /// indent is the line's leading spaces (`2`).
    fn block_scalar_parent_indent(bytes: &[u8], line_start: usize, idx: usize) -> usize {
        let mut q = line_start;
        while q < idx && bytes[q] == b' ' {
            q += 1;
        }
        let base_indent = q - line_start;
        let mut after_indicators = q;
        while after_indicators + 1 < idx
            && matches!(bytes[after_indicators], b'-' | b'?')
            && matches!(bytes[after_indicators + 1], b' ' | b'\t')
        {
            after_indicators += 1;
            while after_indicators < idx && matches!(bytes[after_indicators], b' ' | b'\t') {
                after_indicators += 1;
            }
        }
        if after_indicators > q && after_indicators < idx {
            // Non-empty mapping key between `- ` and `|`/`>` (e.g. `  - path: |-`).
            after_indicators - line_start
        } else {
            base_indent
        }
    }

    /// Check if `bytes[idx]` (`|` or `>`) starts a YAML block scalar header on this line.
    /// Returns `Some(explicit_indent_offset)` if the rest of the line is a valid block header
    /// (optional chomping `+/-` and indent digit `1..=9`, optional spaces/tabs, optional `# comment`).
    fn parse_block_scalar_header(
        bytes: &[u8],
        line_start: usize,
        idx: usize,
        flow_depth: usize,
    ) -> Option<Option<usize>> {
        if flow_depth > 0 || !is_scalar_start(bytes, line_start, idx, flow_depth) {
            return None;
        }
        let mut p = idx + 1;
        let mut explicit_indent: Option<usize> = None;
        let mut saw_chomp = false;
        while p < bytes.len() {
            match bytes[p] {
                b'+' | b'-' if !saw_chomp => {
                    saw_chomp = true;
                    p += 1;
                }
                b'1'..=b'9' if explicit_indent.is_none() => {
                    explicit_indent = Some((bytes[p] - b'0') as usize);
                    p += 1;
                }
                _ => break,
            }
        }
        let mut saw_space = false;
        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
            saw_space = true;
            p += 1;
        }
        if p < bytes.len() && bytes[p] == b'#' {
            if !saw_space && p == idx + 1 {
                return None;
            }
            while p < bytes.len() && bytes[p] != b'\n' && bytes[p] != b'\r' {
                p += 1;
            }
        }
        if p >= bytes.len() || bytes[p] == b'\n' || bytes[p] == b'\r' {
            Some(explicit_indent)
        } else {
            None
        }
    }

    fn validate_plain_env_value(var_name: &str, val: &str) -> Result<(), ConfigError> {
        if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ConfigError::Validation(vec![format!(
                "environment variable '{var_name}' in unquoted YAML scalar contains control/newline characters; wrap it in double quotes"
            )]));
        }
        if val
            .bytes()
            .any(|b| matches!(b, b',' | b'[' | b']' | b'{' | b'}'))
            || val.contains(" #")
            || val.contains("\t#")
            || val.contains(": ")
            || val.contains(":\t")
            || val.ends_with(':')
            || val.starts_with("- ")
            || matches!(
                val.as_bytes().first(),
                Some(
                    b'#' | b'*'
                        | b'&'
                        | b'!'
                        | b'\''
                        | b'"'
                        | b'|'
                        | b'>'
                        | b'%'
                        | b'?'
                        | b'@'
                        | b'`'
                )
            )
        {
            return Err(ConfigError::Validation(vec![format!(
                "environment variable '{var_name}' in unquoted YAML scalar contains YAML structural/comment characters; wrap '${{{var_name}}}' in double quotes"
            )]));
        }
        Ok(())
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut line_start = 0usize;
    let mut flow_depth = 0usize;
    let mut state = LexState::Plain;

    while i < bytes.len() {
        // When entering a new line inside a block scalar, check indentation to decide whether
        // the block scalar continues or terminates back to `LexState::Plain`.
        if i == line_start {
            if let LexState::BlockScalar {
                parent_indent,
                ref mut content_indent,
            } = state
            {
                let mut p = i;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                let indent = p - i;
                let is_blank_line = p >= bytes.len() || bytes[p] == b'\n' || bytes[p] == b'\r';
                if !is_blank_line {
                    if indent <= parent_indent || content_indent.is_some_and(|ci| indent < ci) {
                        state = LexState::Plain;
                    } else if content_indent.is_none() {
                        *content_indent = Some(indent);
                    }
                }
            }
        }

        let b = bytes[i];
        match state {
            LexState::Comment => {
                let ch = input[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\n' {
                    line_start = i;
                    state = LexState::Plain;
                }
                continue;
            }
            LexState::DoubleQuote => {
                if b == b'\\' && i + 1 < bytes.len() {
                    // Preserve existing YAML escape sequence verbatim.
                    out.push('\\');
                    i += 1;
                    let ch = input[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                    if ch == '\n' {
                        line_start = i;
                    }
                    continue;
                }
                if b == b'"' {
                    out.push('"');
                    i += 1;
                    state = LexState::Plain;
                    continue;
                }
            }
            LexState::SingleQuote => {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        out.push_str("''");
                        i += 2;
                        continue;
                    }
                    out.push('\'');
                    i += 1;
                    state = LexState::Plain;
                    continue;
                }
            }
            LexState::BlockScalar { .. } => {
                // Inside a block scalar, `#`, `'`, and `"` are literal characters; only `${VAR}` / `$$` expand.
            }
            LexState::Plain => {
                // YAML comment starts at `#` when at start-of-line or preceded by whitespace.
                if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r')) {
                    out.push('#');
                    i += 1;
                    state = LexState::Comment;
                    continue;
                }
                if matches!(b, b'[' | b'{')
                    && (flow_depth > 0 || is_scalar_start(bytes, line_start, i, flow_depth))
                {
                    flow_depth += 1;
                    out.push(b as char);
                    i += 1;
                    continue;
                }
                if matches!(b, b']' | b'}') && flow_depth > 0 {
                    flow_depth -= 1;
                    out.push(b as char);
                    i += 1;
                    continue;
                }
                if b == b'"' && is_scalar_start(bytes, line_start, i, flow_depth) {
                    out.push('"');
                    i += 1;
                    state = LexState::DoubleQuote;
                    continue;
                }
                if b == b'\'' && is_scalar_start(bytes, line_start, i, flow_depth) {
                    out.push('\'');
                    i += 1;
                    state = LexState::SingleQuote;
                    continue;
                }
                if matches!(b, b'|' | b'>') {
                    if let Some(explicit_indent) =
                        parse_block_scalar_header(bytes, line_start, i, flow_depth)
                    {
                        let parent_indent = block_scalar_parent_indent(bytes, line_start, i);
                        // Copy the rest of the block scalar header line verbatim up to '\n'.
                        while i < bytes.len() {
                            let ch = input[i..].chars().next().unwrap();
                            out.push(ch);
                            i += ch.len_utf8();
                            if ch == '\n' {
                                line_start = i;
                                break;
                            }
                        }
                        state = LexState::BlockScalar {
                            parent_indent,
                            content_indent: explicit_indent.map(|off| parent_indent + off),
                        };
                        continue;
                    }
                }
            }
        }

        // `$$` literal escape outside comments
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            out.push('$');
            i += 2;
            continue;
        }
        // `${VAR}` / `${VAR:-default}` / `${VAR:?msg}` expansion outside comments
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(ScannedPlaceholder {
                next_i,
                var_name,
                op_and_arg,
            }) = scan_placeholder(input, i, state)
            {
                match resolve_scanned(var_name, op_and_arg, &mut lookup)? {
                    ResolvedPlaceholder::DefaultLiteral(raw_default) => {
                        // Raw default literals were written directly in the enclosing YAML quote
                        // context; emit verbatim without double-escaping.
                        out.push_str(raw_default);
                    }
                    ResolvedPlaceholder::FromEnv(val) => match state {
                        LexState::DoubleQuote => {
                            for ch in val.chars() {
                                match ch {
                                    '\\' => out.push_str("\\\\"),
                                    '"' => out.push_str("\\\""),
                                    '\n' => out.push_str("\\n"),
                                    '\r' => out.push_str("\\r"),
                                    '\t' => out.push_str("\\t"),
                                    c if (c as u32) < 0x20 || c == '\x7f' => {
                                        out.push_str(&format!("\\u{:04x}", c as u32));
                                    }
                                    c => out.push(c),
                                }
                            }
                        }
                        LexState::SingleQuote => {
                            if val.chars().any(|c| (c as u32) < 0x20 || c == '\x7f') {
                                return Err(ConfigError::Validation(vec![format!(
                                    "environment variable '{var_name}' in single-quoted YAML scalar contains control/newline characters; use double quotes instead"
                                )]));
                            }
                            for ch in val.chars() {
                                if ch == '\'' {
                                    out.push_str("''");
                                } else {
                                    out.push(ch);
                                }
                            }
                        }
                        LexState::BlockScalar {
                            parent_indent,
                            content_indent,
                        } => {
                            if val.bytes().any(|vb| vb == 0 || vb == b'\r') {
                                return Err(ConfigError::Validation(vec![format!(
                                    "environment variable '{var_name}' in YAML block scalar contains NUL/CR characters"
                                )]));
                            }
                            let pad = content_indent.unwrap_or(parent_indent + 2);
                            for (line_idx, seg) in val.split('\n').enumerate() {
                                if line_idx > 0 {
                                    out.push('\n');
                                    if !seg.is_empty() {
                                        for _ in 0..pad {
                                            out.push(' ');
                                        }
                                    }
                                }
                                out.push_str(seg);
                            }
                        }
                        LexState::Plain => {
                            validate_plain_env_value(var_name, &val)?;
                            out.push_str(&val);
                        }
                        LexState::Comment => unreachable!(),
                    },
                }
                i = next_i;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
        if ch == '\n' {
            line_start = i;
        }
    }

    Ok(out)
}
