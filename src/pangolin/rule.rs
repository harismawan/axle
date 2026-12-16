use crate::middleware::badger::canonicalize_ip_net;
use crate::pangolin::regex::SimpleRegex;
use http::{HeaderMap, Method};
use ipnet::IpNet;
use std::net::IpAddr;

/// Compiled Traefik v3 routing rule expression (`Host`, `HostRegexp`, `Path`, `PathPrefix`,
/// `PathRegexp`, `ClientIP`, `Headers`, `HeadersRegexp`, `Method`, `Query`, `QueryRegexp`,
/// combined with `&&`, `||`, `!`, and parentheses).
#[derive(Debug, Clone)]
pub struct TraefikRule {
    raw: String,
    expr: RuleExpr,
}

#[derive(Debug, Clone)]
enum RuleExpr {
    And(Vec<RuleExpr>),
    Or(Vec<RuleExpr>),
    Not(Box<RuleExpr>),
    Host(Vec<String>),
    HostRegexp(Vec<SimpleRegex>),
    Path(Vec<String>),
    PathPrefix(Vec<String>),
    PathRegexp(Vec<SimpleRegex>),
    ClientIp(Vec<IpNet>),
    Method(Vec<Method>),
    Headers { name: String, value: String },
    HeadersRegexp { name: String, pattern: SimpleRegex },
    Query { key: String, value: Option<String> },
    QueryRegexp { key: String, pattern: SimpleRegex },
}

const MAX_RULE_DEPTH: usize = 64;
const MAX_RULE_NODES: usize = 1024;

impl TraefikRule {
    /// Parse and compile a Traefik v3 router rule string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let tokens = tokenize(raw)?;
        if tokens.is_empty() {
            return Err("empty Traefik rule".to_string());
        }
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
            nodes: 0,
        };
        let expr = parser.parse_or(0)?;
        if parser.pos < parser.tokens.len() {
            return Err(format!(
                "unexpected trailing token {:?} in Traefik rule '{raw}'",
                parser.tokens[parser.pos]
            ));
        }
        Ok(Self {
            raw: raw.to_string(),
            expr,
        })
    }

    #[inline]
    pub fn default_priority(&self) -> i64 {
        self.raw.len() as i64
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    #[allow(clippy::too_many_arguments)]
    pub fn matches(
        &self,
        host: Option<&str>,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        query: Option<&str>,
        client_ip: IpAddr,
    ) -> bool {
        // Match Traefik v3 semantics when `--allow-encoded-slash` is enabled: decode `%2F`/`%2f`
        // into `/` before evaluating Path / PathPrefix / PathRegexp rules so `/app%2Fprivate/x`
        // routes to a protected `PathPrefix(/app/private)` router rather than bypassing into `/app`.
        let effective_path = decode_encoded_slashes(path);
        eval_expr(
            &self.expr,
            host,
            method,
            effective_path.as_ref(),
            headers,
            query,
            client_ip.to_canonical(),
        )
    }

    /// Extract valid exact or wildcard DNS domains referenced by `Host(...)` and Pangolin-style
    /// `HostRegexp(...)` clauses (for ACME certificate discovery and host-based lookup).
    pub fn extract_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        collect_domains(&self.expr, &mut out);
        out
    }

    pub fn matches_host_only(&self, host: &str) -> bool {
        eval_host_only(&self.expr, host)
    }
}

fn eval_host_only(expr: &RuleExpr, host: &str) -> bool {
    let h = strip_host_port(host);
    match expr {
        RuleExpr::And(items) => items.iter().all(|e| eval_host_only(e, host)),
        RuleExpr::Or(items) => items.iter().any(|e| eval_host_only(e, host)),
        RuleExpr::Not(_) => true,
        RuleExpr::Host(hosts) => hosts.iter().any(|cand| cand.eq_ignore_ascii_case(h)),
        RuleExpr::HostRegexp(res) => {
            let lower = h.to_ascii_lowercase();
            res.iter().any(|re| re.is_match(&lower))
        }
        _ => true,
    }
}

fn is_valid_dns_suffix(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn collect_domains(expr: &RuleExpr, out: &mut Vec<String>) {
    match expr {
        RuleExpr::And(items) | RuleExpr::Or(items) => {
            for item in items {
                collect_domains(item, out);
            }
        }
        RuleExpr::Not(_) => {}
        RuleExpr::Host(hosts) => {
            for h in hosts {
                let norm = h.trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() && !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
        RuleExpr::HostRegexp(res) => {
            for re in res {
                let mut pat = re.as_str().strip_prefix("(?i)").unwrap_or(re.as_str());
                pat = pat.strip_prefix('^').unwrap_or(pat);
                pat = pat.strip_suffix('$').unwrap_or(pat);

                // Match required single-label wildcard prefixes:
                // `[^.]+\.`, `([^.]+)\.`, `(?:[^.]+)\.`, `(?P<name>[^.]+)\.`
                let mut required_parent = pat
                    .strip_prefix(r"[^.]+\.")
                    .or_else(|| pat.strip_prefix(r"([^.]+)\."))
                    .or_else(|| pat.strip_prefix(r"(?:[^.]+)\."));
                if required_parent.is_none() {
                    if let Some(after_p) = pat.strip_prefix("(?P<") {
                        if let Some((_, after_gt)) = after_p.split_once('>') {
                            required_parent = after_gt.strip_prefix(r"[^.]+)\.");
                        }
                    }
                }
                if let Some(rest) = required_parent {
                    let parent = rest.replace(r"\.", ".").to_ascii_lowercase();
                    if is_valid_dns_suffix(&parent) {
                        let wild = format!("*.{parent}");
                        if !out.contains(&wild) {
                            out.push(wild);
                        }
                    }
                    continue;
                }

                // Match optional single-label wildcard prefixes:
                // `([^.]+\.)?`, `(?:[^.]+\.)?`, `(?P<name>[^.]+\.)?`
                let mut opt_parent = pat
                    .strip_prefix(r"([^.]+\.)?")
                    .or_else(|| pat.strip_prefix(r"(?:[^.]+\.)?"));
                if opt_parent.is_none() {
                    if let Some(after_p) = pat.strip_prefix("(?P<") {
                        if let Some((_, after_gt)) = after_p.split_once('>') {
                            opt_parent = after_gt.strip_prefix(r"[^.]+\.)?");
                        }
                    }
                }
                if let Some(rest) = opt_parent {
                    let parent = rest.replace(r"\.", ".").to_ascii_lowercase();
                    if is_valid_dns_suffix(&parent) {
                        let wild = format!("*.{parent}");
                        if !out.contains(&wild) {
                            out.push(wild);
                        }
                        if !out.contains(&parent) {
                            out.push(parent);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

/// Strip optional `:port` FIRST, then trailing FQDN dot (`app.example.com.:443` -> `app.example.com`).
fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return &trimmed[..=end];
        }
        return trimmed;
    }
    let without_port = match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    };
    without_port.strip_suffix('.').unwrap_or(without_port)
}

/// Decode `%2F` / `%2f` sequences to `/` with zero allocation when no encoded slash is present.
fn decode_encoded_slashes(path: &str) -> std::borrow::Cow<'_, str> {
    let bytes = path.as_bytes();
    if !bytes.contains(&b'%') {
        return std::borrow::Cow::Borrowed(path);
    }
    let mut i = 0usize;
    let mut out: Option<String> = None;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'2'
            && (bytes[i + 2] == b'f' || bytes[i + 2] == b'F')
        {
            let buf = out.get_or_insert_with(|| {
                let mut s = String::with_capacity(path.len());
                s.push_str(&path[..i]);
                s
            });
            buf.push('/');
            i += 3;
            continue;
        }
        if let Some(ref mut buf) = out {
            // `path` is valid UTF-8 and `%2f` only touches ASCII boundaries; copy char safely.
            let ch = path[i..].chars().next().unwrap();
            buf.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    match out {
        Some(s) => std::borrow::Cow::Owned(s),
        None => std::borrow::Cow::Borrowed(path),
    }
}

/// Traefik v3 segment-aware `PathPrefix` matching:
/// - `/api/v1` matches `/api/v1`, `/api/v1/`, and `/api/v1/users`, NOT `/api/v10`.
/// - `/api/` (explicit trailing slash) requires the trailing slash (`/api/` or `/api/x`, NOT `/api`).
#[inline]
pub(crate) fn matches_path_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        rest.is_empty() || rest.starts_with('/')
    } else {
        false
    }
}

fn eval_expr(
    expr: &RuleExpr,
    host: Option<&str>,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    client_ip: IpAddr,
) -> bool {
    match expr {
        RuleExpr::And(items) => items
            .iter()
            .all(|e| eval_expr(e, host, method, path, headers, query, client_ip)),
        RuleExpr::Or(items) => items
            .iter()
            .any(|e| eval_expr(e, host, method, path, headers, query, client_ip)),
        RuleExpr::Not(inner) => !eval_expr(inner, host, method, path, headers, query, client_ip),
        RuleExpr::Host(hosts) => match host {
            Some(h) => {
                let clean = strip_host_port(h);
                hosts.iter().any(|cand| cand.eq_ignore_ascii_case(clean))
            }
            None => false,
        },
        RuleExpr::HostRegexp(res) => match host {
            Some(h) => {
                let clean = strip_host_port(h).to_ascii_lowercase();
                res.iter().any(|re| re.is_match(&clean))
            }
            None => false,
        },
        RuleExpr::Path(paths) => paths.iter().any(|p| p == path),
        RuleExpr::PathPrefix(prefixes) => prefixes.iter().any(|p| matches_path_prefix(path, p)),
        RuleExpr::PathRegexp(res) => res.iter().any(|re| re.is_match(path)),
        RuleExpr::ClientIp(nets) => nets.iter().any(|net| net.contains(&client_ip)),
        RuleExpr::Method(methods) => methods.iter().any(|m| m == method),
        RuleExpr::Headers { name, value } => headers
            .get_all(name.as_str())
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v == value),
        RuleExpr::HeadersRegexp { name, pattern } => headers
            .get_all(name.as_str())
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| pattern.is_match(v)),
        RuleExpr::Query { key, value } => match query {
            Some(q) => q.split('&').any(|pair| {
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                let k = decode_query_component(raw_k);
                let v = decode_query_component(raw_v);
                k == *key && value.as_deref().is_none_or(|expected| v == expected)
            }),
            None => false,
        },
        RuleExpr::QueryRegexp { key, pattern } => match query {
            Some(q) => q.split('&').any(|pair| {
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                let k = decode_query_component(raw_k);
                if k != *key {
                    return false;
                }
                let v = decode_query_component(raw_v);
                pattern.is_match(&v)
            }),
            None => false,
        },
    }
}

/// Percent-decode a query key or value (converting `+` to space, matching Go `net/url.ParseQuery`).
fn decode_query_component(s: &str) -> std::borrow::Cow<'_, str> {
    let bytes = s.as_bytes();
    if !bytes.contains(&b'%') && !bytes.contains(&b'+') {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    match String::from_utf8(out) {
        Ok(decoded) => std::borrow::Cow::Owned(decoded),
        Err(e) => std::borrow::Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    LParen,
    RParen,
    Comma,
    And,
    Or,
    Not,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b'!' => {
                tokens.push(Token::Not);
                i += 1;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                tokens.push(Token::And);
                i += 2;
            }
            b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
                tokens.push(Token::Or);
                i += 2;
            }
            b'`' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'`' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err("unterminated backtick literal in Traefik rule".to_string());
                }
                let s = std::str::from_utf8(&bytes[start..i])
                    .map_err(|e| format!("invalid UTF-8 in Traefik rule: {e}"))?;
                tokens.push(Token::Str(s.to_string()));
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    let ch = bytes[i];
                    if escaped {
                        escaped = false;
                        i += 1;
                        continue;
                    }
                    if ch == b'\\' {
                        escaped = true;
                        i += 1;
                        continue;
                    }
                    if ch == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let raw_lit = std::str::from_utf8(&bytes[start..i])
                    .map_err(|e| format!("invalid UTF-8 in double-quoted literal: {e}"))?;
                let parsed: String = serde_json::from_str(raw_lit)
                    .map_err(|e| format!("invalid double-quoted literal {raw_lit}: {e}"))?;
                tokens.push(Token::Str(parsed));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = std::str::from_utf8(&bytes[start..i]).unwrap();
                tokens.push(Token::Ident(ident.to_string()));
            }
            other => {
                return Err(format!(
                    "unexpected character '{}' at offset {i} in Traefik rule '{input}'",
                    other as char
                ));
            }
        }
    }

    Ok(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn bump_node(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_RULE_NODES {
            return Err("Traefik rule complexity exceeded node limit".to_string());
        }
        Ok(())
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn parse_or(&mut self, depth: usize) -> Result<RuleExpr, String> {
        if depth > MAX_RULE_DEPTH {
            return Err("Traefik rule nesting depth exceeded limit".to_string());
        }
        let first = self.parse_and(depth)?;
        if !matches!(self.peek(), Some(Token::Or)) {
            return Ok(first);
        }
        let mut items = vec![first];
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            self.bump_node()?;
            items.push(self.parse_and(depth)?);
        }
        Ok(RuleExpr::Or(items))
    }

    fn parse_and(&mut self, depth: usize) -> Result<RuleExpr, String> {
        let first = self.parse_unary(depth)?;
        if !matches!(self.peek(), Some(Token::And)) {
            return Ok(first);
        }
        let mut items = vec![first];
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            self.bump_node()?;
            items.push(self.parse_unary(depth)?);
        }
        Ok(RuleExpr::And(items))
    }

    fn parse_unary(&mut self, depth: usize) -> Result<RuleExpr, String> {
        if depth > MAX_RULE_DEPTH {
            return Err("Traefik rule nesting depth exceeded limit".to_string());
        }
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            self.bump_node()?;
            let inner = self.parse_unary(depth + 1)?;
            return Ok(RuleExpr::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<RuleExpr, String> {
        self.bump_node()?;
        match self.next() {
            Some(Token::LParen) => {
                let expr = self.parse_or(depth + 1)?;
                match self.next() {
                    Some(Token::RParen) => Ok(expr),
                    other => Err(format!("expected ')' in Traefik rule, got {other:?}")),
                }
            }
            Some(Token::Ident(name)) => {
                if !matches!(self.next(), Some(Token::LParen)) {
                    return Err(format!("expected '(' after matcher '{name}'"));
                }
                let mut args = Vec::new();
                if !matches!(self.peek(), Some(Token::RParen)) {
                    loop {
                        match self.next() {
                            Some(Token::Str(s)) => args.push(s.clone()),
                            other => {
                                return Err(format!(
                                    "expected string argument in {name}(...), got {other:?}"
                                ));
                            }
                        }
                        match self.peek() {
                            Some(Token::Comma) => {
                                self.next();
                            }
                            Some(Token::RParen) => break,
                            other => {
                                return Err(format!(
                                    "expected ',' or ')' in {name}(...), got {other:?}"
                                ));
                            }
                        }
                    }
                }
                self.next();
                compile_matcher(name, args)
            }
            other => Err(format!("unexpected token {other:?} in Traefik rule")),
        }
    }
}

fn compile_matcher(name: &str, args: Vec<String>) -> Result<RuleExpr, String> {
    if args.is_empty() {
        return Err(format!("matcher '{name}' requires at least one argument"));
    }
    match name {
        "Host" => Ok(RuleExpr::Host(
            args.into_iter()
                .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect(),
        )),
        "HostRegexp" => {
            let mut compiled = Vec::with_capacity(args.len());
            for raw in args {
                let inner = raw.strip_prefix("(?i)").unwrap_or(&raw);
                let pattern = format!("(?i){inner}");
                let re = SimpleRegex::new(&pattern)
                    .map_err(|e| format!("invalid HostRegexp '{raw}': {e}"))?;
                compiled.push(re);
            }
            Ok(RuleExpr::HostRegexp(compiled))
        }
        "Path" => {
            if args.iter().any(|p| p.is_empty()) {
                return Err("Path matcher argument must not be empty".to_string());
            }
            Ok(RuleExpr::Path(args))
        }
        "PathPrefix" => {
            if args.iter().any(|p| p.is_empty()) {
                return Err("PathPrefix matcher argument must not be empty".to_string());
            }
            Ok(RuleExpr::PathPrefix(args))
        }
        "PathRegexp" => {
            let mut compiled = Vec::with_capacity(args.len());
            for raw in args {
                let re = SimpleRegex::new(&raw)
                    .map_err(|e| format!("invalid PathRegexp '{raw}': {e}"))?;
                compiled.push(re);
            }
            Ok(RuleExpr::PathRegexp(compiled))
        }
        "ClientIP" => {
            let mut nets = Vec::with_capacity(args.len());
            for raw in args {
                let trimmed = raw.trim();
                let net = if let Ok(n) = trimmed.parse::<IpNet>() {
                    canonicalize_ip_net(n)
                } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    IpNet::from(ip.to_canonical())
                } else {
                    return Err(format!("invalid ClientIP '{raw}'"));
                };
                nets.push(net);
            }
            Ok(RuleExpr::ClientIp(nets))
        }
        "Method" => {
            let mut methods = Vec::with_capacity(args.len());
            for raw in args {
                let m = Method::from_bytes(raw.trim().as_bytes())
                    .map_err(|e| format!("invalid Method '{raw}': {e}"))?;
                methods.push(m);
            }
            Ok(RuleExpr::Method(methods))
        }
        "Headers" => {
            if args.len() != 2 {
                return Err("Headers matcher requires exactly 2 arguments".to_string());
            }
            Ok(RuleExpr::Headers {
                name: args[0].to_ascii_lowercase(),
                value: args[1].clone(),
            })
        }
        "HeadersRegexp" => {
            if args.len() != 2 {
                return Err("HeadersRegexp matcher requires exactly 2 arguments".to_string());
            }
            let re = SimpleRegex::new(&args[1])
                .map_err(|e| format!("invalid HeadersRegexp '{}': {e}", args[1]))?;
            Ok(RuleExpr::HeadersRegexp {
                name: args[0].to_ascii_lowercase(),
                pattern: re,
            })
        }
        "Query" => {
            if args.len() == 1 {
                if let Some((k, v)) = args[0].split_once('=') {
                    Ok(RuleExpr::Query {
                        key: k.to_string(),
                        value: Some(v.to_string()),
                    })
                } else {
                    Ok(RuleExpr::Query {
                        key: args[0].clone(),
                        value: None,
                    })
                }
            } else if args.len() == 2 {
                Ok(RuleExpr::Query {
                    key: args[0].clone(),
                    value: Some(args[1].clone()),
                })
            } else {
                Err("Query matcher requires 1 or 2 arguments".to_string())
            }
        }
        "QueryRegexp" => {
            if args.len() != 2 {
                return Err("QueryRegexp matcher requires 2 arguments".to_string());
            }
            let re = SimpleRegex::new(&args[1])
                .map_err(|e| format!("invalid QueryRegexp '{}': {e}", args[1]))?;
            Ok(RuleExpr::QueryRegexp {
                key: args[0].clone(),
                pattern: re,
            })
        }
        other => Err(format!("unsupported Traefik rule matcher '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pangolin_dashboard_and_resource_rules() {
        let ip: IpAddr = "100.89.128.5".parse().unwrap();
        let ip_v4_mapped: IpAddr = "::ffff:100.89.128.5".parse().unwrap();
        let hdrs = HeaderMap::new();

        let next_rule =
            TraefikRule::parse("Host(`pangolin.example.com`) && !PathPrefix(`/api/v1`)").unwrap();
        assert!(next_rule.matches(
            Some("pangolin.example.com.:443"),
            &Method::GET,
            "/dashboard",
            &hdrs,
            None,
            ip
        ));
        assert!(!next_rule.matches(
            Some("pangolin.example.com"),
            &Method::GET,
            "/api/v1/auth",
            &hdrs,
            None,
            ip
        ));
        assert!(next_rule.matches(
            Some("pangolin.example.com"),
            &Method::GET,
            "/api/v10/foo",
            &hdrs,
            None,
            ip
        ));

        // Explicit trailing slash in PathPrefix(`/api/`) requires trailing slash
        let slash_rule =
            TraefikRule::parse("Host(`a.example.com`) && PathPrefix(`/api/`)").unwrap();
        assert!(!slash_rule.matches(Some("a.example.com"), &Method::GET, "/api", &hdrs, None, ip));
        assert!(slash_rule.matches(
            Some("a.example.com"),
            &Method::GET,
            "/api/",
            &hdrs,
            None,
            ip
        ));
        assert!(slash_rule.matches(
            Some("a.example.com"),
            &Method::GET,
            "/api/x",
            &hdrs,
            None,
            ip
        ));

        // HostRegexp with explicit `(?i)` and named group does not fail to parse
        let ci_host =
            TraefikRule::parse(r"HostRegexp(`(?i)^(?P<sub>[^.]+)\.example\.com$`)").unwrap();
        assert!(ci_host.matches(Some("foo.EXAMPLE.com"), &Method::GET, "/", &hdrs, None, ip));

        // ClientIP matches IPv4-mapped IPv6 peer addresses too
        let ip_rule =
            TraefikRule::parse("Host(`ai.example.com`) && ClientIP(`100.89.128.0/24`)").unwrap();
        assert!(ip_rule.matches(
            Some("ai.example.com"),
            &Method::POST,
            "/",
            &hdrs,
            None,
            ip_v4_mapped
        ));

        // Bogus regex suffix is NOT extracted as an ACME domain
        let alt_host = TraefikRule::parse(r"HostRegexp(`^[^.]+\.(foo|bar)\.com$`)").unwrap();
        assert!(alt_host.extract_domains().is_empty());
    }

    #[test]
    fn parses_double_quoted_go_string_literals() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let hdrs = HeaderMap::new();
        let rule = TraefikRule::parse(r#"Host("app.example.com") && Path("/foo`bar")"#).unwrap();
        assert!(rule.matches(
            Some("app.example.com"),
            &Method::GET,
            "/foo`bar",
            &hdrs,
            None,
            ip
        ));
    }
}
