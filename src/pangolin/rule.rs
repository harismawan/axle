use crate::pangolin::regex::{RegexBudget, RegexLimit, SimpleRegex};
pub(crate) use crate::util::strip_host_port;
use crate::util::IpSet;
use http::{HeaderMap, Method};
use std::cell::Cell;
use std::net::IpAddr;

/// Traefik router `ruleSyntax` (`v3` default; `v2` enables Go `gorilla/mux` templates such as
/// `HostRegexp(`{sub:[a-z]+}.example.com`)`, `HostHeader`, and multi-pair `Query`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleSyntax {
    V2,
    #[default]
    V3,
}

impl RuleSyntax {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            s if s.eq_ignore_ascii_case("v3") => Ok(Self::V3),
            s if s.eq_ignore_ascii_case("v2") => Ok(Self::V2),
            other => Err(format!(
                "unsupported ruleSyntax '{other}' (expected 'v2' or 'v3')"
            )),
        }
    }

    /// Resolve a router-level `ruleSyntax` override against the static default.
    pub fn resolve(router_value: Option<&str>, default: Self) -> Result<Self, String> {
        match router_value.map(str::trim) {
            None | Some("") => Ok(default),
            Some(v) => Self::parse(v),
        }
    }
}

/// Compiled Traefik routing rule expression (`Host`, `HostRegexp`, `Path`, `PathPrefix`,
/// `PathRegexp`, `ClientIP`, `Header`, `HeaderRegexp`, `Method`, `Query`, `QueryRegexp`,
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
    ClientIp(IpSet),
    Method(Vec<Method>),
    Headers { name: String, value: String },
    HeadersRegexp { name: String, pattern: SimpleRegex },
    Query { key: String, value: Option<String> },
    QueryRegexp { key: String, pattern: SimpleRegex },
}

pub(crate) const MAX_RULE_DEPTH: usize = 64;
pub(crate) const MAX_RULE_NODES: usize = 1024;

impl BoolRuleAst for RuleExpr {
    fn and(items: Vec<Self>) -> Self {
        Self::And(items)
    }
    fn or(items: Vec<Self>) -> Self {
        Self::Or(items)
    }
    fn not(inner: Self) -> Self {
        Self::Not(Box::new(inner))
    }
}

impl TraefikRule {
    /// Parse and compile a Traefik v3 router rule string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_with_syntax(raw, RuleSyntax::V3)
    }

    pub fn parse_with_syntax(raw: &str, syntax: RuleSyntax) -> Result<Self, String> {
        let expr = parse_bool_rule(raw, "Traefik rule", |name, args| {
            compile_matcher(name, args, syntax)
        })?;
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

    #[cfg(test)]
    fn matches(
        &self,
        host: Option<&str>,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        query: Option<&str>,
        client_ip: IpAddr,
    ) -> bool {
        self.try_matches(host, method, path, headers, query, client_ip) == Ok(true)
    }

    /// Evaluate this rule alone. An error if that takes too much work, so that the result is unknown.
    pub fn try_matches(
        &self,
        host: Option<&str>,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        query: Option<&str>,
        client_ip: IpAddr,
    ) -> Result<bool, RegexLimit> {
        // Match Traefik v3 semantics when `--allow-encoded-slash` is enabled: decode `%2F`/`%2f`
        // into `/` before evaluating Path / PathPrefix / PathRegexp rules so `/app%2Fprivate/x`
        // routes to a protected `PathPrefix(/app/private)` router rather than bypassing into `/app`.
        let effective_path = decode_encoded_slashes(path);
        let budget = RegexBudget::default();
        let is_match = self.matches_prepared(&RuleInput {
            host: host.map(strip_host_port),
            method,
            path: effective_path.as_ref(),
            headers,
            query,
            client_ip: client_ip.to_canonical(),
            budget: &budget,
            header_steps: Cell::new(0),
        });
        match budget.is_exhausted() {
            true => Err(RegexLimit::TooMuchWork),
            false => Ok(is_match),
        }
    }

    /// Evaluate against pre-normalized request inputs (used by `Router::find_traefik_route` so
    /// `%2F` decoding, host-port stripping, and IP canonicalization happen once per request). The
    /// result means nothing if `input.budget` is exhausted afterwards.
    #[inline]
    pub(crate) fn matches_prepared(&self, input: &RuleInput<'_>) -> bool {
        eval_expr(&self.expr, input)
    }

    /// If this rule can ONLY match a finite set of exact lowercase hostnames (e.g.,
    /// `Host("a.example.com") && PathPrefix("/api")`), return those normalized hostnames so
    /// `Router::build_traefik` can index the route in an O(1) exact-host HashMap.
    /// Returns `None` if the rule may match arbitrary hosts (`HostRegexp`, negated `Host`,
    /// hostless `PathPrefix`, or an `Or` branch without exact host scoping).
    pub(crate) fn required_exact_hosts(&self) -> Option<Vec<String>> {
        collect_required_exact_hosts(&self.expr)
    }

    /// Extract valid exact or wildcard DNS domains referenced by `Host(...)` and Pangolin-style
    /// `HostRegexp(...)` clauses (for ACME certificate discovery and host-based lookup).
    pub fn extract_domains(&self) -> Vec<String> {
        let mut out = DomainSet::default();
        collect_domains(&self.expr, &mut out);
        out.into_vec()
    }

    /// An error if `budget`, which all rules tried for a request share, is used up.
    pub fn matches_host_only(&self, host: &str, budget: &RegexBudget) -> Result<bool, RegexLimit> {
        let h = strip_host_port(host);
        let ev = eval_host_only(&self.expr, h, budget);
        match budget.is_exhausted() {
            true => Err(RegexLimit::TooMuchWork),
            false => Ok(ev.possible && ev.pos_true),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct HostOnlyEval {
    /// Can this subexpression evaluate to `true` for `clean_host` under some non-host attributes?
    possible: bool,
    /// Is this subexpression guaranteed to evaluate to `true` for `clean_host` for all non-host attributes?
    certain: bool,
    /// Does a satisfiable branch positively allowlist `clean_host` when this subexpression is `true`?
    pos_true: bool,
    /// Does a falsifiable branch positively allowlist `clean_host` when this subexpression is `false`
    /// (preserves `!!Host(x)` and De Morgan equivalents like `!(!Host(x) || PathPrefix(...))`)?
    pos_false: bool,
}

fn eval_host_only(expr: &RuleExpr, clean_host: &str, budget: &RegexBudget) -> HostOnlyEval {
    match expr {
        RuleExpr::And(items) => {
            let mut possible = true;
            let mut certain = true;
            let mut any_pos_true = false;
            let mut any_falsifying_pos_false = false;
            for e in items {
                let v = eval_host_only(e, clean_host, budget);
                possible &= v.possible;
                certain &= v.certain;
                any_pos_true |= v.pos_true;
                if !v.certain && v.pos_false {
                    any_falsifying_pos_false = true;
                }
            }
            HostOnlyEval {
                possible,
                certain,
                pos_true: possible && any_pos_true,
                pos_false: !certain && any_falsifying_pos_false,
            }
        }
        RuleExpr::Or(items) => {
            let mut possible = false;
            let mut certain = false;
            let mut any_pos_true = false;
            let mut any_pos_false = false;
            for e in items {
                let v = eval_host_only(e, clean_host, budget);
                possible |= v.possible;
                certain |= v.certain;
                if v.possible && v.pos_true {
                    any_pos_true = true;
                }
                if !v.certain && v.pos_false {
                    any_pos_false = true;
                }
            }
            HostOnlyEval {
                possible,
                certain,
                pos_true: any_pos_true,
                pos_false: !certain && any_pos_false,
            }
        }
        RuleExpr::Not(inner) => {
            let v = eval_host_only(inner, clean_host, budget);
            HostOnlyEval {
                possible: !v.certain,
                certain: !v.possible,
                pos_true: !v.certain && v.pos_false,
                pos_false: v.possible && v.pos_true,
            }
        }
        RuleExpr::Host(hosts) => {
            let m = hosts
                .iter()
                .any(|cand| cand.eq_ignore_ascii_case(clean_host));
            HostOnlyEval {
                possible: m,
                certain: m,
                pos_true: m,
                pos_false: false,
            }
        }
        RuleExpr::HostRegexp(res) => {
            // HostRegexp patterns are always compiled with leading `(?i)`.
            let m = res.iter().any(|re| re.is_match_within(clean_host, budget));
            HostOnlyEval {
                possible: m,
                certain: m,
                pos_true: m,
                pos_false: false,
            }
        }
        _ => HostOnlyEval {
            possible: true,
            certain: false,
            pos_true: false,
            pos_false: false,
        },
    }
}

fn collect_required_exact_hosts(expr: &RuleExpr) -> Option<Vec<String>> {
    match expr {
        RuleExpr::Host(hosts) => {
            let mut out = DomainSet::default();
            for h in hosts {
                let norm = h.trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() {
                    out.insert(norm);
                }
            }
            Some(out.into_vec()).filter(|hosts| !hosts.is_empty())
        }
        RuleExpr::And(items) => {
            let mut narrowed: Option<Vec<String>> = None;
            for item in items {
                if let Some(sub) = collect_required_exact_hosts(item) {
                    narrowed = match narrowed {
                        None => Some(sub),
                        Some(mut prev) => {
                            let sub: std::collections::HashSet<String> = sub.into_iter().collect();
                            prev.retain(|h| sub.contains(h));
                            Some(prev)
                        }
                    };
                }
            }
            narrowed
        }
        RuleExpr::Or(items) => {
            if items.is_empty() {
                return None;
            }
            let mut union = DomainSet::default();
            for item in items {
                let sub = collect_required_exact_hosts(item)?;
                for h in sub {
                    union.insert(h);
                }
            }
            Some(union.into_vec())
        }
        _ => None,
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

/// Domains in the order they were first added, without duplicates.
#[derive(Default)]
pub(crate) struct DomainSet {
    seen: std::collections::HashSet<String>,
    ordered: Vec<String>,
}

impl DomainSet {
    pub(crate) fn insert(&mut self, domain: String) {
        if !self.seen.contains(&domain) {
            self.seen.insert(domain.clone());
            self.ordered.push(domain);
        }
    }

    pub(crate) fn into_vec(self) -> Vec<String> {
        self.ordered
    }
}

pub(crate) fn extract_domains_from_host_regex(re: &SimpleRegex, out: &mut DomainSet) {
    let mut pat = re.as_str().strip_prefix("(?i)").unwrap_or(re.as_str());
    pat = pat.strip_prefix('^').unwrap_or(pat);
    pat = pat.strip_suffix('$').unwrap_or(pat);

    // A required label: `[^.]+\.`, or `[^.]+` in a group before the dot.
    let in_group = strip_group_start(pat);
    let required_parent = pat
        .strip_prefix(r"[^.]+\.")
        .or_else(|| in_group?.strip_prefix(r"[^.]+)\."));
    // An optional one: `[^.]+\.` in a group that is optional.
    let optional_parent = in_group.and_then(|rest| rest.strip_prefix(r"[^.]+\.)?"));
    let Some(rest) = required_parent.or(optional_parent) else {
        return;
    };
    let parent = rest.replace(r"\.", ".").to_ascii_lowercase();
    if is_valid_dns_suffix(&parent) {
        out.insert(format!("*.{parent}"));
        if required_parent.is_none() {
            out.insert(parent);
        }
    }
}

/// What follows `(`, `(?:`, `(?P<name>` or `(?<name>`.
fn strip_group_start(pattern: &str) -> Option<&str> {
    let rest = pattern.strip_prefix('(')?;
    let Some(flags) = rest.strip_prefix('?') else {
        return Some(rest);
    };
    flags.strip_prefix(':').or_else(|| {
        let name = flags.strip_prefix("P<").or(flags.strip_prefix('<'))?;
        name.split_once('>').map(|(_, rest)| rest)
    })
}

fn collect_domains(expr: &RuleExpr, out: &mut DomainSet) {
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
                if !norm.is_empty() {
                    out.insert(norm);
                }
            }
        }
        RuleExpr::HostRegexp(res) => {
            for re in res {
                extract_domains_from_host_regex(re, out);
            }
        }
        _ => {}
    }
}

/// Decode `%2F` / `%2f` sequences to `/` with zero allocation when no encoded slash is present.
pub(crate) fn decode_encoded_slashes(path: &str) -> std::borrow::Cow<'_, str> {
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

/// What HTTP rules are evaluated against.
pub(crate) struct RuleInput<'a> {
    /// Without port and trailing dot.
    pub host: Option<&'a str>,
    pub method: &'a Method,
    /// With `%2F` decoded.
    pub path: &'a str,
    pub headers: &'a HeaderMap,
    pub query: Option<&'a str>,
    /// IPv4-mapped IPv6 addresses as IPv4.
    pub client_ip: IpAddr,
    /// Shared by all rules tried for the request.
    pub budget: &'a RegexBudget,
    /// The part of the work that went into header values.
    pub header_steps: Cell<usize>,
}

fn eval_expr(expr: &RuleExpr, input: &RuleInput<'_>) -> bool {
    let budget = input.budget;
    match expr {
        RuleExpr::And(items) => items.iter().all(|e| eval_expr(e, input)),
        RuleExpr::Or(items) => items.iter().any(|e| eval_expr(e, input)),
        RuleExpr::Not(inner) => !eval_expr(inner, input),
        RuleExpr::Host(hosts) => match input.host {
            Some(clean) => hosts.iter().any(|cand| cand.eq_ignore_ascii_case(clean)),
            None => false,
        },
        RuleExpr::HostRegexp(res) => match input.host {
            // `host` is already port/trailing-dot stripped by `matches`/`matches_prepared`,
            // and `HostRegexp` patterns are compiled with leading `(?i)` (no allocation needed).
            Some(clean) => res.iter().any(|re| re.is_match_within(clean, budget)),
            None => false,
        },
        RuleExpr::Path(paths) => paths.iter().any(|p| p == input.path),
        RuleExpr::PathPrefix(prefixes) => {
            prefixes.iter().any(|p| matches_path_prefix(input.path, p))
        }
        RuleExpr::PathRegexp(res) => res.iter().any(|re| re.is_match_within(input.path, budget)),
        RuleExpr::ClientIp(nets) => nets.contains(input.client_ip),
        RuleExpr::Method(methods) => methods.iter().any(|m| m == input.method),
        RuleExpr::Headers { name, value } => input
            .headers
            .get_all(name.as_str())
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v == value),
        RuleExpr::HeadersRegexp { name, pattern } => input
            .headers
            .get_all(name.as_str())
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| {
                let before = budget.spent();
                budget.spend_on(v.len() / 8, v.len());
                let is_match = pattern.is_match_within(v, budget);
                let steps = budget.spent() - before;
                input.header_steps.set(input.header_steps.get() + steps);
                is_match
            }),
        RuleExpr::Query { key, value } => match query_within(input) {
            Some(q) => q.split('&').any(|pair| {
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                let k = decode_query_component(raw_k);
                let v = decode_query_component(raw_v);
                k == *key && value.as_deref().is_none_or(|expected| v == expected)
            }),
            None => false,
        },
        RuleExpr::QueryRegexp { key, pattern } => match query_within(input) {
            Some(q) => q.split('&').any(|pair| {
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                let k = decode_query_component(raw_k);
                if k != *key {
                    return false;
                }
                let v = decode_query_component(raw_v);
                pattern.is_match_within(&v, budget)
            }),
            None => false,
        },
    }
}

/// The query, if there is one and the budget allows to go through it. Rules can do so many times.
fn query_within<'a>(input: &RuleInput<'a>) -> Option<&'a str> {
    let query = input.query?;
    let is_encoded = query.bytes().any(|b| matches!(b, b'%' | b'+'));
    let pairs = 1 + query.bytes().filter(|b| *b == b'&').count();
    // As measured, in steps of about 2 ns. Decoding allocates.
    let steps = pairs * 6
        + if is_encoded {
            query.len() * 4
        } else {
            query.len() / 4
        };
    input.budget.spend_on(steps, query.len());
    (!input.budget.is_exhausted()).then_some(query)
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
pub(crate) enum Token {
    Ident(String),
    Str(String),
    LParen,
    RParen,
    Comma,
    And,
    Or,
    Not,
}

pub(crate) fn tokenize(input: &str) -> Result<Vec<Token>, String> {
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

pub(crate) trait BoolRuleAst: Sized {
    fn and(items: Vec<Self>) -> Self;
    fn or(items: Vec<Self>) -> Self;
    fn not(inner: Self) -> Self;
}

pub(crate) fn parse_bool_rule<E, F>(
    raw: &str,
    rule_label: &str,
    mut compile_matcher_fn: F,
) -> Result<E, String>
where
    E: BoolRuleAst,
    F: FnMut(&str, Vec<String>) -> Result<E, String>,
{
    let tokens = tokenize(raw)?;
    if tokens.is_empty() {
        return Err(format!("empty {rule_label}"));
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        nodes: 0,
        rule_label,
        compile_matcher: &mut compile_matcher_fn,
    };
    let expr = parser.parse_or(0)?;
    if parser.pos < parser.tokens.len() {
        return Err(format!(
            "unexpected trailing token {:?} in {rule_label} '{raw}'",
            parser.tokens[parser.pos]
        ));
    }
    Ok(expr)
}

pub(crate) fn compile_ci_host_regexes(
    args: Vec<String>,
    matcher_name: &str,
) -> Result<Vec<SimpleRegex>, String> {
    let mut compiled = Vec::with_capacity(args.len());
    for raw in args {
        let inner = raw.strip_prefix("(?i)").unwrap_or(&raw);
        let pattern = format!("(?i){inner}");
        let re = SimpleRegex::new(&pattern)
            .map_err(|e| format!("invalid {matcher_name} '{raw}': {e}"))?;
        compiled.push(re);
    }
    Ok(compiled)
}

pub(crate) fn compile_client_ip_nets(args: Vec<String>) -> Result<IpSet, String> {
    let nets = args.iter().map(|raw| {
        crate::util::parse_canonical_ip_net(raw).ok_or_else(|| format!("invalid ClientIP '{raw}'"))
    });
    nets.collect()
}

struct Parser<'a, F> {
    tokens: &'a [Token],
    pos: usize,
    nodes: usize,
    rule_label: &'a str,
    compile_matcher: &'a mut F,
}

impl<'a, E, F> Parser<'a, F>
where
    E: BoolRuleAst,
    F: FnMut(&str, Vec<String>) -> Result<E, String>,
{
    fn bump_node(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_RULE_NODES {
            return Err(format!(
                "{} complexity exceeded node limit",
                self.rule_label
            ));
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

    fn parse_or(&mut self, depth: usize) -> Result<E, String> {
        if depth > MAX_RULE_DEPTH {
            return Err(format!("{} nesting depth exceeded limit", self.rule_label));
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
        Ok(E::or(items))
    }

    fn parse_and(&mut self, depth: usize) -> Result<E, String> {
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
        Ok(E::and(items))
    }

    fn parse_unary(&mut self, depth: usize) -> Result<E, String> {
        if depth > MAX_RULE_DEPTH {
            return Err(format!("{} nesting depth exceeded limit", self.rule_label));
        }
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            self.bump_node()?;
            let inner = self.parse_unary(depth + 1)?;
            return Ok(E::not(inner));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<E, String> {
        self.bump_node()?;
        match self.next() {
            Some(Token::LParen) => {
                let expr = self.parse_or(depth + 1)?;
                match self.next() {
                    Some(Token::RParen) => Ok(expr),
                    other => Err(format!(
                        "expected ')' in {}, got {other:?}",
                        self.rule_label
                    )),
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
                (self.compile_matcher)(name, args)
            }
            other => Err(format!("unexpected token {other:?} in {}", self.rule_label)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MuxTemplateKind {
    Host,
    Path,
    Query,
}

const MAX_MUX_TEMPLATE_LEN: usize = 1024;

/// Convert a Traefik v2 (`gorilla/mux`) route template such as `{sub:[a-z]+}.example.com` or
/// `/users/{id:[0-9]+}` into an unanchored regex body, returning whether it contained variables.
/// Literal text is escaped; `{name}` uses mux's default variable pattern for `kind`.
pub(crate) fn mux_template_to_regex(
    tpl: &str,
    kind: MuxTemplateKind,
) -> Result<(String, bool), String> {
    if tpl.len() > MAX_MUX_TEMPLATE_LEN {
        return Err(format!(
            "v2 route template exceeds {MAX_MUX_TEMPLATE_LEN} bytes"
        ));
    }
    let default_pattern = match kind {
        MuxTemplateKind::Host => "[^.]+",
        MuxTemplateKind::Path => "[^/]+",
        MuxTemplateKind::Query => ".*",
    };
    let mut out = String::with_capacity(tpl.len() + 8);
    let mut has_vars = false;
    let mut chars = tpl.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        match c {
            '{' => {
                let mut depth = 1usize;
                let mut end = None;
                for (idx, ch) in chars.by_ref() {
                    match ch {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = Some(idx);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let end = end.ok_or_else(|| format!("unbalanced braces in v2 template '{tpl}'"))?;
                let inner = &tpl[start + 1..end];
                let (var_name, pattern) = match inner.split_once(':') {
                    Some((n, p)) => (n, p),
                    None => (inner, default_pattern),
                };
                if var_name.trim().is_empty() {
                    return Err(format!("missing variable name in v2 template '{tpl}'"));
                }
                if pattern.is_empty() {
                    return Err(format!("empty variable pattern in v2 template '{tpl}'"));
                }
                out.push_str("(?:");
                out.push_str(pattern);
                out.push(')');
                has_vars = true;
            }
            '}' => return Err(format!("unbalanced braces in v2 template '{tpl}'")),
            '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '^' | '$' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    Ok((out, has_vars))
}

fn compile_v2_path_matcher(
    name: &str,
    args: Vec<String>,
    prefix: bool,
) -> Result<RuleExpr, String> {
    let mut literals = Vec::new();
    let mut regexes = Vec::new();
    for raw in args {
        if raw.is_empty() {
            return Err(format!("{name} matcher argument must not be empty"));
        }
        let (body, has_vars) = mux_template_to_regex(&raw, MuxTemplateKind::Path)?;
        if !has_vars {
            literals.push(raw);
            continue;
        }
        let pattern = if prefix {
            format!("^{body}")
        } else {
            format!("^{body}$")
        };
        regexes
            .push(SimpleRegex::new(&pattern).map_err(|e| format!("invalid {name} '{raw}': {e}"))?);
    }
    let literal_expr = match (literals.is_empty(), prefix) {
        (true, _) => None,
        (false, true) => Some(RuleExpr::PathPrefix(literals)),
        (false, false) => Some(RuleExpr::Path(literals)),
    };
    let regex_expr = (!regexes.is_empty()).then_some(RuleExpr::PathRegexp(regexes));
    Ok(match (literal_expr, regex_expr) {
        (Some(l), Some(r)) => RuleExpr::Or(vec![l, r]),
        (Some(l), None) => l,
        (None, Some(r)) => r,
        (None, None) => return Err(format!("{name} matcher requires an argument")),
    })
}

fn compile_v2_query_matcher(args: Vec<String>) -> Result<RuleExpr, String> {
    let mut items = Vec::with_capacity(args.len());
    for raw in args {
        let (key, value) = match raw.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v)),
            None => (raw.clone(), None),
        };
        if key.is_empty() {
            return Err(format!("invalid v2 Query pair '{raw}'"));
        }
        let expr = match value {
            Some(v) if v.contains('{') => {
                let (body, _) = mux_template_to_regex(v, MuxTemplateKind::Query)?;
                let pattern = SimpleRegex::new(&format!("^{body}$"))
                    .map_err(|e| format!("invalid Query template '{raw}': {e}"))?;
                RuleExpr::QueryRegexp { key, pattern }
            }
            Some(v) if !v.is_empty() => RuleExpr::Query {
                key,
                value: Some(v.to_string()),
            },
            _ => RuleExpr::Query { key, value: None },
        };
        items.push(expr);
    }
    Ok(if items.len() == 1 {
        items.pop().unwrap()
    } else {
        RuleExpr::And(items)
    })
}

fn compile_host_matcher(args: Vec<String>) -> RuleExpr {
    RuleExpr::Host(
        args.into_iter()
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .collect(),
    )
}

pub(crate) fn compile_v2_host_regexes(
    args: Vec<String>,
    matcher_name: &str,
) -> Result<Vec<SimpleRegex>, String> {
    let mut compiled = Vec::with_capacity(args.len());
    for raw in args {
        let (body, _) = mux_template_to_regex(raw.trim(), MuxTemplateKind::Host)?;
        let re = SimpleRegex::new(&format!("(?i)^{body}$"))
            .map_err(|e| format!("invalid {matcher_name} '{raw}': {e}"))?;
        compiled.push(re);
    }
    Ok(compiled)
}

fn compile_matcher(name: &str, args: Vec<String>, syntax: RuleSyntax) -> Result<RuleExpr, String> {
    if args.is_empty() {
        return Err(format!("matcher '{name}' requires at least one argument"));
    }
    let v2 = syntax == RuleSyntax::V2;
    match name {
        "Host" => Ok(compile_host_matcher(args)),
        "HostHeader" if v2 => Ok(compile_host_matcher(args)),
        "HostRegexp" if v2 => Ok(RuleExpr::HostRegexp(compile_v2_host_regexes(
            args,
            "HostRegexp",
        )?)),
        "Path" if v2 => compile_v2_path_matcher(name, args, false),
        "PathPrefix" if v2 => compile_v2_path_matcher(name, args, true),
        "Query" if v2 => compile_v2_query_matcher(args),
        "HostRegexp" => Ok(RuleExpr::HostRegexp(compile_ci_host_regexes(
            args,
            "HostRegexp",
        )?)),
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
        "ClientIP" => Ok(RuleExpr::ClientIp(compile_client_ip_nets(args)?)),
        "Method" => {
            let mut methods = Vec::with_capacity(args.len());
            for raw in args {
                let m = Method::from_bytes(raw.trim().as_bytes())
                    .map_err(|e| format!("invalid Method '{raw}': {e}"))?;
                methods.push(m);
            }
            Ok(RuleExpr::Method(methods))
        }
        "Header" | "Headers" => {
            if args.len() != 2 {
                return Err(format!("{name} matcher requires exactly 2 arguments"));
            }
            Ok(RuleExpr::Headers {
                name: args[0].to_ascii_lowercase(),
                value: args[1].clone(),
            })
        }
        "HeaderRegexp" | "HeadersRegexp" => {
            if args.len() != 2 {
                return Err(format!("{name} matcher requires exactly 2 arguments"));
            }
            let re = SimpleRegex::new(&args[1])
                .map_err(|e| format!("invalid {name} '{}': {e}", args[1]))?;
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
    fn v3_header_matchers_and_legacy_aliases() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-tenant", "acme".parse().unwrap());
        for raw in [
            "Header(`X-Tenant`, `acme`)",
            "Headers(`X-Tenant`, `acme`)",
            "HeaderRegexp(`X-Tenant`, `^ac.*$`)",
            "HeadersRegexp(`X-Tenant`, `^ac.*$`)",
        ] {
            let rule = TraefikRule::parse(raw).unwrap();
            assert!(
                rule.matches(None, &Method::GET, "/", &hdrs, None, ip),
                "{raw}"
            );
            assert!(
                !rule.matches(None, &Method::GET, "/", &HeaderMap::new(), None, ip),
                "{raw}"
            );
        }
        assert!(TraefikRule::parse("Header(`X-Tenant`)").is_err());
        assert!(TraefikRule::parse("HostHeader(`a.example.com`)").is_err());
    }

    #[test]
    fn v2_rule_syntax_compiles_mux_templates() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let hdrs = HeaderMap::new();
        let parse = |raw: &str| TraefikRule::parse_with_syntax(raw, RuleSyntax::V2).unwrap();

        let host = parse("HostRegexp(`{sub:[a-z]+}.example.com`)");
        assert!(host.matches(Some("App.example.com"), &Method::GET, "/", &hdrs, None, ip));
        assert!(!host.matches(Some("a1.example.com"), &Method::GET, "/", &hdrs, None, ip));
        assert!(!host.matches(Some("a.b.example.com"), &Method::GET, "/", &hdrs, None, ip));
        assert_eq!(host.extract_domains(), Vec::<String>::new());
        let default_var = parse("HostRegexp(`{sub}.example.com`)");
        assert_eq!(default_var.extract_domains(), vec!["*.example.com"]);
        assert!(host_only(&default_var, "x.example.com"));

        let path = parse("Path(`/users/{id:[0-9]+}`)");
        assert!(path.matches(None, &Method::GET, "/users/42", &hdrs, None, ip));
        assert!(!path.matches(None, &Method::GET, "/users/42/x", &hdrs, None, ip));
        assert!(!path.matches(None, &Method::GET, "/users/abc", &hdrs, None, ip));

        let prefix = parse("PathPrefix(`/static`, `/t/{tenant}/`)");
        assert!(prefix.matches(None, &Method::GET, "/static/app.js", &hdrs, None, ip));
        assert!(prefix.matches(None, &Method::GET, "/t/acme/home", &hdrs, None, ip));
        assert!(!prefix.matches(None, &Method::GET, "/t/acme", &hdrs, None, ip));

        let literal_dot = parse("Path(`/a.b`)");
        assert!(literal_dot.matches(None, &Method::GET, "/a.b", &hdrs, None, ip));
        assert!(!literal_dot.matches(None, &Method::GET, "/axb", &hdrs, None, ip));

        let alias = parse("HostHeader(`a.example.com`, `b.example.com`)");
        assert_eq!(
            alias.required_exact_hosts(),
            Some(vec![
                "a.example.com".to_string(),
                "b.example.com".to_string()
            ])
        );

        let query = parse("Query(`mobile=true`, `id={id:[0-9]+}`, `debug`)");
        assert!(query.matches(
            None,
            &Method::GET,
            "/",
            &hdrs,
            Some("debug=1&mobile=true&id=7"),
            ip
        ));
        assert!(!query.matches(None, &Method::GET, "/", &hdrs, Some("mobile=true&id=7"), ip));
        assert!(!query.matches(
            None,
            &Method::GET,
            "/",
            &hdrs,
            Some("debug&mobile=true&id=x"),
            ip
        ));

        for bad in [
            "HostRegexp(`{sub:[a-z]+.example.com`)",
            "Path(`/a}`)",
            "Path(`/{:x}`)",
        ] {
            assert!(
                TraefikRule::parse_with_syntax(bad, RuleSyntax::V2).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn rule_syntax_resolution() {
        assert_eq!(
            RuleSyntax::resolve(None, RuleSyntax::V2).unwrap(),
            RuleSyntax::V2
        );
        assert_eq!(
            RuleSyntax::resolve(Some(" V3 "), RuleSyntax::V2).unwrap(),
            RuleSyntax::V3
        );
        assert!(RuleSyntax::resolve(Some("v1"), RuleSyntax::V3).is_err());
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

    fn host_only(rule: &TraefikRule, host: &str) -> bool {
        rule.matches_host_only(host, &RegexBudget::default())
            .unwrap()
    }

    #[test]
    fn matches_host_only_rejects_negated_and_unscoped_clauses() {
        let neg = TraefikRule::parse("!(Host(`blocked.example.com`))").unwrap();
        assert!(!host_only(&neg, "evil.com"));
        assert!(!host_only(&neg, "blocked.example.com"));

        let path_only = TraefikRule::parse("PathPrefix(`/health`)").unwrap();
        assert!(!host_only(&path_only, "evil.com"));

        let mixed_or =
            TraefikRule::parse("Host(`a.example.com`) || PathPrefix(`/health`)").unwrap();
        assert!(host_only(&mixed_or, "a.example.com"));
        assert!(!host_only(&mixed_or, "evil.com"));

        let scoped_neg = TraefikRule::parse(
            r"!Host(`blocked.example.com`) && HostRegexp(`^[^.]+\.example\.com$`)",
        )
        .unwrap();
        assert!(host_only(&scoped_neg, "app.example.com"));
        assert!(!host_only(&scoped_neg, "blocked.example.com"));
        assert!(!host_only(&scoped_neg, "evil.com"));

        // Negated conjunction with non-host predicate still matches on non-/admin paths
        let conditional_neg = TraefikRule::parse(
            r"HostRegexp(`^[^.]+\.example\.com$`) && !(Host(`a.example.com`) && PathPrefix(`/admin`))",
        )
        .unwrap();
        assert!(host_only(&conditional_neg, "a.example.com"));
        assert!(host_only(&conditional_neg, "b.example.com"));
        assert!(!host_only(&conditional_neg, "evil.com"));

        // Double negation preserves positive host matching
        let double_neg = TraefikRule::parse("!!Host(`a.example.com`)").unwrap();
        assert!(host_only(&double_neg, "a.example.com"));
        assert!(!host_only(&double_neg, "evil.com"));
    }

    #[test]
    fn extracted_domains_keep_their_order_without_duplicates() {
        let rule = TraefikRule::parse(
            r"Host(`b.example.com`, `a.example.com`) || Host(`B.example.com.`) || HostRegexp(`^[^.]+\.a\.example\.com$`) || Host(`c.example.com`, `a.example.com`)",
        )
        .unwrap();
        assert_eq!(
            rule.extract_domains(),
            [
                "b.example.com",
                "a.example.com",
                "*.a.example.com",
                "c.example.com"
            ]
        );
        let required =
            |raw: &str| collect_required_exact_hosts(&TraefikRule::parse(raw).unwrap().expr);
        assert_eq!(
            required("Host(`b.x`, `a.x`, `b.x`) || Host(`a.x`, `c.x`)").unwrap(),
            ["b.x", "a.x", "c.x"]
        );
        assert_eq!(
            required("Host(`b.x`, `a.x`, `c.x`) && Host(`c.x`, `b.x`)").unwrap(),
            ["b.x", "c.x"]
        );
    }

    #[test]
    fn rules_do_not_match_when_they_take_too_much_work() {
        let headers = HeaderMap::new();
        let matches = |rule: &str, path: &str, query: Option<&str>| {
            let rule = TraefikRule::parse(rule).unwrap();
            let ip = "192.0.2.1".parse().unwrap();
            rule.matches(None, &Method::GET, path, &headers, query, ip)
        };
        let long = format!("/{}", "a".repeat(60_000));
        let heavy = "PathRegexp(`(?:a{1000}){4}b`)";
        for rule in [
            format!("!{heavy}"),
            format!("{heavy} || PathPrefix(`/`)"),
            format!("!({heavy} && Method(`GET`))"),
        ] {
            assert!(matches(&rule, "/aaa", None), "{rule}");
            assert!(!matches(&rule, &long, None), "{rule}");
        }
        let query = "a=%41&".repeat(5_000);
        let many = vec!["!Query(`b`, `c`)"; 300].join(" && ");
        assert!(matches(&many, "/", Some("a=%41")));
        assert!(!matches(&many, "/", Some(&query)));
        assert!(matches("Query(`a`, `A`)", "/", Some(&query)));
    }

    #[test]
    fn domains_of_host_regexes_do_not_depend_on_the_kind_of_group() {
        let domains = |pattern: &str| {
            let mut out = DomainSet::default();
            extract_domains_from_host_regex(&SimpleRegex::new(pattern).unwrap(), &mut out);
            out.into_vec()
        };
        for group in ["(", "(?:", "(?P<sub>", "(?<sub>"] {
            let required = format!(r"(?i)^{group}[^.]+)\.example\.com$");
            assert_eq!(domains(&required), ["*.example.com"], "{required}");
            let optional = format!(r"^{group}[^.]+\.)?example\.com$");
            assert_eq!(domains(&optional), ["*.example.com", "example.com"]);
            assert!(domains(&format!(r"^{group}[^.]+)example\.com$")).is_empty());
        }
        assert_eq!(domains(r"^[^.]+\.example\.com$"), ["*.example.com"]);
        assert!(domains(r"^(?i:[^.]+)\.example\.com$").is_empty());
    }
}
