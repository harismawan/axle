//! Traefik v3 TCP routing rule compiler and evaluator (`HostSNI`, `HostSNIRegexp`, `ClientIP`,
//! boolean operators `&&`, `||`, `!`, and parentheses).

use crate::middleware::badger::canonicalize_ip_net;
use crate::pangolin::regex::SimpleRegex;
use crate::pangolin::rule::{
    extract_domains_from_host_regex, tokenize, Token, MAX_RULE_DEPTH, MAX_RULE_NODES,
};
use ipnet::IpNet;
use std::net::IpAddr;

/// Compiled Traefik v3 TCP router rule expression.
#[derive(Debug, Clone)]
pub struct TraefikTcpRule {
    raw: String,
    expr: TcpRuleExpr,
}

impl PartialEq for TraefikTcpRule {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for TraefikTcpRule {}

#[derive(Debug, Clone)]
enum TcpRuleExpr {
    And(Vec<TcpRuleExpr>),
    Or(Vec<TcpRuleExpr>),
    Not(Box<TcpRuleExpr>),
    HostSni { hosts: Vec<String>, wildcard: bool },
    HostSniRegexp(Vec<SimpleRegex>),
    ClientIp(Vec<IpNet>),
}

impl TraefikTcpRule {
    /// Parse and compile a Traefik v3 TCP router rule string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let tokens = tokenize(raw)?;
        if tokens.is_empty() {
            return Err("empty Traefik TCP rule".to_string());
        }
        let mut parser = TcpParser {
            tokens: &tokens,
            pos: 0,
            nodes: 0,
        };
        let expr = parser.parse_or(0)?;
        if parser.pos < parser.tokens.len() {
            return Err(format!(
                "unexpected trailing token {:?} in Traefik TCP rule '{raw}'",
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

    #[inline]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Evaluate the compiled TCP rule against the peeked TLS ClientHello SNI (if any) and client IP.
    pub fn matches(&self, sni: Option<&str>, client_ip: IpAddr) -> bool {
        let norm_sni = sni.map(|s| s.trim().trim_end_matches('.'));
        eval_tcp_expr(&self.expr, norm_sni, client_ip.to_canonical())
    }

    /// Returns `true` if evaluating this rule requires peeking TLS ClientHello SNI.
    /// Rules containing only `HostSNI(*)` and/or `ClientIP(...)` do not require SNI peeking.
    pub fn needs_sni(&self) -> bool {
        expr_needs_sni(&self.expr)
    }

    /// Returns `true` when this rule is strictly an unconditional `HostSNI(*)` catch-all
    /// (enabling the zero-overhead L4 TCP fast path).
    pub fn is_unconditional_wildcard(&self) -> bool {
        matches!(&self.expr, TcpRuleExpr::HostSni { wildcard: true, .. })
    }

    /// Extract exact and wildcard DNS domains from `HostSNI(...)` and `HostSNIRegexp(...)`
    /// clauses for ACME certificate orders and per-host mTLS matching (excluding `*`).
    pub fn extract_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        collect_tcp_domains(&self.expr, &mut out);
        out
    }
}

fn eval_tcp_expr(expr: &TcpRuleExpr, sni: Option<&str>, client_ip: IpAddr) -> bool {
    match expr {
        TcpRuleExpr::And(items) => items.iter().all(|e| eval_tcp_expr(e, sni, client_ip)),
        TcpRuleExpr::Or(items) => items.iter().any(|e| eval_tcp_expr(e, sni, client_ip)),
        TcpRuleExpr::Not(inner) => !eval_tcp_expr(inner, sni, client_ip),
        TcpRuleExpr::HostSni { hosts, wildcard } => {
            if *wildcard {
                return true;
            }
            match sni {
                Some(s) if !s.is_empty() => hosts.iter().any(|cand| cand.eq_ignore_ascii_case(s)),
                _ => false,
            }
        }
        TcpRuleExpr::HostSniRegexp(res) => match sni {
            Some(s) if !s.is_empty() => {
                let lower = s.to_ascii_lowercase();
                res.iter().any(|re| re.is_match(&lower))
            }
            _ => false,
        },
        TcpRuleExpr::ClientIp(nets) => nets.iter().any(|net| net.contains(&client_ip)),
    }
}

fn expr_needs_sni(expr: &TcpRuleExpr) -> bool {
    match expr {
        TcpRuleExpr::And(items) | TcpRuleExpr::Or(items) => items.iter().any(expr_needs_sni),
        TcpRuleExpr::Not(inner) => expr_needs_sni(inner),
        TcpRuleExpr::HostSni { wildcard, .. } => !*wildcard,
        TcpRuleExpr::HostSniRegexp(_) => true,
        TcpRuleExpr::ClientIp(_) => false,
    }
}

fn collect_tcp_domains(expr: &TcpRuleExpr, out: &mut Vec<String>) {
    match expr {
        TcpRuleExpr::And(items) | TcpRuleExpr::Or(items) => {
            for item in items {
                collect_tcp_domains(item, out);
            }
        }
        TcpRuleExpr::Not(_) | TcpRuleExpr::ClientIp(_) => {}
        TcpRuleExpr::HostSni { hosts, .. } => {
            for h in hosts {
                let norm = h.trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() && norm != "*" && !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
        TcpRuleExpr::HostSniRegexp(res) => {
            for re in res {
                extract_domains_from_host_regex(re, out);
            }
        }
    }
}

struct TcpParser<'a> {
    tokens: &'a [Token],
    pos: usize,
    nodes: usize,
}

impl<'a> TcpParser<'a> {
    fn bump_node(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_RULE_NODES {
            return Err("Traefik TCP rule complexity exceeded node limit".to_string());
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

    fn parse_or(&mut self, depth: usize) -> Result<TcpRuleExpr, String> {
        if depth > MAX_RULE_DEPTH {
            return Err("Traefik TCP rule nesting depth exceeded limit".to_string());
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
        Ok(TcpRuleExpr::Or(items))
    }

    fn parse_and(&mut self, depth: usize) -> Result<TcpRuleExpr, String> {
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
        Ok(TcpRuleExpr::And(items))
    }

    fn parse_unary(&mut self, depth: usize) -> Result<TcpRuleExpr, String> {
        if depth > MAX_RULE_DEPTH {
            return Err("Traefik TCP rule nesting depth exceeded limit".to_string());
        }
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            self.bump_node()?;
            let inner = self.parse_unary(depth + 1)?;
            return Ok(TcpRuleExpr::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<TcpRuleExpr, String> {
        self.bump_node()?;
        match self.next() {
            Some(Token::LParen) => {
                let expr = self.parse_or(depth + 1)?;
                match self.next() {
                    Some(Token::RParen) => Ok(expr),
                    other => Err(format!("expected ')' in Traefik TCP rule, got {other:?}")),
                }
            }
            Some(Token::Ident(name)) => {
                if !matches!(self.next(), Some(Token::LParen)) {
                    return Err(format!("expected '(' after TCP matcher '{name}'"));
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
                self.next(); // consume ')'
                compile_tcp_matcher(name, args)
            }
            other => Err(format!("unexpected token {other:?} in Traefik TCP rule")),
        }
    }
}

fn compile_tcp_matcher(name: &str, args: Vec<String>) -> Result<TcpRuleExpr, String> {
    if args.is_empty() {
        return Err(format!(
            "TCP matcher '{name}' requires at least one argument"
        ));
    }
    match name {
        "HostSNI" => {
            let mut wildcard = false;
            let mut hosts = Vec::with_capacity(args.len());
            for raw in args {
                let trimmed = raw.trim();
                if trimmed == "*" {
                    wildcard = true;
                    continue;
                }
                let norm = trimmed.trim_end_matches('.').to_ascii_lowercase();
                if norm.is_empty() {
                    return Err("HostSNI matcher argument must not be empty".to_string());
                }
                hosts.push(norm);
            }
            Ok(TcpRuleExpr::HostSni { hosts, wildcard })
        }
        "HostSNIRegexp" => {
            let mut compiled = Vec::with_capacity(args.len());
            for raw in args {
                let inner = raw.strip_prefix("(?i)").unwrap_or(&raw);
                let pattern = format!("(?i){inner}");
                let re = SimpleRegex::new(&pattern)
                    .map_err(|e| format!("invalid HostSNIRegexp '{raw}': {e}"))?;
                compiled.push(re);
            }
            Ok(TcpRuleExpr::HostSniRegexp(compiled))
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
            Ok(TcpRuleExpr::ClientIp(nets))
        }
        other => Err(format!("unsupported Traefik TCP rule matcher '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_evaluates_tcp_rules() {
        let ip4: IpAddr = "10.0.1.5".parse().unwrap();
        let ip4_mapped: IpAddr = "::ffff:10.0.1.5".parse().unwrap();
        let ip_other: IpAddr = "192.168.1.9".parse().unwrap();

        let wild = TraefikTcpRule::parse("HostSNI(`*`)").unwrap();
        assert!(wild.is_unconditional_wildcard());
        assert!(!wild.needs_sni());
        assert!(wild.matches(None, ip4));
        assert!(wild.matches(Some("db.example.com"), ip4));
        assert!(wild.extract_domains().is_empty());

        let exact = TraefikTcpRule::parse("HostSNI(`db.example.com`, `pg.example.com`)").unwrap();
        assert!(!exact.is_unconditional_wildcard());
        assert!(exact.needs_sni());
        assert!(exact.matches(Some("DB.Example.COM."), ip4));
        assert!(exact.matches(Some("pg.example.com"), ip4));
        assert!(!exact.matches(Some("other.example.com"), ip4));
        assert!(!exact.matches(None, ip4));
        assert_eq!(
            exact.extract_domains(),
            vec!["db.example.com", "pg.example.com"]
        );

        let combo = TraefikTcpRule::parse(
            "(HostSNI(`db.example.com`) || HostSNIRegexp(`^[^.]+\\.db\\.example\\.com$`)) && ClientIP(`10.0.0.0/16`) && !ClientIP(`10.0.1.99`)",
        )
        .unwrap();
        assert!(combo.needs_sni());
        assert!(combo.matches(Some("db.example.com"), ip4));
        assert!(combo.matches(Some("shard1.db.example.com"), ip4_mapped));
        assert!(!combo.matches(Some("shard1.db.example.com"), ip_other));
        assert!(!combo.matches(Some("db.example.com"), "10.0.1.99".parse().unwrap()));
        assert_eq!(
            combo.extract_domains(),
            vec!["db.example.com", "*.db.example.com"]
        );

        // Priority defaults to raw rule length
        assert_eq!(exact.default_priority(), exact.raw().len() as i64);
        assert!(exact.default_priority() > wild.default_priority());

        // ClientIP-only does not need SNI peek
        let ip_only = TraefikTcpRule::parse("HostSNI(`*`) && ClientIP(`10.0.0.0/8`)").unwrap();
        assert!(!ip_only.is_unconditional_wildcard());
        assert!(!ip_only.needs_sni());
        assert!(ip_only.matches(None, ip4_mapped));
        assert!(!ip_only.matches(None, ip_other));
    }

    #[test]
    fn rejects_invalid_and_deeply_nested_tcp_rules() {
        assert!(TraefikTcpRule::parse("").is_err());
        assert!(TraefikTcpRule::parse("Host(`foo.com`)").is_err());
        assert!(TraefikTcpRule::parse("HostSNI()").is_err());
        assert!(TraefikTcpRule::parse("HostSNI(``)").is_err());
        assert!(TraefikTcpRule::parse("ClientIP(`not-an-ip`)").is_err());
        let deep = format!(
            "{}HostSNI(`a.example.com`){}",
            "(".repeat(100),
            ")".repeat(100)
        );
        assert!(TraefikTcpRule::parse(&deep).is_err());
    }
}
