//! Traefik v3 TCP routing rule compiler and evaluator (`HostSNI`, `HostSNIRegexp`, `ClientIP`,
//! boolean operators `&&`, `||`, `!`, and parentheses).

use crate::pangolin::regex::{RegexBudget, RegexLimit, SimpleRegex};
use crate::pangolin::rule::{
    compile_ci_host_regexes, compile_client_ip_nets, compile_v2_host_regexes,
    extract_domains_from_host_regex, parse_bool_rule, BoolRuleAst, DomainSet, RuleSyntax,
};
use ipnet::IpNet;
use std::net::IpAddr;

/// Compiled Traefik v3 TCP router rule expression.
#[derive(Debug, Clone)]
pub struct TraefikTcpRule {
    raw: String,
    syntax: RuleSyntax,
    expr: TcpRuleExpr,
}

impl PartialEq for TraefikTcpRule {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw && self.syntax == other.syntax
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

impl BoolRuleAst for TcpRuleExpr {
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

impl TraefikTcpRule {
    /// Parse and compile a Traefik v3 TCP router rule string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_with_syntax(raw, RuleSyntax::V3)
    }

    pub fn parse_with_syntax(raw: &str, syntax: RuleSyntax) -> Result<Self, String> {
        let expr = parse_bool_rule(raw, "Traefik TCP rule", |name, args| {
            compile_tcp_matcher(name, args, syntax)
        })?;
        Ok(Self {
            raw: raw.to_string(),
            syntax,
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
        self.matches_within(sni, client_ip, &RegexBudget::default()) == Ok(true)
    }

    /// Like `matches`, but an error if `budget`, which all rules tried for a connection share, is used
    /// up, so that the route is unknown.
    pub(crate) fn matches_within(
        &self,
        sni: Option<&str>,
        client_ip: IpAddr,
        budget: &RegexBudget,
    ) -> Result<bool, RegexLimit> {
        let norm_sni = sni.map(|s| s.trim().trim_end_matches('.'));
        let is_match = eval_tcp_expr(&self.expr, norm_sni, client_ip.to_canonical(), budget);
        match budget.is_exhausted() {
            true => Err(RegexLimit::TooMuchWork),
            false => Ok(is_match),
        }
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
        let mut out = DomainSet::default();
        collect_tcp_domains(&self.expr, &mut out);
        out.into_vec()
    }
}

fn eval_tcp_expr(
    expr: &TcpRuleExpr,
    sni: Option<&str>,
    client_ip: IpAddr,
    budget: &RegexBudget,
) -> bool {
    match expr {
        TcpRuleExpr::And(items) => items
            .iter()
            .all(|e| eval_tcp_expr(e, sni, client_ip, budget)),
        TcpRuleExpr::Or(items) => items
            .iter()
            .any(|e| eval_tcp_expr(e, sni, client_ip, budget)),
        TcpRuleExpr::Not(inner) => !eval_tcp_expr(inner, sni, client_ip, budget),
        TcpRuleExpr::HostSni { hosts, wildcard } => {
            if *wildcard {
                return true;
            }
            match sni {
                Some(s) if !s.is_empty() => hosts.iter().any(|cand| cand.eq_ignore_ascii_case(s)),
                _ => false,
            }
        }
        // HostSNIRegexp patterns are compiled with leading `(?i)`, so no allocation is needed.
        TcpRuleExpr::HostSniRegexp(res) => match sni {
            Some(s) if !s.is_empty() => res.iter().any(|re| re.is_match_within(s, budget)),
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

fn collect_tcp_domains(expr: &TcpRuleExpr, out: &mut DomainSet) {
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
                if !norm.is_empty() && norm != "*" {
                    out.insert(norm);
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

fn compile_tcp_matcher(
    name: &str,
    args: Vec<String>,
    syntax: RuleSyntax,
) -> Result<TcpRuleExpr, String> {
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
        "HostSNIRegexp" if syntax == RuleSyntax::V2 => Ok(TcpRuleExpr::HostSniRegexp(
            compile_v2_host_regexes(args, "HostSNIRegexp")?,
        )),
        "HostSNIRegexp" => Ok(TcpRuleExpr::HostSniRegexp(compile_ci_host_regexes(
            args,
            "HostSNIRegexp",
        )?)),
        "ClientIP" => Ok(TcpRuleExpr::ClientIp(compile_client_ip_nets(args)?)),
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
    fn v2_tcp_host_sni_regexp_template() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let rule =
            TraefikTcpRule::parse_with_syntax("HostSNIRegexp(`{db}.example.com`)", RuleSyntax::V2)
                .unwrap();
        assert!(rule.matches(Some("pg.example.com"), ip));
        assert!(!rule.matches(Some("a.pg.example.com"), ip));
        assert_eq!(rule.extract_domains(), vec!["*.example.com"]);

        let raw = "HostSNIRegexp(`db.example.com`)";
        assert_ne!(
            TraefikTcpRule::parse_with_syntax(raw, RuleSyntax::V2).unwrap(),
            TraefikTcpRule::parse(raw).unwrap(),
            "a ruleSyntax change must hot-swap the route"
        );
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

    #[test]
    fn rules_that_take_too_much_work_are_errors() {
        let heavy = vec!["HostSNIRegexp(`(?:[a-z.]?){1000}!`)"; 40].join(" || ");
        let rule = TraefikTcpRule::parse(&format!("!({heavy})")).unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        let matches = |sni: &str| rule.matches_within(Some(sni), ip, &RegexBudget::default());
        assert_eq!(matches("a.example.com"), Ok(true));
        let long = format!("{}.example.com", "a".repeat(240));
        assert_eq!(matches(&long), Err(RegexLimit::TooMuchWork));
        assert!(!rule.matches(Some(&long), ip));
    }
}
