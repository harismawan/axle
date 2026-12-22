use super::server::validate_circuit_breaker;
use super::{
    check_duration_bounds, extract_url_pattern_params, is_valid_field_path, is_valid_path_prefix,
    validate_header_map, validate_header_names,
};
use crate::config::BackendConfig;
use http::header::HeaderValue;
use http::{Method, Uri};
use std::collections::HashSet;

pub(super) fn validate_backend(
    b_prefix: &str,
    backend: &BackendConfig,
    route_path: &str,
    route_params: &HashSet<String>,
    errors: &mut Vec<String>,
) {
    if backend.hosts.is_empty() && backend.discovery.is_none() {
        errors.push(format!(
            "{b_prefix}: must configure either 'hosts' or 'discovery'"
        ));
    }
    if !backend.hosts.is_empty() && backend.discovery.is_some() {
        errors.push(format!(
            "{b_prefix}: cannot set both 'hosts' and 'discovery' on the same backend"
        ));
    }

    if let Some(disc) = &backend.discovery {
        let dns = disc.dns.trim();
        if dns.is_empty()
            || dns.contains("://")
            || dns.contains('/')
            || dns.contains(':')
            || dns.contains('?')
            || dns.contains('#')
            || dns.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            errors.push(format!(
                "{b_prefix}.discovery.dns '{}' is not a valid hostname",
                disc.dns
            ));
        }
        if disc.port == 0 {
            errors.push(format!("{b_prefix}.discovery.port must be >= 1"));
        }
        let scheme_lower = disc.scheme.to_lowercase();
        if scheme_lower != "http" && scheme_lower != "https" {
            errors.push(format!(
                "{b_prefix}.discovery.scheme '{}' must be 'http' or 'https'",
                disc.scheme
            ));
        }
        check_duration_bounds(
            &format!("{b_prefix}.discovery.refresh_interval"),
            disc.refresh_interval,
            false,
            errors,
        );
        if scheme_lower == "https"
            && backend
                .tls
                .as_ref()
                .is_none_or(|t| !t.insecure_skip_verify && t.server_name.is_none())
            && rustls::pki_types::ServerName::try_from(dns.to_string()).is_err()
        {
            errors.push(format!(
                "{b_prefix}.discovery.dns '{}' is not a valid TLS server_name for scheme 'https'",
                disc.dns
            ));
        }
    }

    for (h_idx, entry) in backend.hosts.iter().enumerate() {
        let host = entry.url();
        let safe_host = crate::config::redact_configured_url(host);
        if !host.starts_with("http://") && !host.starts_with("https://") {
            errors.push(format!(
                "{b_prefix}: host '{safe_host}' must start with http:// or https://"
            ));
        } else {
            match host.parse::<Uri>() {
                Ok(uri) if uri.query().is_some() => {
                    errors.push(format!(
                        "{b_prefix}: host '{safe_host}' must not include a query string"
                    ));
                }
                Ok(_) => {}
                Err(_) => {
                    errors.push(format!("{b_prefix}: host '{safe_host}' is not a valid URI"));
                }
            }
        }
        if entry.weight() == 0 {
            errors.push(format!("{b_prefix}.hosts[{h_idx}].weight must be >= 1"));
        }
    }

    if let Some(url_pattern) = &backend.url_pattern {
        let safe_pattern = crate::config::redact_configured_url(url_pattern);
        if !url_pattern.starts_with('/') {
            errors.push(format!(
                "{b_prefix}: url_pattern '{safe_pattern}' must start with '/'"
            ));
        }
        if url_pattern.contains('#')
            || url_pattern
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            errors.push(format!(
                "{b_prefix}: url_pattern '{safe_pattern}' must not contain '#', whitespace, or control characters"
            ));
        }

        for param in extract_url_pattern_params(url_pattern) {
            if param.is_empty() || !route_params.contains(&param) {
                errors.push(format!(
                    "{b_prefix}: url_pattern '{safe_pattern}' references undeclared route parameter '{{{param}}}' (not in route '{route_path}')"
                ));
            }
        }
    }

    if let Some(sp) = &backend.strip_prefix {
        if !is_valid_path_prefix(sp) {
            errors.push(format!(
                "{b_prefix}.strip_prefix '{sp}' must start with '/' and must not contain '?', '#', or whitespace"
            ));
        }
    }

    if let Some(ap) = &backend.add_prefix {
        if !is_valid_path_prefix(ap) {
            errors.push(format!(
                "{b_prefix}.add_prefix '{ap}' must start with '/' and must not contain '?', '#', or whitespace"
            ));
        }
    }

    if let Some(m) = &backend.method {
        if Method::from_bytes(m.to_uppercase().as_bytes()).is_err() {
            errors.push(format!("{b_prefix}: invalid HTTP method '{m}'"));
        }
    }

    if let Some(t) = backend.timeout {
        check_duration_bounds(&format!("{b_prefix}.timeout"), t, false, errors);
    }

    if !backend.allow.is_empty() && !backend.deny.is_empty() {
        errors.push(format!(
            "{b_prefix}: cannot set both 'allow' and 'deny' on the same backend"
        ));
    }

    if let Some(target) = &backend.target {
        if !is_valid_field_path(target) {
            errors.push(format!("{b_prefix}.target: invalid field path '{target}'"));
        }
    }

    for path in &backend.allow {
        if !is_valid_field_path(path) {
            errors.push(format!("{b_prefix}.allow: invalid field path '{path}'"));
        }
    }

    for path in &backend.deny {
        if !is_valid_field_path(path) {
            errors.push(format!("{b_prefix}.deny: invalid field path '{path}'"));
        }
    }

    for (from, to) in &backend.mapping {
        if !is_valid_field_path(from) {
            errors.push(format!(
                "{b_prefix}.mapping: invalid source field path '{from}'"
            ));
        }
        if !is_valid_field_path(to) {
            errors.push(format!(
                "{b_prefix}.mapping: invalid target field path '{to}'"
            ));
        }
    }

    validate_header_map(
        &format!("{b_prefix}.extra_headers"),
        &backend.extra_headers,
        errors,
    );
    validate_header_names(
        &format!("{b_prefix}.remove_request_headers"),
        &backend.remove_request_headers,
        false,
        errors,
    );

    if let Some(cb) = &backend.circuit_breaker {
        validate_circuit_breaker(&format!("{b_prefix}.circuit_breaker"), cb, errors);
    }

    for (i, &code) in backend.retry_on_status.iter().enumerate() {
        if !(100..=599).contains(&code) {
            errors.push(format!(
                "{b_prefix}.retry_on_status[{i}] ({code}) must be between 100 and 599"
            ));
        }
    }

    check_duration_bounds(
        &format!("{b_prefix}.retry_backoff"),
        backend.retry_backoff,
        true,
        errors,
    );

    if let Some(rb) = &backend.retry_budget {
        if !rb.ratio.is_finite() || rb.ratio <= 0.0 || rb.ratio > 1.0 {
            errors.push(format!(
                "{b_prefix}.retry_budget.ratio must be a finite number in (0.0, 1.0]"
            ));
        }
    }

    if backend.http1_only && backend.http2_only {
        errors.push(format!(
            "{b_prefix}: cannot set both 'http1_only: true' and 'http2_only: true'"
        ));
    }
    if let Some(d) = backend.connect_timeout {
        check_duration_bounds(&format!("{b_prefix}.connect_timeout"), d, false, errors);
    }
    if let Some(d) = backend.pool_idle_timeout {
        check_duration_bounds(&format!("{b_prefix}.pool_idle_timeout"), d, true, errors);
    }
    if let Some(d) = backend.http2_keep_alive_interval {
        check_duration_bounds(
            &format!("{b_prefix}.http2_keep_alive_interval"),
            d,
            true,
            errors,
        );
    }
    if let Some(d) = backend.http2_keep_alive_timeout {
        check_duration_bounds(
            &format!("{b_prefix}.http2_keep_alive_timeout"),
            d,
            false,
            errors,
        );
    }

    if let Some(tls) = &backend.tls {
        if tls.client_cert_file.is_some() != tls.client_key_file.is_some() {
            errors.push(format!(
                "{b_prefix}.tls: client_cert_file and client_key_file must both be set together for mTLS"
            ));
        }
        if let Some(p) = &tls.ca_file {
            if p.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.ca_file must not be empty"));
            }
        }
        for (i, p) in tls.ca_files.iter().enumerate() {
            if p.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.ca_files[{i}] must not be empty"));
            }
        }
        for (i, pem) in tls.ca_pems.iter().enumerate() {
            if !pem.contains("-----BEGIN ") {
                errors.push(format!(
                    "{b_prefix}.tls.ca_pems[{i}] must contain PEM-encoded certificate data"
                ));
            }
        }
        if let Some(p) = &tls.client_cert_file {
            if p.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.client_cert_file must not be empty"));
            }
        }
        if let Some(p) = &tls.client_key_file {
            if p.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.client_key_file must not be empty"));
            }
        }
        if let Some(sn) = &tls.server_name {
            if sn.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.server_name must not be empty"));
            } else if rustls::pki_types::ServerName::try_from(sn.clone()).is_err() {
                errors.push(format!(
                    "{b_prefix}.tls.server_name '{sn}' is not a valid DNS name or IP"
                ));
            }
        }
    }

    if backend.host_header.is_some() && backend.preserve_host {
        errors.push(format!(
            "{b_prefix}: cannot set both 'host_header' and 'preserve_host: true'"
        ));
    }
    if let Some(hh) = &backend.host_header {
        if hh.trim().is_empty()
            || hh.parse::<http::uri::Authority>().is_err()
            || HeaderValue::from_str(hh).is_err()
        {
            errors.push(format!(
                "{b_prefix}.host_header '{hh}' is not a valid Host value"
            ));
        }
    }

    if let Some(hc) = &backend.health_check {
        if !hc.path.starts_with('/') {
            errors.push(format!(
                "{b_prefix}.health_check.path '{}' must start with '/'",
                crate::config::redact_configured_url(&hc.path)
            ));
        }
        check_duration_bounds(
            &format!("{b_prefix}.health_check.interval"),
            hc.interval,
            false,
            errors,
        );
        check_duration_bounds(
            &format!("{b_prefix}.health_check.timeout"),
            hc.timeout,
            false,
            errors,
        );
        if let Some(ui) = hc.unhealthy_interval {
            check_duration_bounds(
                &format!("{b_prefix}.health_check.unhealthy_interval"),
                ui,
                false,
                errors,
            );
        }
        if let Some(m) = &hc.method {
            if http::Method::from_bytes(m.as_bytes()).is_err() {
                errors.push(format!(
                    "{b_prefix}.health_check.method '{m}' is not a valid HTTP method"
                ));
            }
        }
        if hc.healthy_threshold == 0 {
            errors.push(format!(
                "{b_prefix}.health_check.healthy_threshold must be >= 1"
            ));
        }
        if hc.unhealthy_threshold == 0 {
            errors.push(format!(
                "{b_prefix}.health_check.unhealthy_threshold must be >= 1"
            ));
        }
        if !(100..=599).contains(&hc.expected_status) {
            errors.push(format!(
                "{b_prefix}.health_check.expected_status {} must be between 100 and 599",
                hc.expected_status
            ));
        }
        if let Some(sc) = &hc.scheme {
            if !sc.eq_ignore_ascii_case("http") && !sc.eq_ignore_ascii_case("https") {
                errors.push(format!(
                    "{b_prefix}.health_check.scheme '{sc}' must be 'http' or 'https'"
                ));
            }
        }
        if let Some(port) = hc.port {
            if port == 0 {
                errors.push(format!("{b_prefix}.health_check.port must be >= 1"));
            }
        }
        if let Some(host) = &hc.hostname {
            if host.trim().is_empty()
                || host.parse::<http::uri::Authority>().is_err()
                || HeaderValue::from_str(host).is_err()
            {
                errors.push(format!(
                    "{b_prefix}.health_check.hostname '{host}' is not a valid Host value"
                ));
            }
        }
        for (k, v) in &hc.headers {
            match http::header::HeaderName::from_bytes(k.as_bytes()) {
                Ok(hn) => {
                    if hn == http::header::HOST {
                        let trimmed = v.trim();
                        if trimmed.is_empty() || trimmed.parse::<http::uri::Authority>().is_err() {
                            errors.push(format!(
                                "{b_prefix}.health_check.headers['{k}'] '{v}' is not a valid Host value"
                            ));
                        }
                    }
                }
                Err(_) => {
                    errors.push(format!(
                        "{b_prefix}.health_check.headers key '{k}' is not a valid HTTP header name"
                    ));
                }
            }
            if HeaderValue::from_str(v).is_err() {
                errors.push(format!(
                    "{b_prefix}.health_check.headers['{k}'] is not a valid HTTP header value"
                ));
            }
        }
    }

    if let Some(od) = &backend.outlier_detection {
        if od.consecutive_failures == 0 {
            errors.push(format!(
                "{b_prefix}.outlier_detection.consecutive_failures must be >= 1"
            ));
        }
        check_duration_bounds(
            &format!("{b_prefix}.outlier_detection.base_ejection_time"),
            od.base_ejection_time,
            false,
            errors,
        );
        check_duration_bounds(
            &format!("{b_prefix}.outlier_detection.max_ejection_time"),
            od.max_ejection_time,
            false,
            errors,
        );
        if od.max_ejection_time < od.base_ejection_time {
            errors.push(format!(
                "{b_prefix}.outlier_detection.max_ejection_time must be >= base_ejection_time"
            ));
        }
        if let Some(decay) = od.ejection_decay {
            check_duration_bounds(
                &format!("{b_prefix}.outlier_detection.ejection_decay"),
                decay,
                false,
                errors,
            );
        }
    }
}
