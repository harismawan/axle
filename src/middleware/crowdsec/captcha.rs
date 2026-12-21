use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CaptchaProvider {
    Turnstile,
    HCaptcha,
    ReCaptcha,
}

impl CaptchaProvider {
    pub(super) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "turnstile" => Ok(Self::Turnstile),
            "hcaptcha" => Ok(Self::HCaptcha),
            "recaptcha" => Ok(Self::ReCaptcha),
            other => Err(format!(
                "unsupported captchaProvider '{other}'; expected 'turnstile', 'hcaptcha', or 'recaptcha'"
            )),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Turnstile => "turnstile",
            Self::HCaptcha => "hcaptcha",
            Self::ReCaptcha => "recaptcha",
        }
    }

    fn form_field(self) -> &'static str {
        match self {
            Self::Turnstile => "cf-turnstile-response",
            Self::HCaptcha => "h-captcha-response",
            Self::ReCaptcha => "g-recaptcha-response",
        }
    }

    pub(super) fn default_verify_url(self) -> &'static str {
        match self {
            Self::Turnstile => "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            Self::HCaptcha => "https://api.hcaptcha.com/siteverify",
            Self::ReCaptcha => "https://www.google.com/recaptcha/api/siteverify",
        }
    }

    fn script_url(self) -> &'static str {
        match self {
            Self::Turnstile => "https://challenges.cloudflare.com/turnstile/v0/api.js",
            Self::HCaptcha => "https://js.hcaptcha.com/1/api.js",
            Self::ReCaptcha => "https://www.google.com/recaptcha/api.js",
        }
    }

    fn widget_class(self) -> &'static str {
        match self {
            Self::Turnstile => "cf-turnstile",
            Self::HCaptcha => "h-captcha",
            Self::ReCaptcha => "g-recaptcha",
        }
    }
}

pub(super) struct CompiledCaptcha {
    pub(super) provider: CaptchaProvider,
    pub(super) site_key: String,
    pub(super) secret_key: String,
    pub(super) grace_period_secs: u64,
    pub(super) verify_url: String,
    pub(super) custom_html: Option<String>,
    pub(super) hmac_key: hmac::Key,
}

impl CompiledCaptcha {
    pub(super) fn sign_cookie_value(&self, client_ip: IpAddr, expires_unix: u64) -> String {
        let payload = format!("{}|{expires_unix}", client_ip.to_canonical());
        let tag = hmac::sign(&self.hmac_key, payload.as_bytes());
        format!("{expires_unix}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }

    pub(super) fn verify_cookie(&self, client_ip: IpAddr, headers: &http::HeaderMap) -> bool {
        let now_unix = current_unix_secs();
        let canonical = client_ip.to_canonical();
        for hdr in headers.get_all(COOKIE) {
            let Ok(raw) = hdr.to_str() else {
                continue;
            };
            for pair in raw.split(';') {
                let Some((k, v)) = pair.trim().split_once('=') else {
                    continue;
                };
                if k.trim() != CAPTCHA_COOKIE_NAME {
                    continue;
                }
                let val = v.trim();
                let Some((exp_str, sig_b64)) = val.split_once('.') else {
                    continue;
                };
                let Ok(expires_unix) = exp_str.parse::<u64>() else {
                    continue;
                };
                if now_unix >= expires_unix {
                    continue;
                }
                let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes()) else {
                    continue;
                };
                let payload = format!("{canonical}|{expires_unix}");
                if hmac::verify(&self.hmac_key, payload.as_bytes(), &sig_bytes).is_ok() {
                    return true;
                }
            }
        }
        false
    }

    pub(super) fn render_html(&self, redirect_path: &str) -> String {
        let escaped_key = crate::util::html_escape(&self.site_key);
        let escaped_provider = crate::util::html_escape(self.provider.name());
        let escaped_redirect = crate::util::html_escape(redirect_path);
        if let Some(ref tpl) = self.custom_html {
            tpl.replace("{{ .SiteKey }}", &escaped_key)
                .replace("{{.SiteKey}}", &escaped_key)
                .replace("{{ .Provider }}", &escaped_provider)
                .replace("{{.Provider}}", &escaped_provider)
                .replace("{{ .Redirect }}", &escaped_redirect)
                .replace("{{.Redirect}}", &escaped_redirect)
        } else {
            format!(
                r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verification Required</title>
<script src="{script}" async defer></script>
</head>
<body>
<main>
<h1>Please complete the security check</h1>
<form method="POST" action="{redirect}">
<div class="{widget}" data-sitekey="{site_key}"></div>
<button type="submit">Continue</button>
</form>
</main>
</body>
</html>"#,
                script = self.provider.script_url(),
                redirect = escaped_redirect,
                widget = self.provider.widget_class(),
                site_key = escaped_key,
            )
        }
    }
}

pub(super) enum CaptchaOutcome {
    Verified(IncomingReqBody),
    Respond(Response<ProxyBody>),
}

pub(super) fn sanitize_captcha_redirect(uri: &http::Uri) -> String {
    let raw = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    if !raw.starts_with('/')
        || raw.starts_with("//")
        || raw.starts_with("/\\")
        || raw.len() > 2048
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        "/".to_string()
    } else {
        raw.to_string()
    }
}

fn is_form_urlencoded(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .map(str::trim)
                .is_some_and(|mime| mime.eq_ignore_ascii_case("application/x-www-form-urlencoded"))
        })
}

fn parse_form_urlencoded(body: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in body.split(|&b| b == b'&').take(128) {
        if pair.is_empty() {
            continue;
        }
        if let Some(eq) = pair.iter().position(|&b| b == b'=') {
            out.push((
                crate::util::form_urldecode(&pair[..eq]),
                crate::util::form_urldecode(&pair[eq + 1..]),
            ));
        } else {
            out.push((crate::util::form_urldecode(pair), String::new()));
        }
    }
    out
}

async fn read_bounded_incoming_form(
    body: IncomingReqBody,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, &'static str> {
    match body {
        IncomingReqBody::Buffered(b) => {
            if b.len() > max_bytes {
                Err("form body too large")
            } else {
                Ok(b.to_vec())
            }
        }
        IncomingReqBody::Incoming(inc) => {
            read_body_source_with_prefix(&[], AppSecBodySource::Incoming(inc), max_bytes, deadline)
                .await
        }
        IncomingReqBody::PrefixedStream(boxed) => {
            let (prefix, inc) = *boxed;
            read_body_source_with_prefix(
                &prefix,
                AppSecBodySource::Incoming(inc),
                max_bytes,
                deadline,
            )
            .await
        }
        IncomingReqBody::Channel(rx) => {
            read_body_source_with_prefix(&[], AppSecBodySource::Channel(rx), max_bytes, deadline)
                .await
        }
        IncomingReqBody::PrefixedChannel(boxed) => {
            let (prefix, rx) = *boxed;
            read_body_source_with_prefix(
                &prefix,
                AppSecBodySource::Channel(rx),
                max_bytes,
                deadline,
            )
            .await
        }
    }
}

impl CompiledCrowdSec {
    pub(super) async fn handle_captcha(
        &self,
        parts: &http::request::Parts,
        incoming_body: IncomingReqBody,
        client_ip: IpAddr,
        is_tls: bool,
        client: &UpstreamClient,
        deadline: tokio::time::Instant,
    ) -> CaptchaOutcome {
        let Some(ref captcha) = self.captcha else {
            // Fail closed when LAPI returns a captcha decision without captcha configured.
            return CaptchaOutcome::Respond(self.ban_response());
        };

        if captcha.verify_cookie(client_ip, &parts.headers) {
            return CaptchaOutcome::Verified(incoming_body);
        }

        let redirect_path = sanitize_captcha_redirect(&parts.uri);

        if parts.method == Method::POST && is_form_urlencoded(&parts.headers) {
            if let Ok(form_bytes) =
                read_bounded_incoming_form(incoming_body, MAX_CAPTCHA_FORM_BYTES, deadline).await
            {
                let params = parse_form_urlencoded(&form_bytes);
                let field = captcha.provider.form_field();
                if let Some((_, token)) = params
                    .iter()
                    .find(|(k, v)| k == field && !v.trim().is_empty())
                {
                    if self
                        .verify_captcha_token(captcha, token.trim(), client_ip, client, deadline)
                        .await
                    {
                        let expires_unix =
                            current_unix_secs().saturating_add(captcha.grace_period_secs);
                        let cookie_val = captcha.sign_cookie_value(client_ip, expires_unix);
                        let secure_attr = if is_tls { "; Secure" } else { "" };
                        let set_cookie = format!(
                            "{CAPTCHA_COOKIE_NAME}={cookie_val}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure_attr}",
                            captcha.grace_period_secs
                        );
                        let mut builder = Response::builder()
                            .status(StatusCode::FOUND)
                            .header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                        if let Ok(loc) = HeaderValue::from_str(&redirect_path) {
                            builder = builder.header(LOCATION, loc);
                        } else {
                            builder = builder.header(LOCATION, HeaderValue::from_static("/"));
                        }
                        if let Ok(sc) = HeaderValue::from_str(&set_cookie) {
                            builder = builder.header(SET_COOKIE, sc);
                        }
                        let resp = builder.body(full_body(Bytes::new())).unwrap();
                        return CaptchaOutcome::Respond(resp);
                    }
                }
            }
        }

        let html = captcha.render_html(&redirect_path);
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            )
            .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
            .body(full_body(Bytes::from(html)))
            .unwrap();
        CaptchaOutcome::Respond(resp)
    }

    async fn verify_captcha_token(
        &self,
        captcha: &CompiledCaptcha,
        token: &str,
        client_ip: IpAddr,
        client: &UpstreamClient,
        deadline: tokio::time::Instant,
    ) -> bool {
        let Ok(uri) = captcha.verify_url.parse::<http::Uri>() else {
            return false;
        };
        let payload = format!(
            "secret={}&response={}&remoteip={}",
            crate::util::form_urlencode(&captcha.secret_key),
            crate::util::form_urlencode(token),
            crate::util::form_urlencode(&client_ip.to_canonical().to_string()),
        );
        let body_bytes = Bytes::from(payload);
        let body_len = body_bytes.len();
        let mut req = Request::new(UpstreamBody::full(body_bytes));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = uri;
        req.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        req.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(body_len));
        req.headers_mut().insert(
            USER_AGENT,
            HeaderValue::from_static("axle-crowdsec-bouncer/1.0"),
        );

        let now = tokio::time::Instant::now();
        if deadline <= now {
            return false;
        }
        let req_deadline =
            crate::proxy::l7::upstream::deadline_after(now, self.http_timeout).min(deadline);
        let resp = match tokio::time::timeout_at(req_deadline, client.request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                warn!(error = %e, provider = captcha.provider.name(), "CrowdSec captcha verification request failed");
                return false;
            }
            Err(_) => {
                warn!(
                    provider = captcha.provider.name(),
                    "CrowdSec captcha verification timed out"
                );
                return false;
            }
        };

        if !resp.status().is_success() {
            return false;
        }
        let Ok(Ok(raw)) = tokio::time::timeout_at(
            req_deadline,
            crate::proxy::l7::aggregate::read_limited_body(
                resp.into_body(),
                MAX_CAPTCHA_VERIFY_RESP_BYTES,
            ),
        )
        .await
        else {
            return false;
        };

        #[derive(Deserialize)]
        struct VerifyResp {
            #[serde(default)]
            success: bool,
        }
        serde_json::from_slice::<VerifyResp>(&raw).is_ok_and(|v| v.success)
    }
}
