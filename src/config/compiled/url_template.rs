use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamPosition {
    Path,
    Query,
}

#[derive(Debug, Clone)]
pub enum TemplateSegment {
    Literal(String),
    Param {
        name: String,
        position: ParamPosition,
    },
}

/// Clones share all texts.
#[derive(Debug, Clone)]
pub struct CompiledUrlTemplate {
    /// `None` when `url_pattern` is omitted (forward incoming request path verbatim).
    pub(super) segments: Option<Arc<[TemplateSegment]>>,
    has_query: bool,
    /// Normalized leading prefix stripped at a segment boundary (never trailing `'/'`).
    strip_prefix: Option<Arc<str>>,
    /// Normalized prefix prepended after `strip_prefix` (never trailing `'/'`).
    add_prefix: Option<Arc<str>>,
    /// Gateway API `ReplacePrefixMatch` `(matched_prefix, rep_exact, rep_trimmed)`.
    replace_prefix: Option<(Arc<str>, Arc<str>, Arc<str>)>,
}

/// Small stack-allocated UTF-8 buffer that spills to a heap `String` only when `N` bytes are exceeded.
pub(super) enum SmallStr<const N: usize> {
    Inline { buf: [u8; N], len: usize },
    Heap(String),
}

impl<const N: usize> SmallStr<N> {
    #[inline]
    pub(super) fn new() -> Self {
        Self::Inline {
            buf: [0u8; N],
            len: 0,
        }
    }

    #[inline]
    pub(super) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(s) => s.as_bytes(),
        }
    }

    #[inline]
    pub(super) fn as_str(&self) -> &str {
        match self {
            Self::Inline { buf, len } => {
                std::str::from_utf8(&buf[..*len]).expect("SmallStr only contains valid UTF-8")
            }
            Self::Heap(s) => s.as_str(),
        }
    }

    #[inline]
    pub(super) fn push_str(&mut self, s: &str) {
        match self {
            Self::Inline { buf, len } => {
                if s.len() <= N - *len {
                    buf[*len..*len + s.len()].copy_from_slice(s.as_bytes());
                    *len += s.len();
                } else {
                    let cap = (*len).saturating_add(s.len()).max(N.saturating_mul(2));
                    let mut heap = String::with_capacity(cap);
                    let prefix = std::str::from_utf8(&buf[..*len])
                        .expect("SmallStr only contains valid UTF-8");
                    heap.push_str(prefix);
                    heap.push_str(s);
                    *self = Self::Heap(heap);
                }
            }
            Self::Heap(heap) => heap.push_str(s),
        }
    }

    #[inline]
    pub(super) fn push_char(&mut self, c: char) {
        match self {
            Self::Inline { buf, len } if c.is_ascii() && *len < N => {
                buf[*len] = c as u8;
                *len += 1;
                return;
            }
            Self::Heap(heap) => {
                heap.push(c);
                return;
            }
            _ => {}
        }
        let mut tmp = [0u8; 4];
        self.push_str(c.encode_utf8(&mut tmp));
    }

    #[inline]
    pub(super) fn into_uri(self) -> Result<Uri, http::uri::InvalidUri> {
        match self {
            Self::Inline { buf, len } => Uri::try_from(&buf[..len]),
            Self::Heap(s) => Uri::try_from(s),
        }
    }
}

impl<const N: usize> std::fmt::Write for SmallStr<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_str(s);
        Ok(())
    }

    #[inline]
    fn write_char(&mut self, c: char) -> std::fmt::Result {
        self.push_char(c);
        Ok(())
    }
}

pub(super) trait StrSink {
    fn push_str(&mut self, s: &str);
    fn push_char(&mut self, c: char);
    fn as_bytes(&self) -> &[u8];
}

impl StrSink for String {
    #[inline]
    fn push_str(&mut self, s: &str) {
        String::push_str(self, s);
    }

    #[inline]
    fn push_char(&mut self, c: char) {
        String::push(self, c);
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        String::as_bytes(self)
    }
}

impl<const N: usize> StrSink for SmallStr<N> {
    #[inline]
    fn push_str(&mut self, s: &str) {
        SmallStr::push_str(self, s);
    }

    #[inline]
    fn push_char(&mut self, c: char) {
        SmallStr::push_char(self, c);
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        SmallStr::as_bytes(self)
    }
}

pub(super) fn push_percent_encoded<S: StrSink>(out: &mut S, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push_char('%');
    out.push_char(HEX[(b >> 4) as usize] as char);
    out.push_char(HEX[(b & 0x0f) as usize] as char);
}

pub(super) fn append_encoded_param<S: StrSink>(out: &mut S, val: &str, encode_query_delims: bool) {
    for &b in val.as_bytes() {
        let is_query_delim = encode_query_delims && matches!(b, b'&' | b'=' | b'+');
        if is_query_delim
            || matches!(
                b,
                b'?' | b'#'
                    | b' '
                    | b'"'
                    | b'<'
                    | b'>'
                    | b'{'
                    | b'}'
                    | b'|'
                    | b'\\'
                    | b'^'
                    | b'`'
                    | 0x00..=0x1f
                    | 0x7f
                    | 0x80..=0xff
            )
        {
            push_percent_encoded(out, b);
        } else {
            out.push_char(b as char);
        }
    }
}

#[inline]
pub(super) fn append_encoded_query_param<S: StrSink>(out: &mut S, val: &str) {
    append_encoded_param(out, val, true);
}

#[inline]
pub(super) fn append_encoded_path_param<S: StrSink>(out: &mut S, val: &str) {
    append_encoded_param(out, val, false);
}

pub(super) fn normalize_prefix(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim_end_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Apply segment-boundary `strip_prefix` and `add_prefix` to `path_and_query`, appending into `out`.
pub(super) fn apply_path_prefix_rewrites<S: StrSink>(
    path_and_query: &str,
    strip_prefix: Option<&str>,
    add_prefix: Option<&str>,
    out: &mut S,
) {
    if strip_prefix.is_none() && add_prefix.is_none() {
        out.push_str(path_and_query);
        return;
    }

    let (path_only, query_suffix) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };

    let after_strip = if let Some(sp) = strip_prefix {
        if let Some(rest) = path_only.strip_prefix(sp) {
            if rest.is_empty() || rest.starts_with('/') {
                rest
            } else {
                path_only
            }
        } else {
            path_only
        }
    } else {
        path_only
    };

    if let Some(ap) = add_prefix {
        out.push_str(ap);
        if !after_strip.is_empty() {
            if !after_strip.starts_with('/') {
                out.push_char('/');
            }
            out.push_str(after_strip);
        }
    } else if after_strip.is_empty() {
        out.push_char('/');
    } else {
        out.push_str(after_strip);
    }

    if let Some(q) = query_suffix {
        out.push_char('?');
        out.push_str(q);
    }
}

impl CompiledUrlTemplate {
    /// The same for clones.
    #[cfg(all(test, feature = "k8s"))]
    pub(crate) fn shared_id(&self) -> usize {
        let replaced = self.replace_prefix.as_ref();
        replaced.map_or(0, |(matched, ..)| {
            Arc::as_ptr(matched).cast::<u8>() as usize
        })
    }

    pub fn compile(pattern: &str) -> Self {
        Self::compile_with_rewrites(Some(pattern), None, None)
    }

    pub fn compile_with_rewrites(
        pattern: Option<&str>,
        strip_prefix: Option<&str>,
        add_prefix: Option<&str>,
    ) -> Self {
        Self::compile_with_rewrites_and_replace_prefix(pattern, strip_prefix, add_prefix, None)
    }

    pub fn compile_with_rewrites_and_replace_prefix(
        pattern: Option<&str>,
        strip_prefix: Option<&str>,
        add_prefix: Option<&str>,
        replace_prefix: Option<(&str, &str)>,
    ) -> Self {
        let strip_prefix = normalize_prefix(strip_prefix).map(Arc::from);
        let add_prefix = normalize_prefix(add_prefix).map(Arc::from);
        let replace_prefix = replace_prefix.map(|(matched, rep)| {
            let matched_norm = normalize_matched_prefix(matched);
            let rep_exact = if rep.chars().all(|c| c == '/') {
                "/".to_string()
            } else {
                rep.to_string()
            };
            let rep_trimmed = normalize_k8s_prefix(rep);
            (matched_norm.into(), rep_exact.into(), rep_trimmed.into())
        });

        let Some(pattern) = pattern else {
            return Self {
                segments: None,
                has_query: false,
                strip_prefix,
                add_prefix,
                replace_prefix,
            };
        };

        let mut segments = Vec::new();
        let mut cursor = 0;
        let bytes = pattern.as_bytes();
        let mut i = 0;
        let mut in_query = false;

        while i < bytes.len() {
            if bytes[i] == b'?' {
                in_query = true;
            }
            if bytes[i] == b'{' {
                if let Some(end_rel) = pattern[i + 1..].find('}') {
                    if i > cursor {
                        segments.push(TemplateSegment::Literal(pattern[cursor..i].to_string()));
                    }
                    let param_name = pattern[i + 1..i + 1 + end_rel].trim().to_string();
                    segments.push(TemplateSegment::Param {
                        name: param_name,
                        position: if in_query {
                            ParamPosition::Query
                        } else {
                            ParamPosition::Path
                        },
                    });
                    i = i + 1 + end_rel + 1;
                    cursor = i;
                    continue;
                }
            }
            i += 1;
        }

        if cursor < pattern.len() {
            segments.push(TemplateSegment::Literal(pattern[cursor..].to_string()));
        }

        Self {
            has_query: pattern.contains('?'),
            segments: Some(segments.into()),
            strip_prefix,
            add_prefix,
            replace_prefix,
        }
    }

    #[inline]
    pub fn has_params(&self) -> bool {
        match &self.segments {
            None => true,
            Some(segs) => segs
                .iter()
                .any(|s| matches!(s, TemplateSegment::Param { .. })),
        }
    }

    pub fn render(
        &self,
        base_host: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> String {
        self.render_with_path(base_host, "/", params, extra_query)
    }

    pub fn render_with_path(
        &self,
        base_host: &str,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> String {
        let mut out = String::with_capacity(base_host.len() + incoming_path.len().max(64));
        out.push_str(base_host);
        self.render_path_and_query_into(incoming_path, params, extra_query, &mut out);
        out
    }

    #[inline]
    fn render_segments<S: StrSink>(segs: &[TemplateSegment], params: &[(&str, &str)], out: &mut S) {
        for seg in segs {
            match seg {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Param { name, position } => {
                    if let Some((_, val)) = params.iter().find(|(k, _)| *k == name.as_str()) {
                        match position {
                            ParamPosition::Path => append_encoded_path_param(out, val),
                            ParamPosition::Query => append_encoded_query_param(out, val),
                        }
                    }
                }
            }
        }
    }

    fn apply_rewrites_into<S: StrSink>(&self, path_and_query: &str, out: &mut S) {
        if let Some((matched, rep_exact, rep_trimmed)) = &self.replace_prefix {
            let (path_only, query_suffix) = match path_and_query.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (path_and_query, None),
            };
            write_replace_prefix(out, path_only, matched, rep_exact, rep_trimmed);
            if let Some(q) = query_suffix {
                out.push_char('?');
                out.push_str(q);
            }
            return;
        }
        apply_path_prefix_rewrites(
            path_and_query,
            self.strip_prefix.as_deref(),
            self.add_prefix.as_deref(),
            out,
        );
    }

    pub(super) fn render_path_and_query_into<S: StrSink>(
        &self,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
        out: &mut S,
    ) {
        match &self.segments {
            None => {
                self.apply_rewrites_into(incoming_path, out);
            }
            Some(segs) => {
                if self.strip_prefix.is_none()
                    && self.add_prefix.is_none()
                    && self.replace_prefix.is_none()
                {
                    Self::render_segments(segs, params, out);
                } else {
                    let mut rendered_path = SmallStr::<256>::new();
                    Self::render_segments(segs, params, &mut rendered_path);
                    self.apply_rewrites_into(rendered_path.as_str(), out);
                }
            }
        }

        if let Some(q) = extra_query {
            if !q.is_empty() {
                if self.has_query || out.as_bytes().contains(&b'?') {
                    out.push_char('&');
                } else {
                    out.push_char('?');
                }
                out.push_str(q);
            }
        }
    }
}
