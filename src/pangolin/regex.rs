//! Compact, zero-dependency, memoized pure-Rust regular expression engine
//! supporting Traefik `HostRegexp`, `PathRegexp`, `HeadersRegexp`, `QueryRegexp`,
//! and `replacePathRegex` (`$1`..`$15` / `${1}`..`${15}` capture replacements).
//!
//! Supported syntax:
//! - Anchors: `^`, `$`
//! - Wildcards & character classes: `.`, `[abc]`, `[a-z0-9_-]`, `[^.]`, `\d`, `\D`, `\w`, `\W`, `\s`, `\S`, escaped literals
//! - Quantifiers: `*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}` (greedy and lazy `*?`, `+?`, `??`)
//! - Grouping & alternation: `(...)` (capturing), `(?:...)` (non-capturing), `(?i:...)`, `(?P<name>...)` (Go named capture), `|`
//! - Leading case-insensitive flag: `(?i)`
//!
//! Evaluation uses `(pc, char_index)` visited memoization + a hard instruction & step cap
//! to eliminate both zero-width infinite loops (e.g. `(a?)*b`) and catastrophic backtracking.

const MAX_CAPTURES: usize = 16;
const MAX_PROG_LEN: usize = 4096;
const MAX_STEPS: usize = 200_000;

#[derive(Debug, Clone)]
pub struct SimpleRegex {
    raw: String,
    prog: Vec<Inst>,
    num_groups: usize,
}

#[derive(Debug, Clone)]
enum Inst {
    Char {
        ch: char,
        ci: bool,
    },
    Any,
    Class {
        negated: bool,
        ci: bool,
        items: Vec<ClassItem>,
    },
    StartAnchor,
    EndAnchor,
    Split(usize, usize),
    Jump(usize),
    Save(usize),
    Match,
}

#[derive(Debug, Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

impl ClassItem {
    #[inline]
    fn matches(&self, ch: char, ci: bool) -> bool {
        match *self {
            Self::Single(c) => {
                if ci {
                    ch.eq_ignore_ascii_case(&c)
                } else {
                    ch == c
                }
            }
            Self::Range(lo, hi) => {
                if ch >= lo && ch <= hi {
                    return true;
                }
                if ci && ch.is_ascii_alphabetic() {
                    let alt = if ch.is_ascii_lowercase() {
                        ch.to_ascii_uppercase()
                    } else {
                        ch.to_ascii_lowercase()
                    };
                    return alt >= lo && alt <= hi;
                }
                false
            }
            Self::Digit => ch.is_ascii_digit(),
            Self::NotDigit => !ch.is_ascii_digit(),
            Self::Word => ch.is_ascii_alphanumeric() || ch == '_',
            Self::NotWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
            Self::Space => ch.is_ascii_whitespace(),
            Self::NotSpace => !ch.is_ascii_whitespace(),
        }
    }
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Char {
        ch: char,
        ci: bool,
    },
    Any,
    Class {
        negated: bool,
        ci: bool,
        items: Vec<ClassItem>,
    },
    StartAnchor,
    EndAnchor,
    Seq(Vec<Ast>),
    Alt(Vec<Ast>),
    Group {
        index: Option<usize>,
        body: Box<Ast>,
    },
    Repeat {
        body: Box<Ast>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    next_group: usize,
    ci: bool,
}

impl Parser {
    fn new(pattern: &str, initial_ci: bool) -> Self {
        Self {
            chars: pattern.chars().collect(),
            pos: 0,
            next_group: 1,
            ci: initial_ci,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alt(&mut self) -> Result<Ast, String> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.next();
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Result<Ast, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }
            let atom = self.parse_atom()?;
            let quant = self.parse_quantifier(atom)?;
            items.push(quant);
        }
        match items.len() {
            0 => Ok(Ast::Empty),
            1 => Ok(items.pop().unwrap()),
            _ => Ok(Ast::Seq(items)),
        }
    }

    fn alloc_group(&mut self) -> Option<usize> {
        let g = self.next_group;
        if g < MAX_CAPTURES {
            self.next_group += 1;
            Some(g)
        } else {
            None
        }
    }

    fn parse_atom(&mut self) -> Result<Ast, String> {
        let c = self
            .next()
            .ok_or_else(|| "unexpected end of regex".to_string())?;
        match c {
            '^' => Ok(Ast::StartAnchor),
            '$' => Ok(Ast::EndAnchor),
            '.' => Ok(Ast::Any),
            '(' => self.parse_group(),
            '[' => self.parse_class(),
            '\\' => self.parse_escape_atom(),
            '*' | '+' | '?' => Err(format!(
                "unexpected quantifier '{c}' with nothing to repeat"
            )),
            other => Ok(Ast::Char {
                ch: other,
                ci: self.ci,
            }),
        }
    }

    fn parse_group(&mut self) -> Result<Ast, String> {
        let prev_ci = self.ci;
        let index = if self.peek() == Some('?') {
            self.next(); // consume '?'
            match self.peek() {
                Some(':') => {
                    self.next();
                    None
                }
                Some('P') if self.chars.get(self.pos + 1) == Some(&'<') => {
                    // Go named capture group `(?P<name>...)`
                    self.pos += 2;
                    while let Some(ch) = self.next() {
                        if ch == '>' {
                            break;
                        }
                    }
                    self.alloc_group()
                }
                Some('i') | Some('-') => {
                    // Inline flag `(?i)` / `(?-i)` or scoped `(?i:...)` / `(?-i:...)`
                    let mut enable = true;
                    if self.peek() == Some('-') {
                        self.next();
                        enable = false;
                    }
                    if self.next() != Some('i') {
                        return Err("unsupported inline regex flag".to_string());
                    }
                    match self.peek() {
                        Some(')') => {
                            self.next();
                            self.ci = enable;
                            return Ok(Ast::Empty);
                        }
                        Some(':') => {
                            self.next();
                            self.ci = enable;
                            let body = self.parse_alt()?;
                            self.ci = prev_ci;
                            if self.next() != Some(')') {
                                return Err("unclosed '(?i:...)' group in regex".to_string());
                            }
                            return Ok(Ast::Group {
                                index: None,
                                body: Box::new(body),
                            });
                        }
                        _ => return Err("unsupported inline regex flag syntax".to_string()),
                    }
                }
                _ => return Err("unsupported '(?...)' regex group".to_string()),
            }
        } else {
            self.alloc_group()
        };

        let body = self.parse_alt()?;
        self.ci = prev_ci;
        if self.next() != Some(')') {
            return Err("unclosed '(' in regex".to_string());
        }
        Ok(Ast::Group {
            index,
            body: Box::new(body),
        })
    }

    fn parse_escape_atom(&mut self) -> Result<Ast, String> {
        let c = self
            .next()
            .ok_or_else(|| "trailing backslash in regex".to_string())?;
        match c {
            'd' => Ok(Ast::Class {
                negated: false,
                ci: self.ci,
                items: vec![ClassItem::Digit],
            }),
            'D' => Ok(Ast::Class {
                negated: false,
                ci: self.ci,
                items: vec![ClassItem::NotDigit],
            }),
            'w' => Ok(Ast::Class {
                negated: false,
                ci: self.ci,
                items: vec![ClassItem::Word],
            }),
            'W' => Ok(Ast::Class {
                negated: false,
                ci: self.ci,
                items: vec![ClassItem::NotWord],
            }),
            's' => Ok(Ast::Class {
                negated: false,
                ci: self.ci,
                items: vec![ClassItem::Space],
            }),
            'S' => Ok(Ast::Class {
                negated: false,
                ci: self.ci,
                items: vec![ClassItem::NotSpace],
            }),
            'n' => Ok(Ast::Char {
                ch: '\n',
                ci: self.ci,
            }),
            'r' => Ok(Ast::Char {
                ch: '\r',
                ci: self.ci,
            }),
            't' => Ok(Ast::Char {
                ch: '\t',
                ci: self.ci,
            }),
            other => Ok(Ast::Char {
                ch: other,
                ci: self.ci,
            }),
        }
    }

    fn read_class_escape(&mut self) -> Result<ClassItem, String> {
        let esc = self
            .next()
            .ok_or_else(|| "unterminated escape in character class".to_string())?;
        Ok(match esc {
            'd' => ClassItem::Digit,
            'D' => ClassItem::NotDigit,
            'w' => ClassItem::Word,
            'W' => ClassItem::NotWord,
            's' => ClassItem::Space,
            'S' => ClassItem::NotSpace,
            'n' => ClassItem::Single('\n'),
            'r' => ClassItem::Single('\r'),
            't' => ClassItem::Single('\t'),
            lit => ClassItem::Single(lit),
        })
    }

    fn parse_class(&mut self) -> Result<Ast, String> {
        let negated = if self.peek() == Some('^') {
            self.next();
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        while let Some(c) = self.next() {
            if c == ']' && !first {
                return Ok(Ast::Class {
                    negated,
                    ci: self.ci,
                    items,
                });
            }
            first = false;
            let start_item = if c == '\\' {
                self.read_class_escape()?
            } else {
                ClassItem::Single(c)
            };

            if let ClassItem::Single(start_ch) = start_item {
                if self.peek() == Some('-')
                    && self.chars.get(self.pos + 1).is_some_and(|&n| n != ']')
                {
                    self.next(); // consume '-'
                    let end_item = match self.next() {
                        Some('\\') => self.read_class_escape()?,
                        Some(ch) => ClassItem::Single(ch),
                        None => return Err("unterminated character class".to_string()),
                    };
                    if let ClassItem::Single(end_ch) = end_item {
                        if end_ch < start_ch {
                            return Err(format!("invalid character range '{start_ch}-{end_ch}'"));
                        }
                        items.push(ClassItem::Range(start_ch, end_ch));
                        continue;
                    } else {
                        return Err("cannot use shorthand class as range endpoint".to_string());
                    }
                }
            }
            items.push(start_item);
        }
        Err("unclosed '[' in regex".to_string())
    }

    fn parse_quantifier(&mut self, atom: Ast) -> Result<Ast, String> {
        let (min, max) = match self.peek() {
            Some('*') => {
                self.next();
                (0, None)
            }
            Some('+') => {
                self.next();
                (1, None)
            }
            Some('?') => {
                self.next();
                (0, Some(1))
            }
            Some('{') => {
                let save = self.pos;
                self.next();
                if let Some((lo, hi)) = self.try_parse_braced_bounds() {
                    (lo, hi)
                } else {
                    self.pos = save;
                    return Ok(atom);
                }
            }
            _ => return Ok(atom),
        };
        let lazy = if self.peek() == Some('?') {
            self.next();
            true
        } else {
            false
        };
        Ok(Ast::Repeat {
            body: Box::new(atom),
            min,
            max,
            lazy,
        })
    }

    fn try_parse_braced_bounds(&mut self) -> Option<(usize, Option<usize>)> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.next();
        }
        if self.pos == start {
            return None;
        }
        let min_str: String = self.chars[start..self.pos].iter().collect();
        let min: usize = min_str.parse().ok()?;
        if min > 1000 {
            return None;
        }
        match self.peek() {
            Some('}') => {
                self.next();
                Some((min, Some(min)))
            }
            Some(',') => {
                self.next();
                if self.peek() == Some('}') {
                    self.next();
                    return Some((min, None));
                }
                let max_start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.next();
                }
                if self.pos == max_start || self.peek() != Some('}') {
                    return None;
                }
                let max_str: String = self.chars[max_start..self.pos].iter().collect();
                let max: usize = max_str.parse().ok()?;
                self.next();
                if max < min || max > 1000 {
                    return None;
                }
                Some((min, Some(max)))
            }
            _ => None,
        }
    }
}

const MAX_COMPILE_STEPS: usize = 32_768;

fn compile_ast(ast: &Ast, prog: &mut Vec<Inst>, steps: &mut usize) -> Result<(), String> {
    *steps += 1;
    if *steps > MAX_COMPILE_STEPS || prog.len() > MAX_PROG_LEN {
        return Err("regex exceeds maximum compiled instruction limit".to_string());
    }
    match ast {
        Ast::Empty => {}
        Ast::Char { ch, ci } => prog.push(Inst::Char { ch: *ch, ci: *ci }),
        Ast::Any => prog.push(Inst::Any),
        Ast::Class { negated, ci, items } => prog.push(Inst::Class {
            negated: *negated,
            ci: *ci,
            items: items.clone(),
        }),
        Ast::StartAnchor => prog.push(Inst::StartAnchor),
        Ast::EndAnchor => prog.push(Inst::EndAnchor),
        Ast::Seq(items) => {
            for item in items {
                compile_ast(item, prog, steps)?;
            }
        }
        Ast::Alt(branches) => {
            if branches.is_empty() {
                return Ok(());
            }
            let mut jump_ends = Vec::with_capacity(branches.len().saturating_sub(1));
            for (idx, branch) in branches.iter().enumerate() {
                let is_last = idx + 1 == branches.len();
                if !is_last {
                    let split_pos = prog.len();
                    prog.push(Inst::Split(0, 0));
                    let left_start = prog.len();
                    compile_ast(branch, prog, steps)?;
                    let jmp_pos = prog.len();
                    prog.push(Inst::Jump(0));
                    jump_ends.push(jmp_pos);
                    let right_start = prog.len();
                    prog[split_pos] = Inst::Split(left_start, right_start);
                } else {
                    compile_ast(branch, prog, steps)?;
                }
            }
            let end = prog.len();
            for j in jump_ends {
                prog[j] = Inst::Jump(end);
            }
        }
        Ast::Group { index, body } => {
            if let Some(g) = *index {
                prog.push(Inst::Save(g * 2));
                compile_ast(body, prog, steps)?;
                prog.push(Inst::Save(g * 2 + 1));
            } else {
                compile_ast(body, prog, steps)?;
            }
        }
        Ast::Repeat {
            body,
            min,
            max,
            lazy,
        } => {
            for _ in 0..*min {
                compile_ast(body, prog, steps)?;
            }
            match max {
                None => {
                    let split_pos = prog.len();
                    prog.push(Inst::Split(0, 0));
                    let body_start = prog.len();
                    compile_ast(body, prog, steps)?;
                    prog.push(Inst::Jump(split_pos));
                    let after = prog.len();
                    prog[split_pos] = if *lazy {
                        Inst::Split(after, body_start)
                    } else {
                        Inst::Split(body_start, after)
                    };
                }
                Some(hi) => {
                    for _ in *min..*hi {
                        let split_pos = prog.len();
                        prog.push(Inst::Split(0, 0));
                        let body_start = prog.len();
                        compile_ast(body, prog, steps)?;
                        let after = prog.len();
                        prog[split_pos] = if *lazy {
                            Inst::Split(after, body_start)
                        } else {
                            Inst::Split(body_start, after)
                        };
                    }
                }
            }
        }
    }
    if prog.len() > MAX_PROG_LEN {
        return Err("regex exceeds maximum compiled instruction limit".to_string());
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ExecFrame {
    State(usize, usize),
    UndoSave(usize, Option<usize>),
}

impl SimpleRegex {
    pub fn new(raw: &str) -> Result<Self, String> {
        let mut parser = Parser::new(raw, false);
        let ast = parser.parse_alt()?;
        if parser.pos < parser.chars.len() {
            return Err(format!(
                "unexpected character '{}' in regex '{raw}'",
                parser.chars[parser.pos]
            ));
        }
        let mut prog = Vec::new();
        let mut compile_steps = 0usize;
        prog.push(Inst::Save(0));
        compile_ast(&ast, &mut prog, &mut compile_steps)?;
        prog.push(Inst::Save(1));
        prog.push(Inst::Match);
        Ok(Self {
            raw: raw.to_string(),
            prog,
            num_groups: parser.next_group,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn is_match(&self, haystack: &str) -> bool {
        self.captures(haystack).is_some()
    }

    pub fn captures(&self, haystack: &str) -> Option<Vec<Option<(usize, usize)>>> {
        let chars: Vec<(usize, char)> = haystack.char_indices().collect();
        self.captures_from_chars(&chars, haystack.len(), 0)
    }

    fn captures_from_chars(
        &self,
        chars: &[(usize, char)],
        byte_len: usize,
        start_char_offset: usize,
    ) -> Option<Vec<Option<(usize, usize)>>> {
        let stride = chars.len() + 1;
        let total_states = self.prog.len().saturating_mul(stride);
        let mut visited = vec![0u64; total_states.div_ceil(64)];
        let mut dirty_words = Vec::new();
        let mut stack: Vec<ExecFrame> = Vec::with_capacity(64);
        let mut remaining_steps = MAX_STEPS;
        self.captures_from_chars_with_buf(
            chars,
            byte_len,
            start_char_offset,
            stride,
            &mut visited,
            &mut dirty_words,
            &mut stack,
            &mut remaining_steps,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn captures_from_chars_with_buf(
        &self,
        chars: &[(usize, char)],
        byte_len: usize,
        start_char_offset: usize,
        stride: usize,
        visited: &mut [u64],
        dirty_words: &mut Vec<usize>,
        stack: &mut Vec<ExecFrame>,
        remaining_steps: &mut usize,
    ) -> Option<Vec<Option<(usize, usize)>>> {
        let anchored_start = matches!(self.prog.get(1), Some(Inst::StartAnchor));
        if anchored_start && start_char_offset > 0 {
            return None;
        }
        let max_start = if anchored_start { 0 } else { chars.len() };
        if start_char_offset > max_start {
            return None;
        }

        // Single shared memoization bitset across all `start_ci` offsets: because there are no
        // backreferences, a `(pc, ci)` state that failed to reach `Inst::Match` from an earlier
        // offset can never reach `Inst::Match` from a later offset -> guaranteed O(P * N) time
        // and a single heap allocation per search!
        for start_ci in start_char_offset..=max_start {
            let mut slots = [None; MAX_CAPTURES * 2];
            stack.clear();
            if self.exec_at(
                chars,
                byte_len,
                start_ci,
                stride,
                visited,
                dirty_words,
                stack,
                &mut slots,
                remaining_steps,
            ) {
                let mut groups = Vec::with_capacity(self.num_groups);
                for g in 0..self.num_groups {
                    groups.push(slots[g * 2].zip(slots[g * 2 + 1]));
                }
                return Some(groups);
            }
            if *remaining_steps == 0 {
                return None;
            }
        }
        None
    }

    /// Replace all non-overlapping matches in `haystack` (matching Traefik Go `ReplaceAllString`)
    /// supporting `$0`..`$15`, `${1}`..`${15}`, and `$$`. Returns `None` if nothing matched.
    pub fn replace_all(&self, haystack: &str, replacement: &str) -> Option<String> {
        self.replace_all_with_source(haystack, haystack, None, replacement)
    }

    /// Match against `match_haystack` (e.g. `%2F`-decoded path) while slicing unmatched segments
    /// and capture groups (`$1..$N`) from `source_haystack` using `byte_map` (length
    /// `match_haystack.len() + 1`), preserving raw encodings such as `%2F` in captured remainders.
    pub fn replace_all_mapped(
        &self,
        match_haystack: &str,
        source_haystack: &str,
        byte_map: &[usize],
        replacement: &str,
    ) -> Option<String> {
        self.replace_all_with_source(match_haystack, source_haystack, Some(byte_map), replacement)
    }

    fn replace_all_with_source(
        &self,
        haystack: &str,
        source: &str,
        byte_map: Option<&[usize]>,
        replacement: &str,
    ) -> Option<String> {
        let chars: Vec<(usize, char)> = haystack.char_indices().collect();
        let stride = chars.len() + 1;
        let total_states = self.prog.len().saturating_mul(stride);
        let mut visited = vec![0u64; total_states.div_ceil(64)];
        let mut dirty_words: Vec<usize> = Vec::with_capacity(64);
        let mut stack: Vec<ExecFrame> = Vec::with_capacity(64);
        let mut remaining_steps = MAX_STEPS;

        let mut out = String::new();
        let mut last_byte_end = 0usize;
        let mut search_ci = 0usize;
        let mut matched_any = false;
        let mut last_match_nonempty = false;
        let map_off = |off: usize| byte_map.map_or(off, |m| m[off]);

        while search_ci <= chars.len() && remaining_steps > 0 {
            let Some(caps) = self.captures_from_chars_with_buf(
                &chars,
                haystack.len(),
                search_ci,
                stride,
                &mut visited,
                &mut dirty_words,
                &mut stack,
                &mut remaining_steps,
            ) else {
                break;
            };
            // Reset only words actually dirtied during this match (O(steps), never O(M * N * P))
            for w in dirty_words.drain(..) {
                visited[w] = 0;
            }
            let Some((m_start, m_end)) = caps.first().copied().flatten() else {
                break;
            };
            // Go RE2 parity: skip a zero-length match immediately following a non-empty match
            // at the exact same byte position (e.g. `a*` over `"ab"` -> `"XbX"`, not `"XXbX"`).
            if m_start == m_end && last_match_nonempty && m_start == last_byte_end {
                if search_ci >= chars.len() {
                    break;
                }
                search_ci += 1;
                last_match_nonempty = false;
                continue;
            }
            matched_any = true;
            out.push_str(&source[map_off(last_byte_end)..map_off(m_start)]);
            if let Some(map) = byte_map {
                let mapped_caps: Vec<Option<(usize, usize)>> = caps
                    .iter()
                    .map(|c| c.map(|(s, e)| (map[s], map[e])))
                    .collect();
                expand_replacement(source, replacement, &mapped_caps, &mut out);
            } else {
                expand_replacement(source, replacement, &caps, &mut out);
            }
            last_byte_end = m_end;

            let end_ci = chars
                .binary_search_by_key(&m_end, |&(b, _)| b)
                .unwrap_or_else(|i| i);
            if m_end == m_start {
                last_match_nonempty = false;
                if end_ci >= chars.len() {
                    break;
                }
                search_ci = end_ci + 1;
            } else {
                last_match_nonempty = true;
                search_ci = end_ci;
            }
        }

        if !matched_any {
            return None;
        }
        out.push_str(&source[map_off(last_byte_end)..]);
        Some(out)
    }

    /// Backwards-compatible alias for single-pass replacement when caller expects first match.
    pub fn replace_first(&self, haystack: &str, replacement: &str) -> Option<String> {
        let caps = self.captures(haystack)?;
        let (m_start, m_end) = caps.first().copied().flatten()?;
        let mut out = String::with_capacity(haystack.len() + replacement.len());
        out.push_str(&haystack[..m_start]);
        expand_replacement(haystack, replacement, &caps, &mut out);
        out.push_str(&haystack[m_end..]);
        Some(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_at(
        &self,
        chars: &[(usize, char)],
        byte_len: usize,
        start_ci: usize,
        stride: usize,
        visited: &mut [u64],
        dirty_words: &mut Vec<usize>,
        stack: &mut Vec<ExecFrame>,
        slots: &mut [Option<usize>; MAX_CAPTURES * 2],
        remaining_steps: &mut usize,
    ) -> bool {
        stack.push(ExecFrame::State(0, start_ci));

        while let Some(frame) = stack.pop() {
            match frame {
                ExecFrame::UndoSave(slot, prev) => {
                    slots[slot] = prev;
                }
                ExecFrame::State(mut pc, mut ci) => loop {
                    if *remaining_steps == 0 {
                        return false;
                    }
                    *remaining_steps -= 1;

                    let state_idx = pc * stride + ci;
                    let word_idx = state_idx >> 6;
                    let word = &mut visited[word_idx];
                    let bit = 1u64 << (state_idx & 63);
                    if (*word & bit) != 0 {
                        break;
                    }
                    if *word == 0 {
                        dirty_words.push(word_idx);
                    }
                    *word |= bit;

                    match &self.prog[pc] {
                        Inst::Match => return true,
                        Inst::StartAnchor => {
                            if ci != 0 {
                                break;
                            }
                            pc += 1;
                        }
                        Inst::EndAnchor => {
                            if ci != chars.len() {
                                break;
                            }
                            pc += 1;
                        }
                        Inst::Char {
                            ch: expected,
                            ci: is_ci,
                        } => {
                            let Some(&(_, ch)) = chars.get(ci) else {
                                break;
                            };
                            let ok = if *is_ci {
                                ch.eq_ignore_ascii_case(expected)
                            } else {
                                ch == *expected
                            };
                            if !ok {
                                break;
                            }
                            ci += 1;
                            pc += 1;
                        }
                        Inst::Any => {
                            let Some(&(_, ch)) = chars.get(ci) else {
                                break;
                            };
                            if ch == '\n' {
                                break;
                            }
                            ci += 1;
                            pc += 1;
                        }
                        Inst::Class {
                            negated,
                            ci: is_ci,
                            items,
                        } => {
                            let Some(&(_, ch)) = chars.get(ci) else {
                                break;
                            };
                            let matched = items.iter().any(|it| it.matches(ch, *is_ci));
                            if matched == *negated {
                                break;
                            }
                            ci += 1;
                            pc += 1;
                        }
                        Inst::Jump(target) => {
                            pc = *target;
                        }
                        Inst::Split(a, b) => {
                            stack.push(ExecFrame::State(*b, ci));
                            pc = *a;
                        }
                        Inst::Save(slot) => {
                            let byte_pos = chars.get(ci).map(|&(b, _)| b).unwrap_or(byte_len);
                            let prev = slots[*slot];
                            slots[*slot] = Some(byte_pos);
                            stack.push(ExecFrame::UndoSave(*slot, prev));
                            pc += 1;
                        }
                    }
                },
            }
        }
        false
    }
}

fn expand_replacement(
    haystack: &str,
    replacement: &str,
    caps: &[Option<(usize, usize)>],
    out: &mut String,
) {
    let bytes = replacement.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'$' {
                out.push('$');
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'{' {
                if let Some(close_rel) = replacement[i + 2..].find('}') {
                    let inner = &replacement[i + 2..i + 2 + close_rel];
                    if let Ok(idx) = inner.parse::<usize>() {
                        if let Some(Some((gs, ge))) = caps.get(idx) {
                            out.push_str(&haystack[*gs..*ge]);
                        }
                        i = i + 2 + close_rel + 1;
                        continue;
                    }
                }
            } else if bytes[i + 1].is_ascii_digit() {
                let start_d = i + 1;
                let mut end_d = start_d;
                while end_d < bytes.len() && bytes[end_d].is_ascii_digit() {
                    end_d += 1;
                }
                if let Ok(idx) = replacement[start_d..end_d].parse::<usize>() {
                    if let Some(Some((gs, ge))) = caps.get(idx) {
                        out.push_str(&haystack[*gs..*ge]);
                    }
                    i = end_d;
                    continue;
                }
            }
        }
        let ch = replacement[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_pangolin_wildcard_and_named_groups_and_nullable_loops() {
        let sub_only = SimpleRegex::new(r"(?i)^[^.]+\.example\.com$").unwrap();
        assert!(sub_only.is_match("app.example.com"));
        assert!(sub_only.is_match("APP.EXAMPLE.COM"));
        assert!(!sub_only.is_match("example.com"));

        // Go named capture group `(?P<sub...>)` + scoped `(?i:...)`
        let named = SimpleRegex::new(r"^(?P<sub>[^.]+)\.(?i:example)\.com$").unwrap();
        assert!(named.is_match("api.EXAMPLE.com"));

        // Zero-width nullable quantifier `(a?)*b` MUST match "b" without looping
        let nullable = SimpleRegex::new(r"^(a?)*b$").unwrap();
        assert!(nullable.is_match("b"));
        assert!(nullable.is_match("aaab"));
        assert!(!nullable.is_match("aaac"));
    }

    #[test]
    fn replaces_all_occurrences_and_multi_digit_captures() {
        let re = SimpleRegex::new(r"/foo").unwrap();
        assert_eq!(
            re.replace_all("/foo/bar/foo", "/baz").as_deref(),
            Some("/baz/bar/baz")
        );

        let re10 = SimpleRegex::new(r"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)").unwrap();
        assert_eq!(
            re10.replace_all("abcdefghij", "$10-$1").as_deref(),
            Some("j-a")
        );
    }

    #[test]
    fn handles_case_insensitive_ranges_and_compile_limit() {
        let ci_range = SimpleRegex::new(r"(?i)^[0-Z]+$").unwrap();
        assert!(ci_range.is_match("aZ09"));
        assert!(!ci_range.is_match("_"));

        // Nested huge quantifier must fail cleanly at compile time instead of OOMing
        assert!(SimpleRegex::new(r"((a{100}){100})").is_err());

        // Exponential backtracking pattern resolves fast via memoization
        let evil = SimpleRegex::new(r"^(a+)+$").unwrap();
        assert!(!evil.is_match("aaaaaaaaaaaaaaaaaaaaaaaaaaaaab"));
    }
}
