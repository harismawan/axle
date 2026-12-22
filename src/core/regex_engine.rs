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
const MAX_REGEX_DEPTH: usize = 64;
const MAX_REPLACE_OUTPUT_FLOOR: usize = 65_536;

/// The pattern matched, but the result exceeds the output cap. This is not the same as no match:
/// treating it so would let a client skip a rewrite by sending a long input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputTooLong;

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

    fn parse_alt(&mut self, depth: usize) -> Result<Ast, String> {
        if depth > MAX_REGEX_DEPTH {
            return Err("regex nesting depth exceeded limit".to_string());
        }
        let mut branches = vec![self.parse_seq(depth)?];
        while self.peek() == Some('|') {
            self.next();
            branches.push(self.parse_seq(depth)?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_seq(&mut self, depth: usize) -> Result<Ast, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }
            let atom = self.parse_atom(depth)?;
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

    fn parse_atom(&mut self, depth: usize) -> Result<Ast, String> {
        let c = self
            .next()
            .ok_or_else(|| "unexpected end of regex".to_string())?;
        match c {
            '^' => Ok(Ast::StartAnchor),
            '$' => Ok(Ast::EndAnchor),
            '.' => Ok(Ast::Any),
            '(' => self.parse_group(depth + 1),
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

    fn parse_group(&mut self, depth: usize) -> Result<Ast, String> {
        if depth > MAX_REGEX_DEPTH {
            return Err("regex nesting depth exceeded limit".to_string());
        }
        let prev_ci = self.ci;
        let index = if self.peek() == Some('?') {
            self.next();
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
                            let body = self.parse_alt(depth)?;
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

        let body = self.parse_alt(depth)?;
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
            other if other.is_ascii_alphanumeric() => {
                Err(format!("unsupported regex escape '\\{other}'"))
            }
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
            other if other.is_ascii_alphanumeric() => {
                return Err(format!(
                    "unsupported regex character class escape '\\{other}'"
                ));
            }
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
                    self.next();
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
                match self.try_parse_braced_bounds()? {
                    Some((lo, hi)) => (lo, hi),
                    None => {
                        self.pos = save;
                        return Ok(atom);
                    }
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

    fn try_parse_braced_bounds(&mut self) -> Result<Option<(usize, Option<usize>)>, String> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.next();
        }
        if self.pos == start {
            return Ok(None);
        }
        let min_str: String = self.chars[start..self.pos].iter().collect();
        match self.peek() {
            Some('}') => {
                self.next();
                let min: usize = min_str
                    .parse()
                    .map_err(|_| "invalid regex repeat count".to_string())?;
                if min > 1000 {
                    return Err("regex repeat count exceeds limit (1000)".to_string());
                }
                Ok(Some((min, Some(min))))
            }
            Some(',') => {
                self.next();
                if self.peek() == Some('}') {
                    self.next();
                    let min: usize = min_str
                        .parse()
                        .map_err(|_| "invalid regex repeat count".to_string())?;
                    if min > 1000 {
                        return Err("regex repeat count exceeds limit (1000)".to_string());
                    }
                    return Ok(Some((min, None)));
                }
                let max_start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.next();
                }
                if self.pos == max_start || self.peek() != Some('}') {
                    return Ok(None);
                }
                let max_str: String = self.chars[max_start..self.pos].iter().collect();
                self.next();
                let min: usize = min_str
                    .parse()
                    .map_err(|_| "invalid regex repeat count".to_string())?;
                let max: usize = max_str
                    .parse()
                    .map_err(|_| "invalid regex repeat count".to_string())?;
                if min > 1000 || max > 1000 {
                    return Err("regex repeat count exceeds limit (1000)".to_string());
                }
                if max < min {
                    return Err(format!("invalid regex repeat range {{{min},{max}}}"));
                }
                Ok(Some((min, Some(max))))
            }
            _ => Ok(None),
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

const UNSET_SLOT: u32 = u32::MAX;
type CompactSlots = [u32; MAX_CAPTURES * 2];

struct PikeThread {
    pc: usize,
    slots: CompactSlots,
}

#[derive(Default)]
struct IsMatchScratch {
    curr: Vec<usize>,
    next: Vec<usize>,
    seen: Vec<u32>,
    eps_stack: Vec<usize>,
    gen: u32,
}

#[derive(Default)]
struct PikeScratch {
    curr: Vec<PikeThread>,
    next: Vec<PikeThread>,
    seen: Vec<u32>,
    eps_stack: Vec<(usize, CompactSlots)>,
    gen: u32,
}

thread_local! {
    static IS_MATCH_SCRATCH: std::cell::RefCell<IsMatchScratch> =
        std::cell::RefCell::new(IsMatchScratch::default());
}

impl SimpleRegex {
    pub fn new(raw: &str) -> Result<Self, String> {
        let mut parser = Parser::new(raw, false);
        let ast = parser.parse_alt(0)?;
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

    /// Linear-space `O(P)` Thompson NFA match check (zero per-call heap allocations via
    /// streaming `haystack.chars()` and thread-local scratch reuse).
    pub fn is_match(&self, haystack: &str) -> bool {
        let anchored_start = matches!(self.prog.get(1), Some(Inst::StartAnchor));
        let prog_len = self.prog.len();
        IS_MATCH_SCRATCH.with(|cell| {
            let mut sc = cell.borrow_mut();
            sc.curr.clear();
            sc.next.clear();
            sc.eps_stack.clear();
            if sc.seen.len() < prog_len {
                sc.seen.resize(prog_len, 0);
            }
            let IsMatchScratch {
                curr,
                next,
                seen,
                eps_stack,
                gen,
            } = &mut *sc;

            let next_gen = |gen: &mut u32, seen: &mut [u32]| {
                *gen = gen.wrapping_add(1);
                if *gen == 0 {
                    seen.fill(0);
                    *gen = 1;
                }
                *gen
            };

            let add_pc = |prog: &[Inst],
                          start_pc: usize,
                          at_start: bool,
                          at_end: bool,
                          g: u32,
                          list: &mut Vec<usize>,
                          seen: &mut [u32],
                          eps_stack: &mut Vec<usize>|
             -> bool {
                eps_stack.clear();
                eps_stack.push(start_pc);
                while let Some(pc) = eps_stack.pop() {
                    if seen[pc] == g {
                        continue;
                    }
                    seen[pc] = g;
                    match &prog[pc] {
                        Inst::Match => return true,
                        Inst::Jump(target) => eps_stack.push(*target),
                        Inst::Split(a, b) => {
                            eps_stack.push(*b);
                            eps_stack.push(*a);
                        }
                        Inst::Save(_) => eps_stack.push(pc + 1),
                        Inst::StartAnchor => {
                            if at_start {
                                eps_stack.push(pc + 1);
                            }
                        }
                        Inst::EndAnchor => {
                            if at_end {
                                eps_stack.push(pc + 1);
                            }
                        }
                        Inst::Char { .. } | Inst::Any | Inst::Class { .. } => {
                            list.push(pc);
                        }
                    }
                }
                false
            };

            let mut chars = haystack.chars().peekable();
            let g = next_gen(gen, seen);
            if add_pc(
                &self.prog,
                0,
                true,
                chars.peek().is_none(),
                g,
                curr,
                seen,
                eps_stack,
            ) {
                return true;
            }

            while let Some(ch) = chars.next() {
                let at_end_after = chars.peek().is_none();
                let g = next_gen(gen, seen);
                next.clear();

                for &pc in curr.iter() {
                    let matched = match &self.prog[pc] {
                        Inst::Char {
                            ch: expected,
                            ci: is_ci,
                        } => {
                            if *is_ci {
                                ch.eq_ignore_ascii_case(expected)
                            } else {
                                ch == *expected
                            }
                        }
                        Inst::Any => ch != '\n',
                        Inst::Class {
                            negated,
                            ci: is_ci,
                            items,
                        } => items.iter().any(|it| it.matches(ch, *is_ci)) != *negated,
                        _ => false,
                    };
                    if matched
                        && add_pc(
                            &self.prog,
                            pc + 1,
                            false,
                            at_end_after,
                            g,
                            next,
                            seen,
                            eps_stack,
                        )
                    {
                        return true;
                    }
                }

                if !anchored_start
                    && add_pc(&self.prog, 0, false, at_end_after, g, next, seen, eps_stack)
                {
                    return true;
                }

                std::mem::swap(curr, next);
                if curr.is_empty() && anchored_start {
                    break;
                }
            }
            false
        })
    }

    pub fn captures(&self, haystack: &str) -> Option<Vec<Option<(usize, usize)>>> {
        let chars: Vec<(usize, char)> = haystack.char_indices().collect();
        let mut scratch = PikeScratch::default();
        self.pike_captures_from(&chars, haystack.len(), 0, &mut scratch)
    }

    /// Linear-space `O(P)` PikeVM simulation with exact Go RE2 / Perl leftmost-first capture
    /// semantics. Uses compact 128-byte `u32` capture slots and reuses `PikeScratch` across
    /// repeated matches in `replace_all`.
    fn pike_captures_from(
        &self,
        chars: &[(usize, char)],
        byte_len: usize,
        start_char_offset: usize,
        sc: &mut PikeScratch,
    ) -> Option<Vec<Option<(usize, usize)>>> {
        let anchored_start = matches!(self.prog.get(1), Some(Inst::StartAnchor));
        if anchored_start && start_char_offset > 0 {
            return None;
        }
        if start_char_offset > chars.len() || byte_len >= UNSET_SLOT as usize {
            return None;
        }

        let prog_len = self.prog.len();
        sc.curr.clear();
        sc.next.clear();
        sc.eps_stack.clear();
        if sc.seen.len() < prog_len {
            sc.seen.resize(prog_len, 0);
        }
        let PikeScratch {
            curr,
            next,
            seen,
            eps_stack,
            gen,
        } = sc;
        let mut best_match: Option<CompactSlots> = None;

        let add_thread = |prog: &[Inst],
                          start_pc: usize,
                          start_slots: CompactSlots,
                          ci: usize,
                          g: u32,
                          list: &mut Vec<PikeThread>,
                          seen: &mut [u32],
                          eps_stack: &mut Vec<(usize, CompactSlots)>| {
            let byte_pos = chars.get(ci).map(|&(b, _)| b).unwrap_or(byte_len) as u32;
            eps_stack.clear();
            eps_stack.push((start_pc, start_slots));
            while let Some((pc, mut slots)) = eps_stack.pop() {
                if seen[pc] == g {
                    continue;
                }
                seen[pc] = g;
                match &prog[pc] {
                    Inst::Jump(target) => eps_stack.push((*target, slots)),
                    Inst::Split(a, b) => {
                        // Push `b` first so `a` (higher priority) is popped and processed first.
                        eps_stack.push((*b, slots));
                        eps_stack.push((*a, slots));
                    }
                    Inst::Save(slot) => {
                        slots[*slot] = byte_pos;
                        eps_stack.push((pc + 1, slots));
                    }
                    Inst::StartAnchor => {
                        if ci == 0 {
                            eps_stack.push((pc + 1, slots));
                        }
                    }
                    Inst::EndAnchor => {
                        if ci == chars.len() {
                            eps_stack.push((pc + 1, slots));
                        }
                    }
                    Inst::Match | Inst::Char { .. } | Inst::Any | Inst::Class { .. } => {
                        list.push(PikeThread { pc, slots });
                    }
                }
            }
        };

        *gen = gen.wrapping_add(1);
        if *gen == 0 {
            seen.fill(0);
            *gen = 1;
        }
        add_thread(
            &self.prog,
            0,
            [UNSET_SLOT; MAX_CAPTURES * 2],
            start_char_offset,
            *gen,
            curr,
            seen,
            eps_stack,
        );

        for ci in start_char_offset..=chars.len() {
            let cur_ch = chars.get(ci).map(|&(_, ch)| ch);
            *gen = gen.wrapping_add(1);
            if *gen == 0 {
                seen.fill(0);
                *gen = 1;
            }
            next.clear();

            for th in curr.drain(..) {
                match &self.prog[th.pc] {
                    Inst::Match => {
                        best_match = Some(th.slots);
                        break;
                    }
                    Inst::Char {
                        ch: expected,
                        ci: is_ci,
                    } => {
                        let Some(ch) = cur_ch else {
                            continue;
                        };
                        let ok = if *is_ci {
                            ch.eq_ignore_ascii_case(expected)
                        } else {
                            ch == *expected
                        };
                        if ok {
                            add_thread(
                                &self.prog,
                                th.pc + 1,
                                th.slots,
                                ci + 1,
                                *gen,
                                next,
                                seen,
                                eps_stack,
                            );
                        }
                    }
                    Inst::Any => {
                        let Some(ch) = cur_ch else {
                            continue;
                        };
                        if ch != '\n' {
                            add_thread(
                                &self.prog,
                                th.pc + 1,
                                th.slots,
                                ci + 1,
                                *gen,
                                next,
                                seen,
                                eps_stack,
                            );
                        }
                    }
                    Inst::Class {
                        negated,
                        ci: is_ci,
                        items,
                    } => {
                        let Some(ch) = cur_ch else {
                            continue;
                        };
                        if items.iter().any(|it| it.matches(ch, *is_ci)) != *negated {
                            add_thread(
                                &self.prog,
                                th.pc + 1,
                                th.slots,
                                ci + 1,
                                *gen,
                                next,
                                seen,
                                eps_stack,
                            );
                        }
                    }
                    _ => {}
                }
            }

            if best_match.is_none() && !anchored_start && ci < chars.len() {
                add_thread(
                    &self.prog,
                    0,
                    [UNSET_SLOT; MAX_CAPTURES * 2],
                    ci + 1,
                    *gen,
                    next,
                    seen,
                    eps_stack,
                );
            }

            std::mem::swap(curr, next);
            if curr.is_empty() && (best_match.is_some() || anchored_start) {
                break;
            }
        }

        best_match.map(|slots| {
            let mut groups = Vec::with_capacity(self.num_groups);
            for g in 0..self.num_groups {
                let s = slots[g * 2];
                let e = slots[g * 2 + 1];
                if s != UNSET_SLOT && e != UNSET_SLOT {
                    groups.push(Some((s as usize, e as usize)));
                } else {
                    groups.push(None);
                }
            }
            groups
        })
    }

    /// Replace all non-overlapping matches in `haystack` (matching Traefik Go `ReplaceAllString`)
    /// supporting `$0`..`$15`, `${1}`..`${15}`, and `$$`. Returns `Ok(None)` if nothing matched.
    pub fn replace_all(
        &self,
        haystack: &str,
        replacement: &str,
    ) -> Result<Option<String>, OutputTooLong> {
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
    ) -> Result<Option<String>, OutputTooLong> {
        self.replace_all_with_source(match_haystack, source_haystack, Some(byte_map), replacement)
    }

    fn replace_all_with_source(
        &self,
        haystack: &str,
        source: &str,
        byte_map: Option<&[usize]>,
        replacement: &str,
    ) -> Result<Option<String>, OutputTooLong> {
        let chars: Vec<(usize, char)> = haystack.char_indices().collect();
        let max_out_bytes = source.len().saturating_mul(4).max(MAX_REPLACE_OUTPUT_FLOOR);

        let mut out = String::new();
        let mut last_byte_end = 0usize;
        let mut search_ci = 0usize;
        let mut matched_any = false;
        let mut last_match_nonempty = false;
        let map_off = |off: usize| byte_map.map_or(off, |m| m[off]);

        let mut scratch = PikeScratch::default();
        while search_ci <= chars.len() {
            let Some(caps) =
                self.pike_captures_from(&chars, haystack.len(), search_ci, &mut scratch)
            else {
                break;
            };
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
            let prefix = &source[map_off(last_byte_end)..map_off(m_start)];
            if out.len().saturating_add(prefix.len()) > max_out_bytes {
                return Err(OutputTooLong);
            }
            out.push_str(prefix);
            let ok = if let Some(map) = byte_map {
                let mapped_caps: Vec<Option<(usize, usize)>> = caps
                    .iter()
                    .map(|c| c.map(|(s, e)| (map[s], map[e])))
                    .collect();
                expand_replacement_bounded(
                    source,
                    replacement,
                    &mapped_caps,
                    &mut out,
                    max_out_bytes,
                )
            } else {
                expand_replacement_bounded(source, replacement, &caps, &mut out, max_out_bytes)
            };
            if !ok {
                return Err(OutputTooLong);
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
            return Ok(None);
        }
        let tail = &source[map_off(last_byte_end)..];
        if out.len().saturating_add(tail.len()) > max_out_bytes {
            return Err(OutputTooLong);
        }
        out.push_str(tail);
        Ok(Some(out))
    }
}

fn expand_replacement_bounded(
    haystack: &str,
    replacement: &str,
    caps: &[Option<(usize, usize)>],
    out: &mut String,
    max_out_bytes: usize,
) -> bool {
    let bytes = replacement.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'$' {
                if out.len() + 1 > max_out_bytes {
                    return false;
                }
                out.push('$');
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'{' {
                if let Some(close_rel) = replacement[i + 2..].find('}') {
                    let inner = &replacement[i + 2..i + 2 + close_rel];
                    if let Ok(idx) = inner.parse::<usize>() {
                        if let Some(Some((gs, ge))) = caps.get(idx) {
                            let seg = &haystack[*gs..*ge];
                            if out.len().saturating_add(seg.len()) > max_out_bytes {
                                return false;
                            }
                            out.push_str(seg);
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
                        let seg = &haystack[*gs..*ge];
                        if out.len().saturating_add(seg.len()) > max_out_bytes {
                            return false;
                        }
                        out.push_str(seg);
                    }
                    i = end_d;
                    continue;
                }
            }
        }
        let ch = replacement[i..].chars().next().unwrap();
        if out.len().saturating_add(ch.len_utf8()) > max_out_bytes {
            return false;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    true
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
            re.replace_all("/foo/bar/foo", "/baz").unwrap().as_deref(),
            Some("/baz/bar/baz")
        );

        let re10 = SimpleRegex::new(r"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)").unwrap();
        assert_eq!(
            re10.replace_all("abcdefghij", "$10-$1").unwrap().as_deref(),
            Some("j-a")
        );
    }

    #[test]
    fn overlong_output_is_not_reported_as_no_match() {
        let cap = MAX_REPLACE_OUTPUT_FLOOR;
        let one = SimpleRegex::new("_").unwrap();
        let ten = "x".repeat(10);
        assert_eq!(one.replace_all("abc", &ten), Ok(None));
        let fits = one.replace_all(&"_".repeat(cap / 10), &ten);
        assert_eq!(fits.unwrap().unwrap().len(), cap / 10 * 10);
        let many = one.replace_all(&"_".repeat(cap / 10 + 1), &ten);
        assert_eq!(many, Err(OutputTooLong), "in a replacement");
        let (kept, large) = ("a".repeat(10_000), "x".repeat(60_000));
        let between = one.replace_all(&format!("_{kept}_"), &large);
        assert_eq!(between, Err(OutputTooLong), "between two matches");
        let tail = one.replace_all(&format!("_{kept}"), &large);
        assert_eq!(tail, Err(OutputTooLong), "after the last match");

        let all = SimpleRegex::new("^(.*)$").unwrap();
        assert_eq!(
            all.replace_all(&"a".repeat(8000), &"$1".repeat(9)),
            Err(OutputTooLong)
        );
        let map: Vec<usize> = (0..=8000).collect();
        let source = "_".repeat(8000);
        assert_eq!(
            one.replace_all_mapped(&source, &source, &map, &ten),
            Err(OutputTooLong)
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

    #[test]
    fn rejects_unsupported_alphanumeric_escapes_instead_of_literal_miscompile() {
        for bad in [
            r"\A/admin",
            r"/admin\z",
            r"\bword\b",
            r"\x2fadmin",
            r"[\x41-\x5a]",
        ] {
            assert!(
                SimpleRegex::new(bad).is_err(),
                "unsupported escape pattern '{bad}' must fail closed at compile time"
            );
        }
        // Supported escapes and escaped punctuation remain valid
        let ok = SimpleRegex::new(r"^\d+\.example\.com\/[\w\-\.]+$").unwrap();
        assert!(ok.is_match("42.example.com/a-b_1.txt"));
    }

    #[test]
    fn thread_local_seen_resize_never_corrupts_generations() {
        // Run on a fresh thread so IS_MATCH_SCRATCH starts empty and grows across calls.
        std::thread::spawn(|| {
            let short = SimpleRegex::new("a").unwrap();
            assert!(!short.is_match(""));
            let longer = SimpleRegex::new("^ab$").unwrap();
            assert!(longer.is_match("ab"));
            let even_longer = SimpleRegex::new(r"^api\.[a-z0-9-]+\.example\.com$").unwrap();
            assert!(even_longer.is_match("api.prod-1.example.com"));
            assert!(short.is_match("a"));
            assert!(longer.is_match("ab"));
        })
        .join()
        .unwrap();
    }
}
