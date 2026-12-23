//! Compact, zero-dependency, memoized pure-Rust regular expression engine
//! supporting Traefik `HostRegexp`, `PathRegexp`, `HeadersRegexp`, `QueryRegexp`,
//! and `replacePathRegex` / `redirectRegex` with Go replacement templates (`$1`, `${name}`, `$$`).
//!
//! Supported syntax:
//! - Anchors: `^`, `$`
//! - Wildcards & character classes: `.`, `[abc]`, `[a-z0-9_-]`, `[^.]`, `\d`, `\D`, `\w`, `\W`, `\s`, `\S`, escaped literals
//! - Quantifiers: `*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}` (greedy and lazy `*?`, `+?`, `??`)
//! - Grouping & alternation: `(...)` (capturing), `(?:...)` (non-capturing), `(?i:...)`, `(?P<name>...)` / `(?<name>...)` (named), `|`
//! - Leading case-insensitive flag: `(?i)`
//!
//! Evaluation follows all alternatives at once, one character at a time, so it takes at most the
//! length of the input times the size of the program. As both can be large, and a router can have many
//! regexes, [`RegexBudget`] limits the work for one request.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;

/// Different groups that a replacement template may refer to. Matching keeps the position of each for
/// every alternative it follows.
const MAX_REFERENCED_GROUPS: usize = 64;
const MAX_PROG_LEN: usize = 4096;
const MAX_REGEX_DEPTH: usize = 64;
const MAX_REPLACE_OUTPUT_FLOOR: usize = 65_536;

/// Steps that one search may take for each byte of its input without using up `MAX_EXTRA_STEPS`.
/// Simple patterns that are not anchored take 3 to 9.
const FREE_STEPS_PER_BYTE: usize = 10;
/// Steps that all searches of a [`RegexBudget`] may take beyond that, so that a few heavy patterns
/// cannot use as much as many simple ones. For rewrites, all steps count.
const MAX_EXTRA_STEPS: usize = 4_000_000;
/// Steps that all searches of a [`RegexBudget`] may take in total. One step takes 2 to 3 ns.
const MAX_STEPS: usize = 40_000_000;
/// What starting a search costs, however short the input is.
const STEPS_PER_SEARCH: usize = 5;

/// Why a rewrite or a decision about a request was given up. This is not the same as no match:
/// treating it so would let a client skip a rewrite or a rule by sending a long input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegexLimit {
    /// The pattern matched, but the result exceeds the output cap.
    OutputTooLong,
    /// The [`RegexBudget`] is used up.
    TooMuchWork,
}

/// The work that matching may still do in one step of handling a request, which blocks the thread. It
/// is counted in steps, one for each instruction followed at one character. When it is used up,
/// nothing matches any more, so check [`RegexBudget::is_exhausted`] before relying on a result.
#[derive(Debug)]
pub struct RegexBudget {
    total: Cell<usize>,
    extra: Cell<usize>,
    /// What `count_for_headers` has taken from `total` and `extra`.
    #[cfg(feature = "pangolin")]
    headers: Cell<(usize, usize)>,
}

impl Default for RegexBudget {
    fn default() -> Self {
        Self {
            total: Cell::new(MAX_STEPS),
            extra: Cell::new(MAX_EXTRA_STEPS),
            #[cfg(feature = "pangolin")]
            headers: Cell::new((0, 0)),
        }
    }
}

impl RegexBudget {
    /// For anything but finding the route, where there are no hundreds of routers to go through.
    pub fn small() -> Self {
        Self {
            total: Cell::new(MAX_EXTRA_STEPS),
            ..Self::default()
        }
    }

    #[inline]
    pub fn is_exhausted(&self) -> bool {
        self.total.get() == 0 || self.extra.get() == 0
    }

    #[inline]
    pub fn spend(&self, steps: usize) {
        self.spend_beyond(steps, 0);
    }

    /// Spend `steps` on going through `len` bytes for one of many rules.
    #[inline]
    pub fn spend_on(&self, steps: usize, len: usize) {
        self.spend_beyond(steps, Self::free_for(len));
    }

    fn free_for(len: usize) -> usize {
        len.saturating_mul(FREE_STEPS_PER_BYTE) + STEPS_PER_SEARCH
    }

    #[inline]
    fn spend_beyond(&self, steps: usize, free: usize) {
        self.total.set(self.total.get().saturating_sub(steps));
        let extra = steps.saturating_sub(free);
        self.extra.set(self.extra.get().saturating_sub(extra));
    }

    /// Steps that one search in `len` bytes may take.
    fn available_for(&self, len: usize) -> usize {
        let extra = self.extra.get().saturating_add(Self::free_for(len));
        self.total.get().min(extra)
    }

    /// Remember what `f` spends as work on header values.
    #[cfg(feature = "pangolin")]
    pub(crate) fn count_for_headers<R>(&self, f: impl FnOnce() -> R) -> R {
        let before = (self.total.get(), self.extra.get());
        let result = f();
        let (total, extra) = self.headers.get();
        self.headers.set((
            total + before.0 - self.total.get(),
            extra + before.1 - self.extra.get(),
        ));
        result
    }

    /// Whether header values, and not the URI, took most of the part of this budget for routing that
    /// has run out.
    #[cfg(feature = "pangolin")]
    pub(crate) fn is_spent_on_headers(&self) -> bool {
        let (total, extra) = self.headers.get();
        match self.extra.get() {
            0 => extra > MAX_EXTRA_STEPS / 2,
            _ => total > (MAX_STEPS - self.total.get()) / 2,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimpleRegex {
    raw: String,
    prog: Vec<Inst>,
    /// Positions that `Inst::Save` stores: start and end of the match, then of each group needed.
    num_slots: usize,
}

/// A regex with the replacement template for its matches, as in Go's `Regexp.ReplaceAllString`.
#[derive(Debug, Clone)]
pub struct RegexReplacer {
    regex: SimpleRegex,
    template: Vec<TemplatePart>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TemplatePart {
    Text(String),
    /// The first slots of the groups with the name used. The first that took part in the match counts.
    Group(Vec<usize>),
}

#[derive(Debug, Clone)]
enum Inst {
    Char { ch: char, ci: bool },
    Any,
    Class(Arc<CharClass>),
    StartAnchor,
    EndAnchor,
    Split(usize, usize),
    Jump(usize),
    Save(usize),
    Match,
}

impl Inst {
    #[inline]
    fn matches(&self, ch: char) -> bool {
        match self {
            Self::Char { ch: expected, ci } => {
                if *ci {
                    ch.eq_ignore_ascii_case(expected)
                } else {
                    ch == *expected
                }
            }
            Self::Any => ch != '\n',
            Self::Class(class) => class.contains(ch),
            _ => false,
        }
    }
}

/// A character class with a lookup that does not depend on the number of its items.
#[derive(Debug)]
struct CharClass {
    /// One bit for each ASCII character.
    ascii: u128,
    /// Sorted ranges of other characters that do not touch each other.
    other: Vec<(char, char)>,
    other_negated: bool,
}

impl CharClass {
    fn new(negated: bool, ci: bool, items: &[ClassItem]) -> Self {
        let mut ascii = 0u128;
        for b in 0..128u8 {
            let listed = items.iter().any(|item| item.matches(char::from(b), ci));
            ascii |= u128::from(listed != negated) << b;
        }
        let mut ranges = Vec::new();
        for item in items {
            match *item {
                ClassItem::Single(c) => ranges.push((c, c)),
                ClassItem::Range(lo, hi) => ranges.push((lo, hi)),
                ClassItem::NotDigit | ClassItem::NotWord | ClassItem::NotSpace => {
                    ranges.push(('\u{80}', char::MAX));
                }
                ClassItem::Digit | ClassItem::Word | ClassItem::Space => {}
            }
        }
        ranges.retain(|(_, hi)| !hi.is_ascii());
        ranges.sort_unstable();
        let mut other: Vec<(char, char)> = Vec::new();
        for (lo, hi) in ranges {
            match other.last_mut() {
                Some((_, end)) if lo <= *end => *end = hi.max(*end),
                _ => other.push((lo, hi)),
            }
        }
        Self {
            ascii,
            other,
            other_negated: negated,
        }
    }

    #[inline]
    fn contains(&self, ch: char) -> bool {
        if ch.is_ascii() {
            return self.ascii >> (ch as u32) & 1 == 1;
        }
        let next = self.other.partition_point(|(lo, _)| *lo <= ch);
        let listed = next > 0 && ch <= self.other[next - 1].1;
        listed != self.other_negated
    }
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
    Class(Arc<CharClass>),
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

impl Ast {
    fn class(negated: bool, ci: bool, items: &[ClassItem]) -> Self {
        Self::Class(Arc::new(CharClass::new(negated, ci, items)))
    }

    /// Whether it can match without consuming a character.
    fn is_nullable(&self) -> bool {
        match self {
            Self::Empty | Self::StartAnchor | Self::EndAnchor => true,
            Self::Char { .. } | Self::Any | Self::Class(_) => false,
            Self::Seq(items) => items.iter().all(Self::is_nullable),
            Self::Alt(branches) => branches.iter().any(Self::is_nullable),
            Self::Group { body, .. } => body.is_nullable(),
            Self::Repeat { body, min, .. } => *min == 0 || body.is_nullable(),
        }
    }
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    /// Name of each group, starting with the whole match.
    groups: Vec<Option<String>>,
    ci: bool,
}

impl Parser {
    fn new(pattern: &str, initial_ci: bool) -> Self {
        Self {
            chars: pattern.chars().collect(),
            pos: 0,
            groups: vec![None],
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

    fn add_group(&mut self, name: Option<String>) -> Option<usize> {
        self.groups.push(name);
        Some(self.groups.len() - 1)
    }

    /// Parse the rest of `(?P<name>` after the `<`.
    fn parse_group_name(&mut self) -> Result<String, String> {
        let mut name = String::new();
        loop {
            match self.next() {
                Some('>') if !name.is_empty() => return Ok(name),
                Some(c) if c.is_ascii_alphanumeric() || c == '_' => name.push(c),
                _ => return Err("invalid group name in regex".to_string()),
            }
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
                    self.pos += 2;
                    let name = self.parse_group_name()?;
                    self.add_group(Some(name))
                }
                Some('<') => {
                    self.next();
                    let name = self.parse_group_name()?;
                    self.add_group(Some(name))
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
            self.add_group(None)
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
            'd' => Ok(Ast::class(false, self.ci, &[ClassItem::Digit])),
            'D' => Ok(Ast::class(false, self.ci, &[ClassItem::NotDigit])),
            'w' => Ok(Ast::class(false, self.ci, &[ClassItem::Word])),
            'W' => Ok(Ast::class(false, self.ci, &[ClassItem::NotWord])),
            's' => Ok(Ast::class(false, self.ci, &[ClassItem::Space])),
            'S' => Ok(Ast::class(false, self.ci, &[ClassItem::NotSpace])),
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
                return Ok(Ast::class(negated, self.ci, &items));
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

/// `slots` holds the first slot of each group whose position is needed.
fn compile_ast(
    ast: &Ast,
    prog: &mut Vec<Inst>,
    steps: &mut usize,
    slots: &HashMap<usize, usize>,
) -> Result<(), String> {
    *steps += 1;
    if *steps > MAX_COMPILE_STEPS || prog.len() > MAX_PROG_LEN {
        return Err("regex exceeds maximum compiled instruction limit".to_string());
    }
    match ast {
        Ast::Empty => {}
        Ast::Char { ch, ci } => prog.push(Inst::Char { ch: *ch, ci: *ci }),
        Ast::Any => prog.push(Inst::Any),
        Ast::Class(class) => prog.push(Inst::Class(Arc::clone(class))),
        Ast::StartAnchor => prog.push(Inst::StartAnchor),
        Ast::EndAnchor => prog.push(Inst::EndAnchor),
        Ast::Seq(items) => {
            for item in items {
                compile_ast(item, prog, steps, slots)?;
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
                    compile_ast(branch, prog, steps, slots)?;
                    let jmp_pos = prog.len();
                    prog.push(Inst::Jump(0));
                    jump_ends.push(jmp_pos);
                    let right_start = prog.len();
                    prog[split_pos] = Inst::Split(left_start, right_start);
                } else {
                    compile_ast(branch, prog, steps, slots)?;
                }
            }
            let end = prog.len();
            for j in jump_ends {
                prog[j] = Inst::Jump(end);
            }
        }
        Ast::Group { index, body } => {
            if let Some(&slot) = index.as_ref().and_then(|index| slots.get(index)) {
                prog.push(Inst::Save(slot));
                compile_ast(body, prog, steps, slots)?;
                prog.push(Inst::Save(slot + 1));
            } else {
                compile_ast(body, prog, steps, slots)?;
            }
        }
        Ast::Repeat {
            body,
            min,
            max,
            lazy,
        } => {
            let split = |enter: usize, leave: usize| match lazy {
                true => Inst::Split(leave, enter),
                false => Inst::Split(enter, leave),
            };
            let Some(max) = max else {
                // As in Go, `x*` is `(x+)?` if `x` can be empty, which decides between matches.
                let is_star = *min == 0;
                let once_or_more = !is_star || body.is_nullable();
                for _ in 1..*min {
                    compile_ast(body, prog, steps, slots)?;
                }
                let skip = prog.len();
                if is_star {
                    prog.push(Inst::Split(0, 0));
                }
                let start = prog.len();
                compile_ast(body, prog, steps, slots)?;
                if once_or_more {
                    let end = prog.len();
                    prog.push(split(start, end + 1));
                } else {
                    prog.push(Inst::Jump(skip));
                }
                if is_star {
                    prog[skip] = split(start, prog.len());
                }
                return Ok(());
            };
            for _ in 0..*min {
                compile_ast(body, prog, steps, slots)?;
            }
            // `x{2,4}` is `xx(x(x)?)?`.
            let mut skips = Vec::new();
            for _ in *min..*max {
                skips.push(prog.len());
                prog.push(Inst::Split(0, 0));
                compile_ast(body, prog, steps, slots)?;
            }
            for skip in skips {
                prog[skip] = split(skip + 1, prog.len());
            }
        }
    }
    if prog.len() > MAX_PROG_LEN {
        return Err("regex exceeds maximum compiled instruction limit".to_string());
    }
    Ok(())
}

const UNSET_SLOT: u32 = u32::MAX;

/// Instructions to go on with at the current position, by priority, each with its own slots.
#[derive(Default)]
struct Threads {
    pcs: Vec<usize>,
    slots: Vec<u32>,
}

impl Threads {
    fn clear(&mut self) {
        self.pcs.clear();
        self.slots.clear();
    }
}

enum Pending {
    Visit(usize),
    /// Undo the `Save` that the instructions visited since then have followed.
    Restore {
        slot: usize,
        value: u32,
    },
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
    curr: Threads,
    next: Threads,
    seen: Vec<u32>,
    pending: Vec<Pending>,
    gen: u32,
    slots: Vec<u32>,
    /// Slots of the match found.
    found: Vec<u32>,
    steps: usize,
}

impl PikeScratch {
    fn next_gen(&mut self) {
        self.gen = self.gen.wrapping_add(1);
        if self.gen == 0 {
            self.seen.fill(0);
            self.gen = 1;
        }
    }

    /// Follow `pc` without consuming input at `pos`, and add what it leads to to `next`.
    fn add_thread(&mut self, prog: &[Inst], pc: usize, pos: usize, len: usize) {
        self.pending.push(Pending::Visit(pc));
        while let Some(pending) = self.pending.pop() {
            let mut pc = match pending {
                Pending::Visit(pc) => pc,
                Pending::Restore { slot, value } => {
                    self.slots[slot] = value;
                    continue;
                }
            };
            while self.seen[pc] != self.gen {
                self.seen[pc] = self.gen;
                self.steps += 1;
                match &prog[pc] {
                    Inst::Jump(target) => pc = *target,
                    Inst::Split(a, b) => {
                        self.pending.push(Pending::Visit(*b));
                        pc = *a;
                    }
                    Inst::Save(slot) => {
                        let value = std::mem::replace(&mut self.slots[*slot], pos as u32);
                        self.pending.push(Pending::Restore { slot: *slot, value });
                        pc += 1;
                    }
                    Inst::StartAnchor if pos == 0 => pc += 1,
                    Inst::EndAnchor if pos == len => pc += 1,
                    Inst::StartAnchor | Inst::EndAnchor => break,
                    Inst::Match | Inst::Char { .. } | Inst::Any | Inst::Class(_) => {
                        self.steps += self.slots.len() / 4;
                        self.next.pcs.push(pc);
                        self.next.slots.extend_from_slice(&self.slots);
                        break;
                    }
                }
            }
        }
    }
}

thread_local! {
    static IS_MATCH_SCRATCH: std::cell::RefCell<IsMatchScratch> =
        std::cell::RefCell::new(IsMatchScratch::default());
    static PIKE_SCRATCH: std::cell::RefCell<PikeScratch> =
        std::cell::RefCell::new(PikeScratch::default());
}

impl SimpleRegex {
    pub fn new(raw: &str) -> Result<Self, String> {
        let (ast, _) = Self::parse(raw)?;
        Self::compile(raw, &ast, &HashMap::new())
    }

    /// Returns the names of the groups, too.
    fn parse(raw: &str) -> Result<(Ast, Vec<Option<String>>), String> {
        let mut parser = Parser::new(raw, false);
        let ast = parser.parse_alt(0)?;
        if parser.pos < parser.chars.len() {
            return Err(format!(
                "unexpected character '{}' in regex '{raw}'",
                parser.chars[parser.pos]
            ));
        }
        Ok((ast, parser.groups))
    }

    fn compile(raw: &str, ast: &Ast, slots: &HashMap<usize, usize>) -> Result<Self, String> {
        let mut prog = Vec::new();
        let mut compile_steps = 0usize;
        prog.push(Inst::Save(0));
        compile_ast(ast, &mut prog, &mut compile_steps, slots)?;
        prog.push(Inst::Save(1));
        prog.push(Inst::Match);
        Ok(Self {
            raw: raw.to_string(),
            prog,
            num_slots: 2 + 2 * slots.len(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    #[cfg(test)]
    pub fn is_match(&self, haystack: &str) -> bool {
        self.is_match_within(haystack, &RegexBudget::default())
    }

    /// Linear-space `O(P)` Thompson NFA match check (zero per-call heap allocations via
    /// streaming `haystack.chars()` and thread-local scratch reuse). `false` if `budget` is used up.
    pub fn is_match_within(&self, haystack: &str, budget: &RegexBudget) -> bool {
        if budget.is_exhausted() {
            return false;
        }
        let mut steps = STEPS_PER_SEARCH;
        let available = budget.available_for(haystack.len());
        let is_match = self.is_match_counting(haystack, available, &mut steps);
        budget.spend_on(steps, haystack.len());
        is_match && !budget.is_exhausted()
    }

    fn is_match_counting(&self, haystack: &str, max_steps: usize, steps: &mut usize) -> bool {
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
                          eps_stack: &mut Vec<usize>,
                          steps: &mut usize|
             -> bool {
                eps_stack.clear();
                eps_stack.push(start_pc);
                while let Some(pc) = eps_stack.pop() {
                    if seen[pc] == g {
                        continue;
                    }
                    seen[pc] = g;
                    *steps += 1;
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
                        Inst::Char { .. } | Inst::Any | Inst::Class(_) => {
                            list.push(pc);
                        }
                    }
                }
                false
            };

            let mut chars = haystack.chars().peekable();
            let g = next_gen(gen, seen);
            // `prog[0]` only saves where the match starts.
            if add_pc(
                &self.prog,
                1,
                true,
                chars.peek().is_none(),
                g,
                curr,
                seen,
                eps_stack,
                steps,
            ) {
                return true;
            }

            while let Some(ch) = chars.next() {
                // Classes look up other characters than ASCII in a list.
                let steps_per_inst = if ch.is_ascii() { 1 } else { 4 };
                *steps += 1 + steps_per_inst * curr.len();
                if *steps > max_steps {
                    return false;
                }
                let at_end_after = chars.peek().is_none();
                let g = next_gen(gen, seen);
                next.clear();

                for &pc in curr.iter() {
                    let matched = self.prog[pc].matches(ch);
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
                            steps,
                        )
                    {
                        return true;
                    }
                }

                if !anchored_start
                    && add_pc(
                        &self.prog,
                        1,
                        false,
                        at_end_after,
                        g,
                        next,
                        seen,
                        eps_stack,
                        steps,
                    )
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

    /// Start and end of the leftmost match, chosen among several as Go and Perl do.
    pub fn find(
        &self,
        haystack: &str,
        budget: &RegexBudget,
    ) -> Result<Option<(usize, usize)>, RegexLimit> {
        PIKE_SCRATCH.with(|cell| {
            let scratch = &mut *cell.borrow_mut();
            let found = self.search(haystack, 0, scratch, budget)?;
            Ok(found.then(|| (scratch.found[0] as usize, scratch.found[1] as usize)))
        })
    }

    /// Linear-space `O(P)` PikeVM simulation with exact Go RE2 / Perl leftmost-first capture
    /// semantics. Looks for a match from the byte position `from` on and leaves its slots in
    /// `scratch.found`.
    fn search(
        &self,
        haystack: &str,
        from: usize,
        scratch: &mut PikeScratch,
        budget: &RegexBudget,
    ) -> Result<bool, RegexLimit> {
        let len = haystack.len();
        let anchored_start = matches!(self.prog.get(1), Some(Inst::StartAnchor));
        if anchored_start && from > 0 || len >= UNSET_SLOT as usize {
            return Ok(false);
        }
        let width = self.num_slots;
        if scratch.seen.len() < self.prog.len() {
            scratch.seen.resize(self.prog.len(), 0);
        }
        scratch.slots.clear();
        scratch.slots.resize(width, UNSET_SLOT);
        scratch.next.clear();
        scratch.next_gen();
        scratch.add_thread(&self.prog, 0, from, len);

        let mut found = false;
        let mut pos = from;
        loop {
            budget.spend(std::mem::take(&mut scratch.steps) + 1);
            if budget.is_exhausted() {
                return Err(RegexLimit::TooMuchWork);
            }
            let mut curr = std::mem::take(&mut scratch.curr);
            std::mem::swap(&mut curr, &mut scratch.next);
            scratch.next.clear();
            scratch.next_gen();
            let ch = haystack[pos..].chars().next();
            let next_pos = pos + ch.map_or(0, char::len_utf8);
            if ch.is_some_and(|ch| !ch.is_ascii()) {
                // Classes look up other characters than ASCII in a list.
                scratch.steps += curr.pcs.len();
            }
            for (i, &pc) in curr.pcs.iter().enumerate() {
                let slots = &curr.slots[i * width..][..width];
                let inst = &self.prog[pc];
                if matches!(inst, Inst::Match) {
                    scratch.found.clear();
                    scratch.found.extend_from_slice(slots);
                    found = true;
                    break;
                }
                if ch.is_some_and(|ch| inst.matches(ch)) {
                    scratch.slots.copy_from_slice(slots);
                    scratch.add_thread(&self.prog, pc + 1, next_pos, len);
                }
            }
            if !found && !anchored_start && ch.is_some() {
                scratch.slots.fill(UNSET_SLOT);
                scratch.add_thread(&self.prog, 0, next_pos, len);
            }
            scratch.curr = curr;
            let is_done = scratch.next.pcs.is_empty() && (found || anchored_start);
            if ch.is_none() || is_done {
                budget.spend(std::mem::take(&mut scratch.steps));
                return Ok(found);
            }
            pos = next_pos;
        }
    }
}

impl RegexReplacer {
    pub fn new(pattern: &str, template: &str) -> Result<Self, String> {
        let (ast, groups) = SimpleRegex::parse(pattern)?;
        let mut slots = HashMap::new();
        let template = parse_template(template, &groups, &mut slots)?;
        Ok(Self {
            regex: SimpleRegex::compile(pattern, &ast, &slots)?,
            template,
        })
    }

    /// Replace all non-overlapping matches in `haystack`. Returns `Ok(None)` if nothing matched.
    pub fn replace_all(
        &self,
        haystack: &str,
        budget: &RegexBudget,
    ) -> Result<Option<String>, RegexLimit> {
        self.replace_all_with_source(haystack, haystack, None, budget)
    }

    /// Match against `match_haystack` (e.g. `%2F`-decoded path) while slicing unmatched segments
    /// and groups from `source_haystack` using `byte_map` (length `match_haystack.len() + 1`),
    /// preserving raw encodings such as `%2F` in captured remainders.
    pub fn replace_all_mapped(
        &self,
        match_haystack: &str,
        source_haystack: &str,
        byte_map: &[usize],
        budget: &RegexBudget,
    ) -> Result<Option<String>, RegexLimit> {
        self.replace_all_with_source(match_haystack, source_haystack, Some(byte_map), budget)
    }

    fn replace_all_with_source(
        &self,
        haystack: &str,
        source: &str,
        byte_map: Option<&[usize]>,
        budget: &RegexBudget,
    ) -> Result<Option<String>, RegexLimit> {
        let max_out_bytes = source.len().saturating_mul(4).max(MAX_REPLACE_OUTPUT_FLOOR);
        let source_between = |start: usize, end: usize| {
            let map = |at: usize| byte_map.map_or(at, |map| map[at]);
            &source[map(start)..map(end)]
        };
        let mut out = String::new();
        let mut push = |text: &str| {
            if out.len().saturating_add(text.len()) > max_out_bytes {
                return Err(RegexLimit::OutputTooLong);
            }
            out.push_str(text);
            Ok(())
        };
        let after_char = |at: usize| at + haystack[at..].chars().next().map_or(1, char::len_utf8);

        let mut last_end = 0usize;
        let mut from = 0usize;
        let mut matched_any = false;
        let mut last_match_nonempty = false;
        PIKE_SCRATCH.with(|cell| {
            let scratch = &mut *cell.borrow_mut();
            while from <= haystack.len() && self.regex.search(haystack, from, scratch, budget)? {
                let (start, end) = (scratch.found[0] as usize, scratch.found[1] as usize);
                // Go RE2 parity: skip a zero-length match immediately following a non-empty match
                // at the exact same byte position (e.g. `a*` over `"ab"` -> `"XbX"`, not `"XXbX"`).
                if start == end && last_match_nonempty && start == last_end {
                    last_match_nonempty = false;
                    from = after_char(from);
                    continue;
                }
                matched_any = true;
                budget.spend(self.template.len());
                push(source_between(last_end, start))?;
                for part in &self.template {
                    match part {
                        TemplatePart::Text(text) => push(text)?,
                        TemplatePart::Group(slots) => {
                            let positions = |&slot: &usize| {
                                let (start, end) = (scratch.found[slot], scratch.found[slot + 1]);
                                (start != UNSET_SLOT && end != UNSET_SLOT)
                                    .then_some((start as usize, end as usize))
                            };
                            if let Some((start, end)) = slots.iter().find_map(positions) {
                                push(source_between(start, end))?;
                            }
                        }
                    }
                }
                last_end = end;
                last_match_nonempty = end > start;
                from = if last_match_nonempty {
                    end
                } else {
                    after_char(end)
                };
            }
            Ok(())
        })?;
        if !matched_any {
            return Ok(None);
        }
        push(source_between(last_end, haystack.len()))?;
        Ok(Some(out))
    }
}

/// Parse a replacement template by the rules of Go's `Regexp.Expand`. `$name` takes as many letters,
/// digits and underscores as follow, so `$1x` is `${1x}` and not `${1}x`. Names and numbers that the
/// regex does not have stand for nothing, and a `$` that no name follows for itself. Assigns the slots
/// of the groups used, which `slots` maps.
fn parse_template(
    template: &str,
    groups: &[Option<String>],
    slots: &mut HashMap<usize, usize>,
) -> Result<Vec<TemplatePart>, String> {
    let mut named: HashMap<&str, Vec<usize>> = HashMap::new();
    for (group, name) in groups.iter().enumerate() {
        if let Some(name) = name {
            named.entry(name).or_default().push(group);
        }
    }
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('$') {
        text.push_str(before);
        if let Some(after) = after.strip_prefix('$') {
            text.push('$');
            rest = after;
            continue;
        }
        let Some((name, after)) = parse_reference(after)? else {
            text.push('$');
            rest = after;
            continue;
        };
        rest = after;
        let is_number = (name == "0" || !name.starts_with('0'))
            && name.len() <= 9
            && name.bytes().all(|b| b.is_ascii_digit());
        let used: Vec<usize> = if is_number {
            let group = name.parse().ok();
            group.filter(|g| *g < groups.len()).into_iter().collect()
        } else {
            named.get(name).cloned().unwrap_or_default()
        };
        if used.is_empty() {
            continue;
        }
        if !text.is_empty() {
            parts.push(TemplatePart::Text(std::mem::take(&mut text)));
        }
        let mut slot_of = |group: usize| match group {
            0 => 0,
            _ => {
                let next = 2 + 2 * slots.len();
                *slots.entry(group).or_insert(next)
            }
        };
        parts.push(TemplatePart::Group(
            used.into_iter().map(&mut slot_of).collect(),
        ));
        if slots.len() > MAX_REFERENCED_GROUPS {
            return Err(format!(
                "replacement refers to more than {MAX_REFERENCED_GROUPS} different groups"
            ));
        }
    }
    text.push_str(rest);
    if !text.is_empty() {
        parts.push(TemplatePart::Text(text));
    }
    Ok(parts)
}

/// Split `name` or `{name}` off the start of `text`, which follows a `$`. `None` if there is none.
fn parse_reference(text: &str) -> Result<Option<(&str, &str)>, String> {
    let (braced, text) = match text.strip_prefix('{') {
        Some(text) => (true, text),
        None => (false, text),
    };
    let end = text
        .find(|c: char| !c.is_alphanumeric() && c != '_')
        .unwrap_or(text.len());
    let (name, rest) = text.split_at(end);
    // Which of them are letters or digits is a matter of Unicode tables that are not available here,
    // and no group has such a name.
    if !name.is_ascii() {
        return Err(format!(
            "unsupported character after '$' in replacement: '{name}'; write '${{1}}' to separate a group from the text after it"
        ));
    }
    if name.is_empty() {
        return Ok(None);
    }
    Ok(match braced {
        true => rest.strip_prefix('}').map(|rest| (name, rest)),
        false => Some((name, rest)),
    })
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
        assert_eq!(replace("/foo", "/baz", "/foo/bar/foo"), "/baz/bar/baz");
        let ten = "(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)";
        assert_eq!(replace(ten, "$10-$1", "abcdefghij"), "j-a");
        assert_eq!(replace("$", "/x", "/ab"), "/ab/x");
    }

    fn replace(pattern: &str, template: &str, text: &str) -> String {
        let replacer = RegexReplacer::new(pattern, template).unwrap();
        let budget = RegexBudget::default();
        replacer.replace_all(text, &budget).unwrap().unwrap()
    }

    /// The results are those of `regexp.ReplaceAllString` in Go 1.27.
    #[test]
    #[rustfmt::skip]
    fn replacement_templates_follow_the_rules_of_go() {
        let cases = [
            (r"(a)(b)", r"$1$2", r"ab", r"ab"),
            (r"(a)(b)", r"$1x", r"ab", r""),
            (r"(a)(b)", r"${1}x", r"ab", r"ax"),
            (r"(a)", r"$1abc", r"a", r""),
            (r"(a)", r"$1_", r"a", r""),
            (r"(a)", r"$1-$1", r"a", r"a-a"),
            (r"(a)", r"$1/x", r"a", r"a/x"),
            (r"(a)", r"$0$0", r"a", r"aa"),
            (r"(a)", r"$$1", r"a", r"$1"),
            (r"(a)", r"$$$1", r"a", r"$a"),
            (r"(a)", r"$", r"a", r"$"),
            (r"(a)", r"x$", r"a", r"x$"),
            (r"(a)", r"$ $1", r"a", r"$ a"),
            (r"(a)", r"$-", r"a", r"$-"),
            (r"(a)", r"$/$1", r"a", r"$/a"),
            (r"(a)", r"${1", r"a", r"${1"),
            (r"(a)", r"${}", r"a", r"${}"),
            (r"(a)", r"${1x}", r"a", r""),
            (r"(a)", r"${1-}", r"a", r"${1-}"),
            (r"(a)", r"${ 1}", r"a", r"${ 1}"),
            (r"(a)", r"${", r"a", r"${"),
            (r"(a)", r"{$1}", r"a", r"{a}"),
            (r"(a)", r"${$1}", r"a", r"${a}"),
            (r"(a)", r"[$2]", r"a", r"[]"),
            (r"(a)", r"[$99999999999]", r"a", r"[]"),
            (r"(a)", r"[$01]", r"a", r"[]"),
            (r"(a)", r"[${01}]", r"a", r"[]"),
            (r"(a)", r"[$00]", r"a", r"[]"),
            (r"(a)", r"[$x]", r"a", r"[]"),
            (r"(a)", r"[${x}]", r"a", r"[]"),
            (r"(a)", r"[$_]", r"a", r"[]"),
            (r"(?P<n>a)(?P<m>b)", r"$m$n", r"ab", r"ba"),
            (r"(?P<n>a)(?P<m>b)", r"${m}x${n}", r"ab", r"bxa"),
            (r"(?P<n>a)(?P<m>b)", r"$mx", r"ab", r""),
            (r"(?P<n>a)", r"$1$n", r"a", r"aa"),
            (r"(?P<n>a)", r"$N", r"a", r""),
            (r"(?P<x>a)|(?P<x>b)", r"[$x]", r"ab", r"[a][b]"),
            (r"(?P<x>a)(?P<x>b)", r"[$x]", r"ab", r"[a]"),
            (r"(?P<01>a)", r"[$01]", r"a", r"[a]"),
            (r"(?P<1>a)(b)", r"[$1]", r"ab", r"[a]"),
            (r"(?P<2>a)(b)", r"[$2]", r"ab", r"[b]"),
            (r"(?P<1234567890>a)", r"[$1234567890]", r"a", r"[a]"),
            (r"(?P<123456789>a)", r"[$123456789]", r"a", r"[]"),
            (r"(a)|(b)", r"[$1$2]", r"ab", r"[a][b]"),
            (r"(a)?b", r"[$1]", r"b", r"[]"),
            (r"(?:(a)|b)*", r"[$1]", r"ab", r"[a]"),
            (r"(1)(2)(3)(4)(5)(6)(7)(8)(9)(a)(b)(c)(d)(e)(f)(g)(h)", r"$17-$16-$15-$1", r"123456789abcdefgh", r"h-g-f-1"),
            (r"((((((((((((((((((x))))))))))))))))))", r"$18$19", r"x", r"x"),
            (r"^/foo/(.*)", r"/bar/$1", r"/foo/baz", r"/bar/baz"),
            (r"^https?://www\.(.+)", r"https://${1}", r"http://www.example.com/a?b=c", r"https://example.com/a?b=c"),
            (r"^http://localhost/(.*)", r"http://mydomain/${1}", r"http://localhost/x/y", r"http://mydomain/x/y"),
            (r"^https?://host/(.*)", r"https://new/$1/tail", r"https://host/a", r"https://new/a/tail"),
            (r"^/api/(v[0-9]+)/(.*)", r"/$2/$1", r"/api/v2/users", r"/users/v2"),
            (r"^(https?)://([^/]+)/?$", r"$1://$2/login", r"https://a.example.com/", r"https://a.example.com/login"),
            (r"(?<name>a)", r"$name", r"a", r"a"),
            (r"(?:(a)??)*", r"[$1]", r"ab", r"[]a[]b[]"),
            (r"(a*?|b)*", r"[$0]", r"ab", r"[]a[]b[]"),
            (r"(a|b*)+", r"[$1]", r"abb", r"[bb]"),
            (r"(?:a?){2,3}", r"[$0]", r"aaaa", r"[aaa][a]"),
            (r"(a??){1,2}b", r"[$1]", r"aab", r"[a]"),
            (r"(?:^|b+?a)+c?", r"[$0]", r"bbac", r"[]b[bac]"),
            (r"(?:a+)+?", r"[$0]", r"aaa", r"[aaa]"),
            (r"(ab?){2,}", r"[$1]", r"abaab", r"[ab]"),
            (r"a{0}b", r"[$0]", r"ab", r"a[b]"),
            (r"(a{2,}?)a*", r"[$1]", r"aaaa", r"[aa]"),
        ];
        for (pattern, template, text, expected) in cases {
            assert_eq!(replace(pattern, template, text), expected, "{pattern} {template}");
        }
        // Rules use the first, and rewrites the second. Every pattern here matches its own text.
        let mut results = [0; 2];
        for (pattern, _, own_text, _) in cases {
            let regex = SimpleRegex::new(pattern).unwrap();
            for (_, _, text, _) in cases {
                let is_match = regex.is_match(text);
                let found = regex.find(text, &RegexBudget::default()).unwrap();
                assert_eq!(is_match, found.is_some(), "{pattern} in {text}");
                assert!(is_match || text != own_text, "{pattern} in {text}");
                results[usize::from(is_match)] += 1;
            }
        }
        assert!(results.iter().all(|n| *n > 100), "{results:?}");
    }

    #[test]
    fn replacements_that_cannot_follow_go_are_rejected() {
        let error = |pattern: &str, template: &str| RegexReplacer::new(pattern, template).err();
        // Go decides by Unicode tables whether these belong to the name.
        for template in ["$1\u{e9}", "${\u{e9}}", "$\u{b2}"] {
            assert!(error("(a)", template).unwrap().contains("${1}"));
        }
        assert_eq!(replace("(a)", "${1}\u{e9}$-\u{e9}", "a"), "a\u{e9}$-\u{e9}");

        let groups = "(a)".repeat(MAX_REFERENCED_GROUPS + 1);
        let refs = |n: usize| (1..=n).map(|g| format!("${{{g}}}")).collect::<String>();
        let text = "a".repeat(MAX_REFERENCED_GROUPS + 1);
        assert_eq!(
            replace(&groups, &refs(MAX_REFERENCED_GROUPS), &text).len(),
            MAX_REFERENCED_GROUPS
        );
        let too_many = error(&groups, &refs(MAX_REFERENCED_GROUPS + 1));
        assert!(too_many.unwrap().contains("more than 64 different groups"));

        for pattern in ["(?P<a", "(?P<>a)", "(?P<a-b>a)", "(?<a", "(?<=a)", "(?<!a)"] {
            assert!(SimpleRegex::new(pattern).is_err(), "{pattern}");
        }
    }

    #[test]
    fn overlong_output_is_not_reported_as_no_match() {
        let cap = MAX_REPLACE_OUTPUT_FLOOR;
        let ten = "x".repeat(10);
        let budget = RegexBudget::default();
        let with = |pattern: &str, template: &str| RegexReplacer::new(pattern, template).unwrap();
        let one = with("_", &ten);
        assert_eq!(one.replace_all("abc", &budget), Ok(None));
        let fits = one.replace_all(&"_".repeat(cap / 10), &budget);
        assert_eq!(fits.unwrap().unwrap().len(), cap / 10 * 10);
        let many = one.replace_all(&"_".repeat(cap / 10 + 1), &budget);
        assert_eq!(many, Err(RegexLimit::OutputTooLong), "in a replacement");
        let (kept, large) = ("a".repeat(10_000), "x".repeat(60_000));
        let one_large = with("_", &large);
        let between = one_large.replace_all(&format!("_{kept}_"), &budget);
        assert_eq!(
            between,
            Err(RegexLimit::OutputTooLong),
            "between two matches"
        );
        let tail = one_large.replace_all(&format!("_{kept}"), &budget);
        assert_eq!(tail, Err(RegexLimit::OutputTooLong), "after the last match");

        let all = with("^(.*)$", &"$1".repeat(9));
        assert_eq!(
            all.replace_all(&"a".repeat(8000), &budget),
            Err(RegexLimit::OutputTooLong)
        );
        let map: Vec<usize> = (0..=8000).collect();
        let source = "_".repeat(8000);
        assert_eq!(
            one.replace_all_mapped(&source, &source, &map, &budget),
            Err(RegexLimit::OutputTooLong)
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

    /// Follows about 4,000 alternatives at every character.
    const HEAVY: &str = "(?:a{1000}){4}b";

    fn longest_uri() -> String {
        format!("/{}", "a".repeat(65_533))
    }

    #[test]
    fn the_work_for_one_request_is_bounded() {
        let regex = SimpleRegex::new(HEAVY).unwrap();
        let budget = RegexBudget::default();
        assert!(!regex.is_match_within(&longest_uri(), &budget));
        assert!(budget.is_exhausted());
        // Once it is used up, nothing matches and nothing is even tried.
        let any = SimpleRegex::new("").unwrap();
        assert!(!any.is_match_within("", &budget));
        assert_eq!(any.find("", &budget), Err(RegexLimit::TooMuchWork));
        let mut steps = 0;
        assert!(!regex.is_match_counting(&longest_uri(), 0, &mut steps));
        assert!(steps <= 2 * regex.prog.len(), "{steps}");

        let mut steps = 0;
        regex.is_match_counting(&longest_uri(), MAX_EXTRA_STEPS, &mut steps);
        let limit = MAX_EXTRA_STEPS + 2 * regex.prog.len();
        assert!(steps > MAX_EXTRA_STEPS && steps <= limit, "{steps}");

        for (pattern, template) in [
            (HEAVY, "x"),
            // Goes through the rest of the input after every match.
            ("a(?:.*z)?", "x"),
            // Many parts without output, for every match.
            ("a()", &*"$1${1}".repeat(500)),
        ] {
            let replacer = RegexReplacer::new(pattern, template).unwrap();
            let result = replacer.replace_all(&longest_uri(), &RegexBudget::default());
            assert_eq!(result, Err(RegexLimit::TooMuchWork), "{pattern}");
        }
    }

    #[test]
    fn other_characters_than_ascii_cost_more_in_both_searches() {
        let regex = SimpleRegex::new("[a\u{4e00}]!").unwrap();
        let spent = |text: &str| {
            let (first, second) = (RegexBudget::default(), RegexBudget::default());
            assert!(!regex.is_match_within(text, &first));
            assert_eq!(regex.find(text, &second), Ok(None));
            [first, second].map(|budget| MAX_STEPS - budget.total.get())
        };
        let ascii = spent(&"a".repeat(1000));
        let other = spent(&"\u{4e00}".repeat(1000));
        assert!(other[0] >= ascii[0] + 1000, "{other:?} {ascii:?}");
        assert!(other[1] >= ascii[1] + 1000, "{other:?} {ascii:?}");
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn the_part_of_a_request_that_used_up_the_budget_is_known() {
        // Steps in total and beyond the free ones, on header values and on the URI.
        for (headers, uri, is_headers) in [
            ((30_000_000, 0), (10_000_000, 0), true),
            ((10_000_000, 0), (30_000_000, 0), false),
            ((30_000_000, 1_000_000), (5_000_000, 3_000_000), false),
            ((3_000_000, 3_000_000), (30_000_000, 1_000_000), true),
        ] {
            let budget = RegexBudget::default();
            let spend = |(total, extra): (usize, usize)| {
                budget.spend_beyond(total, total - extra);
            };
            budget.count_for_headers(|| spend(headers));
            assert!(!budget.is_exhausted());
            spend(uri);
            assert!(budget.is_exhausted());
            assert_eq!(
                budget.is_spent_on_headers(),
                is_headers,
                "{headers:?} {uri:?}"
            );
        }
    }

    #[test]
    fn many_simple_searches_may_take_more_than_a_few_heavy_ones() {
        let path = &longest_uri()[..8192];
        for pattern in [
            "/admin",
            "\\.(css|js|png)$",
            "(?i)bot|crawler|spider",
            ".*\\.php",
        ] {
            let regex = SimpleRegex::new(pattern).unwrap();
            let budget = RegexBudget::default();
            for _ in 0..500 {
                assert!(!regex.is_match_within(path, &budget));
            }
            assert_eq!(budget.extra.get(), MAX_EXTRA_STEPS, "{pattern}");
            assert!(!budget.is_exhausted(), "{pattern}");
            // There is an end to it, however simple they are.
            let mut searches = 500;
            while !budget.is_exhausted() {
                regex.is_match_within(path, &budget);
                searches += 1;
            }
            assert!(searches * path.len() <= MAX_STEPS, "{pattern}");
        }
        // Even an empty input is not free.
        let empty = SimpleRegex::new("^$").unwrap();
        let budget = RegexBudget::small();
        let searches = (0..MAX_EXTRA_STEPS).take_while(|_| empty.is_match_within("", &budget));
        assert!(searches.count() <= MAX_EXTRA_STEPS / STEPS_PER_SEARCH);

        let heavy = SimpleRegex::new(HEAVY).unwrap();
        let budget = RegexBudget::default();
        assert!(!heavy.is_match_within(path, &budget));
        assert!(budget.is_exhausted() && budget.total.get() > MAX_STEPS * 4 / 5);
    }

    #[test]
    fn typical_regexes_are_far_from_the_limit_even_for_the_longest_uri() {
        let uris = [
            longest_uri(),
            "/a-1".repeat(16_383),
            "/%C3%A9".repeat(9_362),
        ];
        for pattern in [
            "^/api/(v[0-9]+)/([^/]+)/(.*)$",
            "^(.*)$",
            "/foo",
            "(?i)\\.(?:css|js|png|jpe?g|gif|svg|woff2?)$",
            "^/(?:[a-z0-9-]+/)*[a-z0-9-]+$",
            "(.*)/(.*)/(.*)",
        ] {
            let replacer = RegexReplacer::new(pattern, "/$1").unwrap();
            for uri in &uris {
                let budget = RegexBudget::default();
                replacer.regex.is_match_within(uri, &budget);
                assert!(budget.extra.get() > MAX_EXTRA_STEPS / 2, "{pattern}");
                let budget = RegexBudget::small();
                let _ = replacer.replace_all(uri, &budget);
                assert!(budget.extra.get() > MAX_EXTRA_STEPS / 2, "{pattern}");
            }
        }
    }

    #[test]
    fn character_classes_contain_what_their_items_match() {
        use ClassItem::*;
        let chars = "\0\t\n\x0b\x0c\r +-/09:@AFZ[_`afz{\x7f\u{80}\u{e9}\u{ff}\u{212a}\u{4e00}\u{d7ff}\u{e000}\u{10ffff}";
        let items = [
            Single('a'),
            Single('Z'),
            Single('\u{e9}'),
            Range('0', 'Z'),
            Range('b', '\u{e9}'),
            Range('\u{80}', '\u{ff}'),
            Range('\u{4e00}', '\u{10ffff}'),
            Digit,
            NotDigit,
            Word,
            NotWord,
            Space,
            NotSpace,
        ];
        for subset in 0..1usize << items.len() {
            let some: Vec<_> = (0..items.len())
                .filter(|i| subset >> i & 1 == 1)
                .map(|i| items[i].clone())
                .collect();
            for (negated, ci) in [(false, false), (false, true), (true, false), (true, true)] {
                let class = CharClass::new(negated, ci, &some);
                for ch in chars.chars() {
                    let listed = some.iter().any(|item| item.matches(ch, ci));
                    assert_eq!(class.contains(ch), listed != negated, "{ch:?} {some:?}");
                }
            }
        }
    }
}
