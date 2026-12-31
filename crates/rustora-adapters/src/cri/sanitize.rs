//! Makes text from the runtime or a registry safe to log (`G2E-DEC-20`).
//!
//! The text is untrusted. Secrets are redacted first and the result is truncated afterwards,
//! so a cut can never expose half of a secret that would otherwise have been recognized.
//! When a value could be either a secret or ordinary text, it is redacted.

use std::fmt;
use std::ops::Range;

const MAX_DETAIL_BYTES: usize = 512;
/// Longer input is cut at a word boundary before scanning, which bounds the work.
const MAX_SCAN_BYTES: usize = 64 * 1024;
const REDACTED: &str = "<redacted>";
const OVERSIZED: &str = "<oversized runtime message removed>";
const REMOVED: &str = "<runtime message removed>";

/// A shorter secret is not cut out of a message, because the gaps would give it away. The
/// whole message is removed instead.
const MIN_CUT_BYTES: usize = 8;
/// So much of a secret at the very end of a message is taken for a secret that was cut off.
const MIN_PARTIAL_BYTES: usize = 4;
/// How often a secret may have been escaped, one time on top of the other.
const MAX_ESCAPES: usize = 4;

/// Words that can follow "bearer" or "basic" in ordinary messages.
const SCHEME_PROSE: [&str; 10] = [
    "auth",
    "authentication",
    "authorization",
    "challenge",
    "credential",
    "credentials",
    "scheme",
    "token",
    "tokens",
    "realm",
];

/// Phrases that follow "token:" or "authorization:" in known runtime and registry messages.
/// Each contains a space, so none can be mistaken for a secret value.
const KEY_PROSE: [&str; 9] = [
    "unexpected status",
    "server message:",
    "failed to ",
    "no basic auth credentials",
    "context deadline exceeded",
    "context canceled",
    "dial tcp",
    "get \"",
    "post \"",
];

/// Schemes whose credential is the next word: `token=Bearer abc`.
const AUTH_SCHEMES: [&str; 7] = [
    "basic",
    "bearer",
    "digest",
    "negotiate",
    "ntlm",
    "token",
    "apikey",
];

/// Removes credentials and control characters from a runtime message and limits it to 512 bytes.
#[must_use]
pub fn sanitize_runtime_detail(raw: &str) -> String {
    let Some(text) = printable_prefix(raw) else {
        return OVERSIZED.to_owned();
    };
    let mut out = Scanner::new(&text).redact();
    out.truncate(out.floor_char_boundary(MAX_DETAIL_BYTES));
    out
}

/// Replaces control characters. Line breaks and tabs become spaces. Others become U+FFFD, so
/// a control character cannot split a secret into a redacted and a visible part.
fn printable_prefix(raw: &str) -> Option<String> {
    Some(
        scanned_prefix(raw)?
            .chars()
            .map(|ch| match ch {
                ch if !ch.is_control() => ch,
                ch if ch.is_whitespace() => ' ',
                _ => '\u{FFFD}',
            })
            .collect(),
    )
}

/// The part of a message that is looked at. `None` if it has no safe place for a cut.
fn scanned_prefix(raw: &str) -> Option<&str> {
    if raw.len() <= MAX_SCAN_BYTES {
        return Some(raw);
    }
    let cut = raw.get(..raw.floor_char_boundary(MAX_SCAN_BYTES))?;
    cut.get(..cut.rfind(char::is_whitespace)?)
}

/// Removes the exact credentials of one call, and then everything that
/// [`sanitize_runtime_detail`] recognizes by its form.
///
/// It finds a credential as it is, inside base64, with URL escapes, and with the backslash
/// escapes of JSON and Go, also when these are combined. It does not find one that was hashed,
/// compressed, split up or changed in case.
#[derive(Default)]
pub(crate) struct Redactor {
    needles: Vec<Needle>,
}

struct Needle {
    bytes: Vec<u8>,
    is_base64: bool,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor").finish_non_exhaustive()
    }
}

impl Redactor {
    /// Removes `secret` from now on, also from the middle of base64 text.
    pub(super) fn hide(&mut self, secret: &[u8]) {
        // Nothing longer fits into a scanned message.
        let secret = secret.get(..MAX_SCAN_BYTES).unwrap_or(secret);
        let trimmed = secret.trim_ascii();
        if trimmed.is_empty() {
            return;
        }
        self.add(secret.to_vec(), false);
        self.add(trimmed.to_vec(), false);
        // Base64 has three forms of the same text, depending on what stands before it.
        for (padding, unclear) in [(0, 0), (1, 2), (2, 3)] {
            let mut data = vec![0; padding];
            data.extend_from_slice(trimmed);
            // Only these characters do not depend on what stands before and after.
            let clear = unclear..data.len() * 4 / 3;
            if let Some(core) = base64(&data).get(clear)
                && core.len() >= MIN_CUT_BYTES
            {
                self.add(core.to_vec(), true);
            }
        }
    }

    /// Removes the base64 form of exactly this text from now on.
    pub(super) fn hide_base64_of(&mut self, text: &[u8]) {
        self.add(base64(text.get(..MAX_SCAN_BYTES).unwrap_or(text)), true);
    }

    fn add(&mut self, bytes: Vec<u8>, is_base64: bool) {
        let known = self
            .needles
            .iter()
            .any(|needle| needle.bytes == bytes && needle.is_base64 == is_base64);
        if !bytes.is_empty() && !known {
            self.needles.push(Needle { bytes, is_base64 });
        }
    }

    /// Makes a message of this call safe to log.
    pub(crate) fn clean(&self, raw: &str) -> String {
        if self.needles.is_empty() {
            return sanitize_runtime_detail(raw);
        }
        let Some(text) = scanned_prefix(raw) else {
            return OVERSIZED.to_owned();
        };
        // The credentials go first. Afterwards the message may be cut anywhere.
        self.cut_out(text)
            .map_or_else(|| REMOVED.to_owned(), |text| sanitize_runtime_detail(&text))
    }

    /// Replaces every credential with the marker. `None` if one is too short for that.
    fn cut_out(&self, text: &str) -> Option<String> {
        let bytes = text.as_bytes();
        let mut found = Vec::new();
        for needle in &self.needles {
            for start in 0..bytes.len() {
                let Some(end) = needle.match_end(bytes, start) else {
                    continue;
                };
                if needle.bytes.len() < MIN_CUT_BYTES {
                    return None;
                }
                found.push(if needle.is_base64 {
                    base64_run(bytes, start..end)
                } else {
                    start..end
                });
            }
        }
        found.sort_by_key(|range| range.start);

        let mut out = String::with_capacity(text.len());
        let mut done = 0;
        for range in found {
            let start = text.floor_char_boundary(range.start);
            if start >= done {
                out.push_str(text.get(done..start)?);
                out.push_str(REDACTED);
            }
            done = done.max(text.ceil_char_boundary(range.end));
        }
        out.push_str(text.get(done..)?);
        Some(out)
    }
}

impl Needle {
    /// Where the credential ends if it starts at `start`, in whatever way it is escaped.
    fn match_end(&self, text: &[u8], start: usize) -> Option<usize> {
        // One text can be read in several ways, for example `%25`. All are followed.
        let mut ends = vec![start];
        for (matched, byte) in self.bytes.iter().enumerate() {
            let mut next = Vec::new();
            for at in &ends {
                self.read_byte(text, *at, *byte, &mut next);
            }
            if next.is_empty() {
                let cut_off = self.bytes.len() >= MIN_CUT_BYTES
                    && matched >= MIN_PARTIAL_BYTES
                    && ends.iter().any(|at| is_cut_off(text, *at));
                return cut_off.then_some(text.len());
            }
            ends = next;
        }
        ends.into_iter().max()
    }

    /// Adds the end of every form of `byte` that starts at `at`.
    fn read_byte(&self, text: &[u8], at: usize, byte: u8, ends: &mut Vec<usize>) {
        let rest = text.get(at..).unwrap_or_default();
        let is_byte = |found: u8| {
            found == byte
                || (self.is_base64 && matches!((byte, found), (b'+', b'-') | (b'/', b'_')))
        };
        let mut add = |len: usize| {
            if !ends.contains(&(at + len)) {
                ends.push(at + len);
            }
        };
        match rest.first() {
            Some(&first) if is_byte(first) || (byte == b' ' && first == b'+') => add(1),
            _ => {}
        }
        if rest.starts_with(b"%") {
            // `%2F`, or `%252F` when it was escaped again.
            for len in (1..).step_by(2).take(MAX_ESCAPES) {
                let digits = rest.get(len..len + 2).unwrap_or_default();
                if hex_byte(digits).is_some_and(is_byte) {
                    add(len + 2);
                }
                if digits != b"25" {
                    break;
                }
            }
        }
        // Each further escape doubles the backslashes.
        let backslashes = rest.iter().take_while(|ch| **ch == b'\\').count();
        for len in 1..=backslashes.min(1 << MAX_ESCAPES) {
            match rest.get(len..).unwrap_or_default() {
                [b'u', b'0', b'0', high, low, ..]
                    if hex_byte(&[*high, *low]).is_some_and(is_byte) =>
                {
                    add(len + 5);
                }
                [b'x', high, low, ..] if hex_byte(&[*high, *low]).is_some_and(is_byte) => {
                    add(len + 3);
                }
                [name, ..] if escaped_char(*name).is_some_and(is_byte) => add(len + 1),
                _ => {}
            }
        }
    }
}

/// True if the text ends here, or in the middle of an escape that starts here.
fn is_cut_off(text: &[u8], at: usize) -> bool {
    match text.get(at..).unwrap_or_default() {
        [] => true,
        [b'%' | b'\\', escape @ ..] => escape.len() < 5,
        _ => false,
    }
}

fn hex_byte(digits: &[u8]) -> Option<u8> {
    let digit = |ch: u8| char::from(ch).to_digit(16);
    let [high, low] = digits else {
        return None;
    };
    u8::try_from(digit(*high)? * 16 + digit(*low)?).ok()
}

/// What a backslash and this character stand for.
const fn escaped_char(name: u8) -> Option<u8> {
    Some(match name {
        b'a' => 0x07,
        b'b' => 0x08,
        b't' => b'\t',
        b'n' => b'\n',
        b'v' => 0x0b,
        b'f' => 0x0c,
        b'r' => b'\r',
        b'"' | b'\'' | b'\\' | b'/' => name,
        _ => return None,
    })
}

/// Extends a match to the whole base64 text around it, which holds the same credential.
fn base64_run(text: &[u8], found: Range<usize>) -> Range<usize> {
    let belongs = |ch: &&u8| {
        ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'/' | b'-' | b'_' | b'=' | b'%')
    };
    let before = text.get(..found.start).unwrap_or_default();
    let after = text.get(found.end..).unwrap_or_default();
    found.start - before.iter().rev().take_while(belongs).count()
        ..found.end + after.iter().take_while(belongs).count()
}

/// Standard base64 without padding.
fn base64(data: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let bits = (0..3).fold(0_u32, |bits, at| {
            bits << 8 | u32::from(chunk.get(at).copied().unwrap_or_default())
        });
        out.extend(
            [18, 12, 6, 0]
                .into_iter()
                .take(chunk.len() + 1)
                .map(|shift| ALPHABET[(bits >> shift) as usize % ALPHABET.len()]),
        );
    }
    out
}

struct Scanner<'a> {
    rest: &'a str,
    out: String,
    previous: Option<char>,
    in_url: bool,
}

impl<'a> Scanner<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            rest: text,
            out: String::with_capacity(text.len().min(2 * MAX_DETAIL_BYTES)),
            previous: None,
            in_url: false,
        }
    }

    fn redact(mut self) -> String {
        while let Some(ch) = self.rest.chars().next() {
            // Everything written so far is final, so the scan can stop at the size limit.
            if self.out.len() >= MAX_DETAIL_BYTES {
                break;
            }
            if ch.is_whitespace() {
                self.in_url = false;
            }
            let word = split_at_end(self.rest, |ch| !is_word_char(ch)).0;
            let handled = if !word.is_empty() && !self.previous.is_some_and(is_word_char) {
                self.scheme_credential(word) || self.named_secret(word) || self.bare_userinfo(word)
            } else if self.rest.starts_with("://") {
                self.url_userinfo()
            } else {
                ch == '?' && self.query()
            };
            if !handled {
                self.copy(if word.is_empty() {
                    ch.len_utf8()
                } else {
                    word.len()
                });
            }
        }
        self.out
    }

    /// Copies `len` bytes unchanged. `len` must end on a character boundary.
    fn copy(&mut self, len: usize) {
        let (head, tail) = self.rest.split_at_checked(len).unwrap_or((self.rest, ""));
        self.out.push_str(head);
        self.previous = head.chars().next_back().or(self.previous);
        self.rest = tail;
    }

    /// Replaces `len` bytes with the marker.
    fn replace(&mut self, len: usize) {
        self.out.push_str(REDACTED);
        self.previous = Some('>');
        self.rest = self.rest.get(len..).unwrap_or_default();
    }

    /// `Bearer <value>` and `Basic <value>`.
    fn scheme_credential(&mut self, word: &str) -> bool {
        if !["bearer", "basic"]
            .iter()
            .any(|scheme| word.eq_ignore_ascii_case(scheme))
        {
            return false;
        }
        let after = self.rest.get(word.len()..).unwrap_or_default();
        let value =
            after.trim_start_matches(|ch: char| ch.is_whitespace() || ch == ':' || ch == '=');
        let gap = after.len() - value.len();
        let next = split_at_end(value, |ch| !is_word_char(ch)).0;
        if gap == 0
            || value.is_empty()
            || SCHEME_PROSE
                .iter()
                .any(|prose| next.eq_ignore_ascii_case(prose))
        {
            return false;
        }
        self.copy(word.len() + gap);
        self.redact_value(false);
        true
    }

    /// `password=…`, `"token": "…"`, `Authorization: …` and similar forms.
    fn named_secret(&mut self, word: &str) -> bool {
        let after = self.rest.get(word.len()..).unwrap_or_default();
        let unquoted = after.trim_start_matches(['\\', '"', '\'']);
        let spaced = unquoted.trim_start();
        let Some(separator) = spaced.chars().next().filter(|ch| matches!(ch, ':' | '=')) else {
            return false;
        };
        let value = spaced.trim_start_matches([':', '=', '>']).trim_start();
        let name = word.to_ascii_lowercase();
        let own_name = name.rsplit('.').next().unwrap_or_default();
        // In "auth.example.com: no such host" the word is a host name, not a key.
        let is_secret =
            is_secret_name(own_name) || (separator == '=' && name.split('.').any(is_secret_name));
        if !is_secret || spaced.starts_with("://") {
            return false;
        }
        // An image such as "example/auth:1.2" is not a key and a value.
        let is_image_tag = self.previous == Some('/')
            && !self.in_url
            && after.starts_with(':')
            && !after.starts_with(": ")
            && !own_name.contains("pass");
        if is_image_tag
            || KEY_PROSE
                .iter()
                .any(|prose| starts_with_ignore_case(value, prose))
        {
            return false;
        }
        self.copy(self.rest.len() - value.len());
        if !value.is_empty() {
            self.redact_value(own_name.contains("cookie"));
        }
        true
    }

    /// `user:password@host` without a URL scheme.
    fn bare_userinfo(&mut self, word: &str) -> bool {
        let after = self.rest.get(word.len()..).unwrap_or_default();
        if !after.starts_with(':') || after.starts_with("://") {
            return false;
        }
        let run = split_at_end(self.rest, |ch| ch.is_whitespace() || ch == '"').0;
        // A later URL in the same run is handled when the scan reaches it.
        let run = run.split("://").next().unwrap_or_default();
        let Some(at) = last_userinfo_at(run) else {
            return false;
        };
        self.replace(at);
        true
    }

    /// `scheme://user:password@host`.
    fn url_userinfo(&mut self) -> bool {
        self.in_url = true;
        self.copy("://".len());
        let run = split_at_end(self.rest, char::is_whitespace).0;
        let authority = split_at_end(run, |ch| matches!(ch, '/' | '?' | '#')).0;
        // A password may contain an unescaped '/', '?' or '#'. Then the '@' comes later.
        let at = authority.rfind('@').or_else(|| {
            if authority.contains(':') {
                last_userinfo_at(run)
            } else {
                None
            }
        });
        if let Some(at) = at {
            self.replace(at);
        }
        true
    }

    /// The query string of a URL or of a request path.
    fn query(&mut self) -> bool {
        let run = split_at_end(self.rest, |ch| ch.is_whitespace() || ch == '"').0;
        let query = without_closing_punctuation(run.strip_prefix('?').unwrap_or_default());
        if query.is_empty() || !(self.in_url || query.contains('=')) {
            return false;
        }
        self.copy(1);
        self.replace(query.len());
        true
    }

    /// Redacts the value at the current position.
    fn redact_value(&mut self, is_cookie: bool) {
        let value = self.rest;
        let backslashes = value.len() - value.trim_start_matches('\\').len();
        let opening = value.get(backslashes..).and_then(|v| v.chars().next());
        let len = match opening {
            Some(quote @ ('"' | '\'')) => quoted_len(value, backslashes, quote),
            Some('[' | '{') if backslashes == 0 => bracketed_len(value),
            _ => plain_len(value, is_cookie),
        };
        self.replace(len);
    }
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')
}

/// Splits before the first character that matches, or at the end.
fn split_at_end(text: &str, is_end: impl Fn(char) -> bool) -> (&str, &str) {
    text.split_at_checked(text.find(is_end).unwrap_or(text.len()))
        .unwrap_or((text, ""))
}

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// `name` must be lowercase.
fn is_secret_name(name: &str) -> bool {
    const ANYWHERE: [&str; 8] = [
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "cookie",
        "credential",
    ];
    ANYWHERE.iter().any(|word| name.contains(word))
        || name.split(['_', '-']).any(|part| {
            // "authentication", "authority" and "unauthorized" are ordinary words.
            let auth = part.ends_with("auth")
                || part.starts_with("authorization")
                || (part.starts_with("auth")
                    && !part.starts_with("author")
                    && !part.starts_with("authent"));
            auth || part.ends_with("key") || part.ends_with("keys")
        })
}

/// Position of the last `@` that ends a `user:password` part. The `@` of an image digest does
/// not count.
fn last_userinfo_at(run: &str) -> Option<usize> {
    run.rmatch_indices('@')
        .find(|(at, _)| {
            let after = run.get(at + 1..).unwrap_or_default();
            !starts_with_ignore_case(after, "sha256:") && !starts_with_ignore_case(after, "sha512:")
        })
        .map(|(at, _)| at)
        .filter(|at| run.get(..*at).is_some_and(|before| before.contains(':')))
}

fn without_closing_punctuation(text: &str) -> &str {
    let trimmed = text.trim_end_matches([':', ',', ';', ')', ']', '}', '>', '"', '\'']);
    // The '>' of an earlier redaction belongs to the marker.
    if trimmed.ends_with(REDACTED.trim_end_matches('>')) {
        text.get(..=trimmed.len()).unwrap_or(trimmed)
    } else {
        trimmed
    }
}

/// Length of an unquoted value: up to the next space, without closing punctuation.
fn plain_len(value: &str, is_cookie: bool) -> usize {
    let mut end = split_at_end(value, char::is_whitespace).0.len();
    loop {
        let run = value.get(..end).unwrap_or(value);
        let last_word = run.rsplit(char::is_whitespace).next().unwrap_or_default();
        let continues = AUTH_SCHEMES
            .iter()
            .any(|scheme| last_word.eq_ignore_ascii_case(scheme))
            || (is_cookie && run.ends_with([';', ',']));
        let tail = value.get(end..).unwrap_or_default();
        let next = tail.trim_start();
        if !continues || next.is_empty() {
            return without_closing_punctuation(run).len();
        }
        end += tail.len() - next.len() + split_at_end(next, char::is_whitespace).0.len();
    }
}

/// Length of a quoted value with both quotes. In JSON inside a string, the quotes themselves
/// are escaped, and the closing quote has as many backslashes as the opening one.
fn quoted_len(value: &str, backslashes: usize, quote: char) -> usize {
    let mut preceding = 0;
    for (at, ch) in value.char_indices().skip(backslashes + 1) {
        if ch == quote && (preceding == backslashes || (backslashes == 0 && preceding % 2 == 0)) {
            return at + ch.len_utf8();
        }
        preceding = if ch == '\\' { preceding + 1 } else { 0 };
    }
    value.len()
}

/// Length of a `[…]` or `{…}` value.
fn bracketed_len(value: &str) -> usize {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for (at, ch) in value.char_indices() {
        match ch {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => in_string = !in_string,
            '[' | '{' if !in_string => depth += 1,
            ']' | '}' if !in_string => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at + ch.len_utf8();
                }
            }
            _ => {}
        }
    }
    value.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARK: &str = "hunter2XYZ";

    #[test]
    fn sanitizer_never_panics_at_any_multibyte_offset() {
        for filler in ["é", "€", "😀", "\u{0}", "\u{85}", "\u{2028}"] {
            for prefix in 0..=8 {
                for body in [
                    "",
                    "password=",
                    "Bearer ",
                    "https://u:",
                    "\"token\":\"",
                    "?a=",
                    "secret={",
                ] {
                    let raw = format!("{}{body}{}", "a".repeat(500 + prefix), filler.repeat(20));
                    let clean = sanitize_runtime_detail(&raw);
                    assert!(clean.len() <= MAX_DETAIL_BYTES);
                    assert!(!clean.chars().any(char::is_control));
                }
            }
        }
        for offset in 0..=MAX_DETAIL_BYTES + 8 {
            let raw = format!("{}😀é", "a".repeat(offset));
            let clean = sanitize_runtime_detail(&raw);
            assert!(clean.len() <= MAX_DETAIL_BYTES);
            assert!(raw.starts_with(&clean));
        }
    }

    #[test]
    fn sanitizer_redacts_every_known_secret_form() {
        for raw in [
            "Bearer hunter2XYZ",
            "bEaReR   hunter2XYZ: denied",
            "Basic hunter2XYZ==",
            "bearer: hunter2XYZ",
            "Authorization: Basic hunter2XYZ",
            "authorization=Bearer hunter2XYZ",
            "authorization: token hunter2XYZ",
            "token=Bearer hunter2XYZ",
            "password=hunter2XYZ",
            "PASSWORD=hunter2XYZ",
            "Password : hunter2XYZ",
            "password = hunter2XYZ",
            "password=\"two words hunter2XYZ\"",
            "password='two words hunter2XYZ'",
            "password=ab\"hunter2XYZ",
            "password=a,b;hunter2XYZ",
            "password=ab\u{0}hunter2XYZ",
            "password:ab@hunter2XYZ",
            "x,password:ab@hunter2XYZ",
            "db.password=hunter2XYZ",
            "password.value=hunter2XYZ",
            "--registry-password=hunter2XYZ",
            "client_secret=hunter2XYZ",
            "clientSecret: hunter2XYZ",
            "identity_token=hunter2XYZ",
            "\"identitytoken\":\"hunter2XYZ\"",
            "registry_token: hunter2XYZ",
            "auth=hunter2XYZ",
            "X-Registry-Auth: hunter2XYZ",
            "{\"auths\":{\"r.example\":{\"auth\":\"hunter2XYZ\"}}}",
            "api_key=hunter2XYZ",
            "apiKey: hunter2XYZ",
            "x-api-key: hunter2XYZ",
            "Cookie: a=b; session=hunter2XYZ; c=d",
            "Set-Cookie: hunter2XYZ",
            "{\"password\":\"hunter2XYZ\"}",
            "{\"password\" : \"a\\\"hunter2XYZ\"}",
            "{\\\"password\\\":\\\"hunter2XYZ\\\"}",
            "{\\\"password\\\":\\\"a\\\\\\\"hunter2XYZ\\\"}",
            "{\"tokens\":[\"a]\",\"hunter2XYZ\"]}",
            "{\"secret\":{\"data\":\"hunter2XYZ\"}}",
            "map[Authorization:[Bearer hunter2XYZ]]",
            "{Username:bob Password:hunter2XYZ}",
            "https://user:hunter2XYZ@registry.example/v2/",
            "HTTPS://hunter2XYZ@registry.example/v2/",
            "https://user:a@hunter2XYZ@registry.example/v2/",
            "https://user:a/hunter2XYZ@registry.example/v2/",
            "https://user:a?hunter2XYZ@registry.example/v2/",
            "user:hunter2XYZ@registry.example/app:v1",
            "(user:hunter2XYZ@registry.example/app:v1)",
            "GET https://cdn.example/blob?sig=hunter2XYZ: 403",
            "https://cdn.example/blob?hunter2XYZ",
            "GET /v2/token?service=hunter2XYZ",
            "https://app.example/#access_token=hunter2XYZ",
            "token=a then password=hunter2XYZ then token=b",
        ] {
            let clean = sanitize_runtime_detail(raw);
            assert!(!clean.contains(MARK), "{raw} -> {clean}");
            assert!(clean.contains(REDACTED), "{raw} -> {clean}");
        }
    }

    #[test]
    fn every_secret_in_one_message_is_redacted() {
        assert_eq!(
            sanitize_runtime_detail("token=SECRET1 then PASSWORD=SECRET2, then Bearer SECRET3."),
            "token=<redacted> then PASSWORD=<redacted>, then Bearer <redacted>"
        );
    }

    #[test]
    fn redaction_happens_before_truncation() {
        for padding in 480..=520 {
            let raw = format!("{} password={}", "a".repeat(padding), MARK.repeat(100));
            let clean = sanitize_runtime_detail(&raw);
            assert!(!clean.contains("hunter"), "{clean}");
        }
    }

    #[test]
    fn oversized_input_does_not_expose_a_cut_secret() {
        let url = format!("https://user:{}@registry.example/", MARK.repeat(10_000));
        assert_eq!(sanitize_runtime_detail(&url), OVERSIZED);
        let clean = sanitize_runtime_detail(&format!("pull failed: {url}"));
        assert_eq!(clean, "pull failed:");
    }

    #[test]
    fn ordinary_diagnostics_stay_readable() {
        for text in [
            "failed to resolve reference \"docker.io/library/nope:1.2\": not found",
            "pull access denied, repository does not exist or may require authorization: server message: insufficient_scope: authorization failed",
            "unauthorized: authentication required",
            "failed to fetch anonymous token: unexpected status from GET request",
            "dial tcp: lookup auth.docker.io: no such host",
            "Get \"https://registry.example:5000/v2/\": dial tcp 10.0.0.1:5000: connect: connection refused",
            "image docker.io/library/app:1.2@sha256:0123 is missing",
            "registry.example:5000/example/auth:1.2 not found",
            "no basic auth credentials",
            "x509: certificate signed by unknown authority",
            "Bearer realm is missing",
            "container \"a\" is in state RUNNING: user admin@example.com",
            "is it ready?",
        ] {
            assert_eq!(sanitize_runtime_detail(text), text);
        }
        assert_eq!(
            sanitize_runtime_detail("GET https://cdn.example/blob?sig=abc: 403 Forbidden"),
            "GET https://cdn.example/blob?<redacted>: 403 Forbidden"
        );
        assert_eq!(
            sanitize_runtime_detail("a\r\nb\tc\u{1b}[0m"),
            "a  b c\u{FFFD}[0m"
        );
    }

    fn redactor(secret: &str) -> Redactor {
        let mut redactor = Redactor::default();
        redactor.hide(secret.as_bytes());
        redactor
    }

    #[test]
    fn exact_credential_is_removed_before_the_message_is_cut() {
        let redactor = redactor(MARK);
        for padding in 490..=520 {
            let clean = redactor.clean(&format!("{} {MARK} end", "a".repeat(padding)));
            assert!(!clean.contains("hu"), "{clean}");
            assert!(clean.len() <= MAX_DETAIL_BYTES);
        }
        for padding in MAX_SCAN_BYTES - 40..=MAX_SCAN_BYTES + 5 {
            let raw = format!("{}{MARK} {MARK}", " ".repeat(padding));
            let cut = scanned_prefix(&raw).and_then(|text| redactor.cut_out(text));
            assert!(cut.is_some_and(|text| !text.contains("hunt")), "{padding}");
        }
    }

    #[test]
    fn credential_cut_off_by_the_runtime_is_removed() {
        let redactor = redactor("hunter2/XYZ");
        for (raw, clean) in [
            ("denied: hunter2/XY", "denied: <redacted>"),
            ("denied: hunt", "denied: <redacted>"),
            ("denied: hunter2%2FXY", "denied: <redacted>"),
            ("denied: hunter2%2", "denied: <redacted>"),
            ("denied: hun", "denied: hun"),
            ("hunter is here", "hunter is here"),
        ] {
            assert_eq!(redactor.clean(raw), clean);
        }
    }

    #[test]
    fn short_credential_removes_the_whole_message() {
        assert_eq!(redactor("led").clean("pull failed"), REMOVED);
        assert_eq!(redactor("a/b").clean("denied a%2Fb"), REMOVED);
        assert_eq!(redactor("xyz").clean("pull failed"), "pull failed");
        for blank in ["", " ", "\n"] {
            assert_eq!(redactor(blank).clean("pull failed"), "pull failed");
        }
    }

    #[test]
    fn overlapping_and_repeated_credentials_are_removed() {
        let mut redactor = redactor("abababab");
        redactor.hide(b"babababaXYZ");
        assert_eq!(redactor.clean("<ababababab>"), "<<redacted>>");
        assert_eq!(redactor.clean("-abababababaXYZ-"), "-<redacted>-");
        let twice = redactor.clean("abababab and abababab");
        assert_eq!(twice, "<redacted> and <redacted>");
        assert_eq!(redactor.clean("password=abababab"), "password=<redacted>");
        assert_eq!(redactor.clean("password=other"), "password=<redacted>");
    }

    #[test]
    fn redactor_never_panics_on_partial_escapes_or_characters() {
        let mut redactor = redactor("é%\\ +\u{1F600}/\"");
        redactor.hide(&[0xa9, 0xc3, 0xff, 0x80, 0x9f, 0x98, 0x00, 0x01]);
        redactor.hide(b"\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3");
        let pieces = [
            "é",
            "%",
            "%2",
            "%25",
            "\\",
            "\\u00",
            "\\x",
            "\u{1F600}",
            "+",
            " ",
        ];
        for one in pieces {
            for two in pieces {
                for three in pieces {
                    let raw = format!("{one}{two}{three}ééééé%{one}\\{two}");
                    assert!(redactor.clean(&raw).len() <= MAX_DETAIL_BYTES);
                }
            }
        }
        assert_eq!(redactor.clean("ééééé"), "<redacted>");
        assert_eq!(format!("{redactor:?}"), "Redactor { .. }");
    }

    #[test]
    fn largest_message_is_cleaned_quickly() {
        let mut redactor = redactor(&"hunter2XYZ%/".repeat(400));
        redactor.hide(b"a%25a%25a%25");
        let started = std::time::Instant::now();
        redactor.clean(&"%2525a%25hunter2XYZ\\\\\\\\ ".repeat(4000));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn sanitizing_twice_changes_nothing() {
        let once = sanitize_runtime_detail("password=a https://u:p@h/?q=1 Bearer x");
        assert_eq!(sanitize_runtime_detail(&once), once);
    }
}
