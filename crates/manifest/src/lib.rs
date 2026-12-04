//! The byte format of signed content.
//!
//! An approval manifest, and every other message a device signs, is a piece
//! of bytes that two programs must read the same way: the guard, which builds
//! and executes it, and the console, which shows it to the person signing. If
//! one piece of bytes had two readings, a person could approve one thing and
//! the guard carry out another.
//!
//! The format is a subset of JSON with exactly one spelling per value:
//!
//! - objects, arrays, strings, integers from 0 to 2^53 − 1, `true` and
//!   `false`. No fractions, negative numbers or `null`;
//! - a key starts with a lowercase ASCII letter and continues with lowercase
//!   letters, digits and underscores; keys are sorted by byte, and none
//!   repeats;
//! - no whitespace;
//! - strings are UTF-8 and escaped the way `JSON.stringify` does it: `\"`,
//!   `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\u00xx` in lowercase for the
//!   other characters below U+0020. Nothing else is escaped;
//! - nesting no deeper than the caller allows. The limit comes from the
//!   structure of the message being read; this crate has no number of its own.
//!
//! [`decode`] reads only that subset and then, as the rule that actually
//! decides, encodes the result again and requires the very same bytes. Any
//! failure is a rejection; there is no lenient mode.
//!
//! Values are built from [`Value`], so that output always goes through the
//! one [`encode`] function, with sorted keys. A struct is never serialized
//! directly: field order is not byte order.

use std::collections::BTreeMap;
use std::fmt;

/// The largest integer the format holds: 2^53 − 1. Beyond it, JavaScript
/// shows a different number than the one in the bytes.
pub const MAX_INT: u64 = (1 << 53) - 1;

/// An integer from 0 to [`MAX_INT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Int(u64);

impl Int {
    /// Accepts a value up to [`MAX_INT`].
    pub const fn new(value: u64) -> Option<Self> {
        if value <= MAX_INT {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl From<u32> for Int {
    fn from(value: u32) -> Self {
        Self(u64::from(value))
    }
}

/// An object key: a lowercase ASCII letter followed by lowercase letters,
/// digits and underscores.
///
/// ASCII only, so that sorting by byte and sorting by UTF-16 unit agree. A
/// leading letter keeps out `__proto__` and its relatives, which change
/// meaning when a page copies keys into a plain object.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(String);

impl Key {
    /// Accepts a well-formed key.
    pub fn new(text: &str) -> Option<Self> {
        let mut bytes = text.bytes();
        let first = bytes.next()?;
        let rest_ok = bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        (first.is_ascii_lowercase() && rest_ok).then(|| Self(text.to_owned()))
    }

    /// The key's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A value of the format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `true` or `false`.
    Bool(bool),
    /// An integer.
    Int(Int),
    /// Text.
    Str(String),
    /// A list.
    Array(Vec<Value>),
    /// Keys with values. Kept sorted by key; a key can't repeat.
    Object(BTreeMap<Key, Value>),
}

impl Value {
    /// How deeply the value nests: each object and each array is one level.
    pub fn depth(&self) -> usize {
        match self {
            Self::Bool(_) | Self::Int(_) | Self::Str(_) => 0,
            Self::Array(items) => 1 + items.iter().map(Self::depth).max().unwrap_or(0),
            Self::Object(members) => 1 + members.values().map(Self::depth).max().unwrap_or(0),
        }
    }
}

/// Why bytes were rejected. Every variant means the same thing to a caller:
/// the bytes must not be shown, approved or acted on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Not valid UTF-8.
    NotUtf8,
    /// Not in the subset: wrong character, wrong escape, wrong number, a
    /// repeated or malformed key, or the input ends too early.
    Syntax,
    /// Nests deeper than allowed.
    TooDeep,
    /// Something follows the value.
    TrailingBytes,
    /// Readable, but not spelled the one valid way (for example, keys out of
    /// order).
    NotCanonical,
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotUtf8 => "not valid UTF-8",
            Self::Syntax => "not in the allowed subset",
            Self::TooDeep => "nested too deeply",
            Self::TrailingBytes => "bytes after the value",
            Self::NotCanonical => "not in canonical form",
        })
    }
}

impl core::error::Error for Reject {}

/// The one valid encoding of a value.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_value(value, &mut out);
    out.into_bytes()
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(int) => out.push_str(&int.0.to_string()),
        Value::Str(text) => write_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            // A BTreeMap iterates in key order, and `Key` orders by byte.
            for (index, (key, member)) in members.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                // A key needs no escaping: it has no quote, backslash or
                // control character.
                out.push('"');
                out.push_str(&key.0);
                out.push_str("\":");
                write_value(member, out);
            }
            out.push('}');
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other < '\u{20}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(other)));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// Reads a value from bytes that must be its one valid encoding.
///
/// `max_depth` is how many levels of objects and arrays the expected
/// structure uses. Deeper input is rejected before it is read, so nesting
/// can't exhaust the stack.
pub fn decode(bytes: &[u8], max_depth: usize) -> Result<Value, Reject> {
    let text = core::str::from_utf8(bytes).map_err(|_| Reject::NotUtf8)?;
    let mut parser = Parser {
        rest: text,
        levels_left: max_depth,
    };
    let value = parser.value()?;
    if !parser.rest.is_empty() {
        return Err(Reject::TrailingBytes);
    }
    // The rule that decides. The parser above is strict already, but ordering
    // of keys, and anything it might get wrong, is caught here.
    if encode(&value) != bytes {
        return Err(Reject::NotCanonical);
    }
    Ok(value)
}

struct Parser<'a> {
    rest: &'a str,
    levels_left: usize,
}

impl<'a> Parser<'a> {
    fn eat(&mut self, token: &str) -> bool {
        match self.rest.strip_prefix(token) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn next_char(&mut self) -> Result<char, Reject> {
        let mut chars = self.rest.chars();
        let character = chars.next().ok_or(Reject::Syntax)?;
        self.rest = chars.as_str();
        Ok(character)
    }

    fn value(&mut self) -> Result<Value, Reject> {
        if self.eat("true") {
            Ok(Value::Bool(true))
        } else if self.eat("false") {
            Ok(Value::Bool(false))
        } else if self.eat("\"") {
            Ok(Value::Str(self.string_body()?))
        } else if self.eat("[") {
            self.nested(Self::array_body)
        } else if self.eat("{") {
            self.nested(Self::object_body)
        } else {
            self.integer()
        }
    }

    fn nested(&mut self, body: fn(&mut Self) -> Result<Value, Reject>) -> Result<Value, Reject> {
        self.levels_left = self.levels_left.checked_sub(1).ok_or(Reject::TooDeep)?;
        let value = body(self)?;
        self.levels_left += 1;
        Ok(value)
    }

    fn array_body(&mut self) -> Result<Value, Reject> {
        let mut items = Vec::new();
        if self.eat("]") {
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value()?);
            if self.eat("]") {
                return Ok(Value::Array(items));
            }
            if !self.eat(",") {
                return Err(Reject::Syntax);
            }
        }
    }

    fn object_body(&mut self) -> Result<Value, Reject> {
        let mut members = BTreeMap::new();
        if self.eat("}") {
            return Ok(Value::Object(members));
        }
        loop {
            if !self.eat("\"") {
                return Err(Reject::Syntax);
            }
            let key = self.key_body()?;
            if !self.eat(":") {
                return Err(Reject::Syntax);
            }
            let member = self.value()?;
            // A repeated key is where two parsers disagree most easily.
            if members.insert(key, member).is_some() {
                return Err(Reject::Syntax);
            }
            if self.eat("}") {
                return Ok(Value::Object(members));
            }
            if !self.eat(",") {
                return Err(Reject::Syntax);
            }
        }
    }

    /// The rest of a key after its opening quote. Keys are never escaped.
    fn key_body(&mut self) -> Result<Key, Reject> {
        let (text, rest) = self.rest.split_once('"').ok_or(Reject::Syntax)?;
        self.rest = rest;
        Key::new(text).ok_or(Reject::Syntax)
    }

    /// The rest of a string after its opening quote.
    fn string_body(&mut self) -> Result<String, Reject> {
        let mut text = String::new();
        loop {
            match self.next_char()? {
                '"' => return Ok(text),
                '\\' => text.push(self.escape()?),
                // Characters below U+0020 must be escaped.
                character if character < '\u{20}' => return Err(Reject::Syntax),
                character => text.push(character),
            }
        }
    }

    /// One escape after its backslash. Only the spellings the encoder writes.
    fn escape(&mut self) -> Result<char, Reject> {
        Ok(match self.next_char()? {
            '"' => '"',
            '\\' => '\\',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                if !self.eat("00") {
                    return Err(Reject::Syntax);
                }
                let high = hex_digit(self.next_char()?)?;
                let low = hex_digit(self.next_char()?)?;
                let code = high * 16 + low;
                // Only control characters are written this way; whether this
                // one should have been `\n` and so on is settled by the final
                // comparison.
                if code >= 0x20 {
                    return Err(Reject::Syntax);
                }
                char::from_u32(code).ok_or(Reject::Syntax)?
            }
            _ => return Err(Reject::Syntax),
        })
    }

    fn integer(&mut self) -> Result<Value, Reject> {
        let digits = self.rest.bytes().take_while(u8::is_ascii_digit).count();
        let (text, rest) = self.rest.split_at_checked(digits).ok_or(Reject::Syntax)?;
        if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
            return Err(Reject::Syntax);
        }
        // Longer runs of digits than a u64 holds fail to parse here.
        let value: u64 = text.parse().map_err(|_| Reject::Syntax)?;
        self.rest = rest;
        Int::new(value).map(Value::Int).ok_or(Reject::Syntax)
    }
}

fn hex_digit(character: char) -> Result<u32, Reject> {
    match character {
        '0'..='9' | 'a'..='f' => character.to_digit(16).ok_or(Reject::Syntax),
        _ => Err(Reject::Syntax),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// Shared with the console's tests. See the header of the file.
    const VECTORS: &str = include_str!("../../../tests/data/manifest/vectors.txt");

    fn unhex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0);
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(text: &str) -> Key {
        Key::new(text).unwrap()
    }

    fn int(value: u64) -> Value {
        Value::Int(Int::new(value).unwrap())
    }

    fn text(value: &str) -> Value {
        Value::Str(value.to_owned())
    }

    fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
        Value::Object(members.into_iter().map(|(k, v)| (key(k), v)).collect())
    }

    #[test]
    fn shared_vectors_that_must_be_accepted() {
        let mut count = 0;
        for line in VECTORS.lines().filter(|line| line.starts_with("accept ")) {
            let mut parts = line.split(' ').skip(1);
            let depth: usize = parts.next().unwrap().parse().unwrap();
            let bytes = unhex(parts.next().unwrap());

            let value = decode(&bytes, depth).unwrap_or_else(|reject| {
                panic!("rejected ({reject}): {}", String::from_utf8_lossy(&bytes))
            });
            assert_eq!(value.depth(), depth);
            assert_eq!(encode(&value), bytes);
            // More room changes nothing; one level less must fail.
            assert_eq!(decode(&bytes, depth + 5), Ok(value));
            if depth > 0 {
                assert_eq!(decode(&bytes, depth - 1), Err(Reject::TooDeep));
            }
            count += 1;
        }
        assert!(count >= 2000, "only {count} vectors");
    }

    #[test]
    fn shared_vectors_that_must_be_rejected() {
        let mut count = 0;
        for line in VECTORS.lines().filter(|line| line.starts_with("reject ")) {
            let mut parts = line.split(' ').skip(1);
            let depth: usize = parts.next().unwrap().parse().unwrap();
            let bytes = unhex(parts.next().unwrap());
            let note = parts.next().unwrap();
            assert!(decode(&bytes, depth).is_err(), "accepted: {note}");
            count += 1;
        }
        assert!(count >= 70, "only {count} vectors");
    }

    #[test]
    fn keys_are_written_in_byte_order_whatever_order_they_were_given_in() {
        // Declared as name, size, sha256; written as name, sha256, size.
        let attachment = object([
            ("name", text("a.pdf")),
            ("size", int(3)),
            ("sha256", text("ab")),
        ]);
        assert_eq!(
            String::from_utf8(encode(&attachment)).unwrap(),
            r#"{"name":"a.pdf","sha256":"ab","size":3}"#
        );
        // Shorter key first; digit before underscore before letter.
        let keys = object([
            ("aa", int(4)),
            ("a", int(3)),
            ("a1", int(2)),
            ("a_1", int(1)),
        ]);
        assert_eq!(
            String::from_utf8(encode(&keys)).unwrap(),
            r#"{"a":3,"a1":2,"a_1":1,"aa":4}"#
        );
    }

    #[test]
    fn strings_are_escaped_like_json_stringify() {
        let all_controls: String = (0u8..0x20).map(char::from).collect();
        assert_eq!(
            String::from_utf8(encode(&text(&all_controls))).unwrap(),
            concat!(
                r#""\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r"#,
                r#"\u000e\u000f\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017"#,
                r#"\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f""#
            )
        );
        // Not escaped: slash, DEL, line separators, direction overrides,
        // anything outside ASCII.
        let plain = "/\u{7f}\u{2028}\u{2029}\u{202e}周\u{1f600}";
        assert_eq!(encode(&text(plain)), format!("\"{plain}\"").into_bytes());
        assert_eq!(encode(&text("a\"b\\c")), br#""a\"b\\c""#);
    }

    #[test]
    fn integers_stop_at_two_to_the_53() {
        assert_eq!(Int::new(MAX_INT).map(Int::get), Some(9_007_199_254_740_991));
        assert_eq!(Int::new(MAX_INT + 1), None);
        assert_eq!(Int::new(u64::MAX), None);
        assert_eq!(decode(b"9007199254740991", 0), Ok(int(MAX_INT)));
        assert_eq!(decode(b"9007199254740992", 0), Err(Reject::Syntax));
        assert_eq!(decode(b"0", 0), Ok(int(0)));
        assert_eq!(decode(b"00", 0), Err(Reject::Syntax));
    }

    #[test]
    fn keys_follow_the_rule() {
        for good in ["a", "to", "sha256", "a_b", "a__", "z9_"] {
            assert!(Key::new(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "_a",
            "1a",
            "A",
            "aB",
            "a-b",
            "a b",
            "a.b",
            "__proto__",
            "tо",
            "a\n",
            "é",
            "a\0",
        ] {
            assert!(Key::new(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_repeated_key_is_rejected_even_with_equal_values() {
        assert_eq!(decode(br#"{"a":1,"a":1}"#, 1), Err(Reject::Syntax));
        assert_eq!(decode(br#"{"a":1,"b":2,"a":3}"#, 1), Err(Reject::Syntax));
    }

    #[test]
    fn keys_out_of_order_are_rejected_as_not_canonical() {
        assert_eq!(decode(br#"{"b":1,"a":2}"#, 1), Err(Reject::NotCanonical));
        assert_eq!(decode(br#"{"a":2,"b":1}"#, 1).map(|v| v.depth()), Ok(1));
    }

    #[test]
    fn depth_is_counted_per_container() {
        assert_eq!(decode(b"[]", 0), Err(Reject::TooDeep));
        assert_eq!(decode(b"{}", 0), Err(Reject::TooDeep));
        assert_eq!(decode(b"[[],{}]", 1), Err(Reject::TooDeep));
        assert_eq!(decode(b"[[],{}]", 2).map(|v| v.depth()), Ok(2));
        // Siblings don't add up: the allowance is given back after each one.
        assert_eq!(decode(b"[[],[],[],[]]", 2).map(|v| v.depth()), Ok(2));
        assert_eq!(
            decode(br#"{"a":[1],"b":[2],"c":{"d":3}}"#, 2).map(|v| v.depth()),
            Ok(2)
        );
    }

    /// Deep nesting must be refused by counting, not by running out of stack.
    #[test]
    fn very_deep_input_is_refused_without_reading_it() {
        let deep = "[".repeat(1_000_000);
        assert_eq!(decode(deep.as_bytes(), 3), Err(Reject::TooDeep));
        let closed = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
        assert_eq!(decode(closed.as_bytes(), 3), Err(Reject::TooDeep));
    }

    #[test]
    fn trailing_bytes_are_reported_as_such() {
        assert_eq!(decode(b"1 ", 0), Err(Reject::TrailingBytes));
        assert_eq!(decode(b"truefalse", 0), Err(Reject::TrailingBytes));
        assert_eq!(decode(b"{}{}", 1), Err(Reject::TrailingBytes));
        assert_eq!(decode(b"\"a\"\n", 0), Err(Reject::TrailingBytes));
    }

    /// Changing any one bit of a valid manifest gives a rejection or a
    /// different value whose encoding is exactly the changed bytes: no second
    /// spelling of the same value.
    #[test]
    fn single_bit_flips_never_alias() {
        let manifest = object([
            ("v", int(1)),
            ("purpose", text("example/approval/v1")),
            ("to", Value::Array(vec![text("alice@example.com")])),
            ("subject", text("周四")),
            ("body", text("See you.\n")),
            (
                "attachments",
                Value::Array(vec![object([("name", text("a.pdf")), ("size", int(3))])]),
            ),
            ("urgent", Value::Bool(false)),
        ]);
        let good = encode(&manifest);
        assert_eq!(decode(&good, 3), Ok(manifest.clone()));
        for bit in 0..good.len() * 8 {
            let mut bytes = good.clone();
            bytes[bit / 8] ^= 1 << (bit % 8);
            if let Ok(other) = decode(&bytes, 3) {
                assert_ne!(other, manifest);
                assert_eq!(encode(&other), bytes);
            }
        }
    }

    /// Whatever the bytes, decoding either fails or returns a value that
    /// encodes to exactly those bytes; and it never panics.
    #[test]
    fn random_and_mutated_input_never_aliases() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: &[u8] = br#"{}[]",:\ 0123456789truefalsnab_u"#;
        let seeds: Vec<Vec<u8>> = VECTORS
            .lines()
            .filter(|line| line.starts_with("accept "))
            .take(300)
            .map(|line| unhex(line.split(' ').nth(2).unwrap()))
            .collect();

        let mut accepted = 0u32;
        for round in 0..150_000u64 {
            let bytes = if round % 3 == 0 {
                // Built from the format's own characters.
                (0..next() % 24)
                    .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                    .collect()
            } else {
                // A valid encoding with a few bytes changed, added or removed.
                let mut bytes = seeds[(next() % seeds.len() as u64) as usize].clone();
                for _ in 0..=next() % 3 {
                    if bytes.is_empty() {
                        break;
                    }
                    let at = (next() % bytes.len() as u64) as usize;
                    match next() % 3 {
                        0 => bytes[at] = next() as u8,
                        1 => bytes.insert(at, alphabet[(next() % alphabet.len() as u64) as usize]),
                        _ => {
                            bytes.remove(at);
                        }
                    }
                }
                bytes
            };
            if let Ok(value) = decode(&bytes, 4) {
                assert_eq!(encode(&value), bytes);
                accepted += 1;
            }
        }
        assert!(
            accepted > 100,
            "only {accepted} accepted: the test is too weak"
        );
    }
}
