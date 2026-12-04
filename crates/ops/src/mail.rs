//! The parameters of `mail.send` and `mail.save_draft`.
//!
//! An object with these keys and no others:
//!
//! | key | value |
//! | --- | --- |
//! | `to`, `cc`, `bcc` | lists of addresses; all three are always present, and together they name at least one address |
//! | `subject` | text on one line |
//! | `body` | plain text |
//! | `in_reply_to` | optional: the `Message-ID` of the mail this one answers |
//!
//! There is no key for a sender, for `Reply-To` or for any other header:
//! the sender is the connection's account, and nothing else can be set.
//!
//! **An address** is `local@domain` and nothing more: no display name, no
//! comment, no quotes, no comma.
//!
//! - The local part is ASCII: the characters RFC 5322 allows in an atom,
//!   with single dots between them. It is kept exactly as written; two
//!   addresses that differ in the case of the local part are different.
//! - The domain has at least two labels and is written the way it is shown:
//!   lowercase, and with letters outside ASCII as themselves, not as
//!   `xn--`. It must be exactly what converting it to its ASCII form and
//!   back gives (UTS 46, strict), so a domain has one accepted writing; the
//!   caller brings a domain into that form before submitting it. The ASCII
//!   form is what delivery uses and what addresses are compared by.
//! - The lengths are the ones mail transport sets (RFC 5321, 4.5.3.1): 64
//!   bytes for the local part, and for the domain's ASCII form 63 for a
//!   label and 253 in all (RFC 1035: 255 bytes as DNS carries a name, which
//!   is 253 as it is written).
//!
//! **The subject** has no line break, no control character and no
//! character that changes the direction of text.
//!
//! **The body** uses the line feed alone as its line break. A carriage
//! return anywhere is refused: the connector writes the line endings of
//! the wire itself. Other invisible characters are not refused here; they
//! are marked when the body is shown.
//!
//! **A `Message-ID`** is `<left@right>`, both sides atoms with single dots
//! between them, at most 997 bytes: with more, the reply's header no
//! longer fits the 998 bytes RFC 5322 allows for a line. A mail whose
//! identifier doesn't fit this can't be answered as a reply; it is
//! answered as a new mail.

use tovrel_manifest::{Key, Value, decode};

/// How deeply these parameters nest: the object, and the lists in it.
const DEPTH: usize = 2;

/// The longest local part (RFC 5321, 4.5.3.1.1).
const LOCAL_MAX: usize = 64;
/// The longest label of a domain (RFC 1035, 2.3.4).
const LABEL_MAX: usize = 63;
/// The longest domain as written: a name of 255 bytes in the form DNS
/// carries it (RFC 1035, 2.3.4), less the first length byte and the root.
const DOMAIN_MAX: usize = 253;
/// The longest `Message-ID` that fits a header line (RFC 5322, 2.1.1: 998
/// bytes, less the shortest folding before it).
const MESSAGE_ID_MAX: usize = 997;

/// Why parameters were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamError {
    /// Not the canonical writing of an object with exactly the expected
    /// keys and types.
    Shape,
    /// An address is not a plain `local@domain` in the accepted form.
    Address,
    /// No address in `to`, `cc` or `bcc`.
    NoRecipient,
    /// The subject has a line break, a control character or a character
    /// that changes the direction of text.
    Subject,
    /// The body has a carriage return.
    Body,
    /// `in_reply_to` is not a `Message-ID` in the accepted form.
    MessageId,
}

/// A checked address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Address {
    shown: String,
    ascii: String,
}

/// Whether a byte may stand in an atom (RFC 5322, 3.2.3).
fn is_atext(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte)
}

/// Atoms with single dots between them, and nothing else.
fn is_dot_atom(text: &str) -> bool {
    !text.is_empty()
        && text
            .split('.')
            .all(|atom| !atom.is_empty() && atom.bytes().all(is_atext))
}

fn is_domain(text: &str) -> bool {
    let label = |label: &str| {
        !label.is_empty()
            && label.len() <= LABEL_MAX
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    text.len() <= DOMAIN_MAX && text.split('.').count() >= 2 && text.split('.').all(label)
}

/// The ASCII form of a domain that is written in its one accepted way.
/// `None` for anything else: a domain that doesn't convert, one whose
/// ASCII form isn't a plain host name, and any other writing of a good one
/// (uppercase, `xn--`, letters that are not normalized, other kinds of dot).
fn domain_ascii(text: &str) -> Option<String> {
    let ascii = idna::domain_to_ascii_strict(text).ok()?;
    if !is_domain(&ascii) {
        return None;
    }
    let (shown, converted) = idna::domain_to_unicode(&ascii);
    if converted.is_err() || shown != text {
        return None;
    }
    Some(ascii)
}

impl Address {
    /// Checks an address. `None` unless it is in the accepted form.
    pub fn parse(text: &str) -> Option<Self> {
        // The last `@`: an atom can't hold one, so there must be exactly
        // one, which the check of the local part then confirms.
        let (local, domain) = text.rsplit_once('@')?;
        if local.len() > LOCAL_MAX || !is_dot_atom(local) {
            return None;
        }
        let ascii = domain_ascii(domain)?;
        Some(Self {
            shown: text.to_owned(),
            ascii: format!("{local}@{ascii}"),
        })
    }

    /// The address as it was submitted and as it is shown.
    pub fn as_str(&self) -> &str {
        &self.shown
    }

    /// The address with its domain in ASCII: what delivery uses, what is
    /// shown next to the address when the two differ, and what addresses
    /// are compared by.
    pub fn ascii(&self) -> &str {
        &self.ascii
    }
}

/// A checked `Message-ID`, with its angle brackets.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MessageId(String);

impl MessageId {
    /// Checks a `Message-ID`. `None` unless it is in the accepted form.
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > MESSAGE_ID_MAX {
            return None;
        }
        let inner = text.strip_prefix('<')?.strip_suffix('>')?;
        let (left, right) = inner.split_once('@')?;
        if !is_dot_atom(left) || !is_dot_atom(right) {
            return None;
        }
        Some(Self(text.to_owned()))
    }

    /// The identifier as it is written into a header.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a character changes the direction of text.
fn changes_direction(character: char) -> bool {
    matches!(
        character,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Whether text can stand on one header line as it is: no control
/// character (which covers every ASCII line break), no Unicode line or
/// paragraph separator, nothing that changes direction.
fn is_one_plain_line(text: &str) -> bool {
    !text.chars().any(|character| {
        character.is_control()
            || character == '\u{2028}'
            || character == '\u{2029}'
            || changes_direction(character)
    })
}

/// The parameters of `mail.send` and `mail.save_draft`, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Send {
    /// The recipients in `To`.
    pub to: Vec<Address>,
    /// The recipients in `Cc`.
    pub cc: Vec<Address>,
    /// The recipients that are delivered to and not written into the mail.
    pub bcc: Vec<Address>,
    /// The subject.
    pub subject: String,
    /// The body, with line feeds as line breaks.
    pub body: String,
    /// The mail this one answers, if it is a reply.
    pub in_reply_to: Option<MessageId>,
}

fn addresses(value: Option<&Value>) -> Result<Vec<Address>, ParamError> {
    let Some(Value::Array(items)) = value else {
        return Err(ParamError::Shape);
    };
    items
        .iter()
        .map(|item| match item {
            Value::Str(text) => Address::parse(text).ok_or(ParamError::Address),
            Value::Bool(_) | Value::Int(_) | Value::Array(_) | Value::Object(_) => {
                Err(ParamError::Shape)
            }
        })
        .collect()
}

fn text(value: Option<&Value>) -> Result<&str, ParamError> {
    match value {
        Some(Value::Str(text)) => Ok(text),
        Some(Value::Bool(_) | Value::Int(_) | Value::Array(_) | Value::Object(_)) | None => {
            Err(ParamError::Shape)
        }
    }
}

impl Send {
    /// Checks parameters as they arrived.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParamError> {
        let Ok(Value::Object(members)) = decode(bytes, DEPTH) else {
            return Err(ParamError::Shape);
        };
        const KEYS: [&str; 6] = ["bcc", "body", "cc", "in_reply_to", "subject", "to"];
        if members.keys().any(|key| !KEYS.contains(&key.as_str())) {
            return Err(ParamError::Shape);
        }
        let get = |name: &str| Key::new(name).and_then(|key| members.get(&key));

        let to = addresses(get("to"))?;
        let cc = addresses(get("cc"))?;
        let bcc = addresses(get("bcc"))?;
        let subject = text(get("subject"))?;
        let body = text(get("body"))?;
        let in_reply_to = match get("in_reply_to") {
            None => None,
            Some(value) => Some(MessageId::parse(text(Some(value))?).ok_or(ParamError::MessageId)?),
        };
        if to.is_empty() && cc.is_empty() && bcc.is_empty() {
            return Err(ParamError::NoRecipient);
        }
        if !is_one_plain_line(subject) {
            return Err(ParamError::Subject);
        }
        if body.contains('\r') {
            return Err(ParamError::Body);
        }
        Ok(Self {
            to,
            cc,
            bcc,
            subject: subject.to_owned(),
            body: body.to_owned(),
            in_reply_to,
        })
    }

    /// Every address the mail is delivered to, in the order `to`, `cc`,
    /// `bcc`. Delivery uses only this; nothing is read back out of headers.
    pub fn recipients(&self) -> impl Iterator<Item = &Address> {
        self.to.iter().chain(&self.cc).chain(&self.bcc)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const PLAIN: &[u8] =
        br#"{"bcc":[],"body":"Hello.\nBye.","cc":["c@example.org"],"subject":"Hi","to":["a@example.com","b@example.com"]}"#;

    /// Parameters with one member replaced or added, in canonical order.
    fn with(key: &str, json: &str) -> Vec<u8> {
        let mut members = vec![
            ("bcc", "[]".to_owned()),
            ("body", "\"x\"".to_owned()),
            ("cc", "[]".to_owned()),
            ("subject", "\"s\"".to_owned()),
            ("to", "[\"a@example.com\"]".to_owned()),
        ];
        members.retain(|(name, _)| *name != key);
        members.push((key, json.to_owned()));
        members.sort();
        let body: Vec<String> = members
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        format!("{{{}}}", body.join(",")).into_bytes()
    }

    #[test]
    fn plain_parameters_are_read_as_they_are_written() {
        let send = Send::parse(PLAIN).unwrap();
        assert_eq!(send.subject, "Hi");
        assert_eq!(send.body, "Hello.\nBye.");
        assert_eq!(send.in_reply_to, None);
        let all: Vec<&str> = send.recipients().map(Address::as_str).collect();
        assert_eq!(all, ["a@example.com", "b@example.com", "c@example.org"]);
        // The helper writes the same kind of bytes.
        assert!(Send::parse(&with("subject", "\"s\"")).is_ok());
    }

    #[test]
    fn the_keys_are_fixed() {
        let refused: [&[u8]; 9] = [
            b"",
            b"[]",
            b"{}",
            // No header of any kind can be set.
            br#"{"bcc":[],"body":"x","cc":[],"from":"x@example.com","subject":"s","to":["a@example.com"]}"#,
            br#"{"bcc":[],"body":"x","cc":[],"reply_to":"x@example.com","subject":"s","to":["a@example.com"]}"#,
            br#"{"bcc":[],"body":"x","cc":[],"headers":["X: y"],"subject":"s","to":["a@example.com"]}"#,
            // A key left out, even an empty list.
            br#"{"body":"x","cc":[],"subject":"s","to":["a@example.com"]}"#,
            br#"{"bcc":[],"cc":[],"subject":"s","to":["a@example.com"]}"#,
            // Not the canonical writing.
            br#"{"to":["a@example.com"],"bcc":[],"body":"x","cc":[],"subject":"s"}"#,
        ];
        for bytes in refused {
            assert_eq!(
                Send::parse(bytes),
                Err(ParamError::Shape),
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
        // Wrong types.
        for (key, json) in [
            ("to", "\"a@example.com\""),
            ("to", "[1]"),
            ("cc", "[[\"a@example.com\"]]"),
            ("subject", "1"),
            ("body", "[\"x\"]"),
            ("in_reply_to", "true"),
        ] {
            assert_eq!(
                Send::parse(&with(key, json)),
                Err(ParamError::Shape),
                "{key}"
            );
        }
    }

    #[test]
    fn at_least_one_address_and_bcc_alone_is_enough() {
        assert_eq!(Send::parse(&with("to", "[]")), Err(ParamError::NoRecipient));
        let mut bytes = with("to", "[]");
        bytes = String::from_utf8(bytes)
            .unwrap()
            .replace("\"bcc\":[]", "\"bcc\":[\"hidden@example.com\"]")
            .into_bytes();
        let send = Send::parse(&bytes).unwrap();
        assert_eq!(send.recipients().count(), 1);
        assert_eq!(send.bcc.len(), 1);
    }

    #[test]
    fn an_address_is_local_at_domain_and_nothing_more() {
        let accepted = [
            "a@example.com",
            "first.last@example.com",
            "user+tag@sub.example.co.uk",
            "A.b_c-d@example.com",
            "o'neil@example.com",
            "1@2.example",
        ];
        for address in accepted {
            assert!(Address::parse(address).is_some(), "{address}");
        }
        let refused = [
            "",
            "a",
            "@example.com",
            "a@",
            "a@example",
            "a@@example.com",
            "a@b@example.com",
            // Display names, comments, quotes, lists.
            "Name <a@example.com>",
            "<a@example.com>",
            "a@example.com (note)",
            "\"a b\"@example.com",
            "a@example.com,b@example.com",
            "a@example.com, b@example.com",
            "a@example.com;b@example.com",
            // Spaces and line breaks anywhere.
            " a@example.com",
            "a@example.com ",
            "a b@example.com",
            "a@example.com\r\nBcc: x@example.com",
            "a@example.com\nBcc: x@example.com",
            "a\u{0}@example.com",
            // Dots out of place.
            ".a@example.com",
            "a.@example.com",
            "a..b@example.com",
            "a@.example.com",
            "a@example.com.",
            "a@example..com",
            // Domains that are not plain lowercase names.
            "a@Example.com",
            "a@EXAMPLE.COM",
            "a@[192.0.2.1]",
            "a@-example.com",
            "a@example-.com",
            "a@exa_mple.com",
            // Letters other than ASCII before the `@`.
            "b\u{fc}cher@example.com",
            "\u{202e}a@example.com",
            // Routing tricks of old.
            "a%example.org@example.com@",
            "@relay.example:a@example.com",
        ];
        for address in refused {
            assert!(Address::parse(address).is_none(), "{address:?}");
            let json = format!(
                "[\"{}\"]",
                address
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\r', "\\r")
                    .replace('\n', "\\n")
                    .replace('\u{0}', "\\u0000")
            );
            assert_eq!(
                Send::parse(&with("to", &json)),
                Err(ParamError::Address),
                "{address:?}"
            );
        }
        // The local part is kept as written: case is part of the address.
        assert_ne!(
            Address::parse("User@example.com"),
            Address::parse("user@example.com")
        );
    }

    #[test]
    fn a_domain_in_other_letters_is_accepted_in_one_writing_only() {
        let accepted = [
            ("a@b\u{fc}cher.example", "a@xn--bcher-kva.example"),
            ("a@\u{4f8b}\u{3048}.jp", "a@xn--r8jz45g.jp"),
            (
                "a@\u{645}\u{62b}\u{627}\u{644}.example",
                "a@xn--mgbh0fb.example",
            ),
            ("a@example.com", "a@example.com"),
        ];
        for (shown, ascii) in accepted {
            let address = Address::parse(shown).unwrap();
            assert_eq!((address.as_str(), address.ascii()), (shown, ascii));
        }
        let refused = [
            // The same domain written as `xn--`, in capitals, or with the
            // letter taken apart into `u` and a combining mark.
            "a@xn--bcher-kva.example",
            "a@B\u{dc}CHER.example",
            "a@bu\u{308}cher.example",
            // Other kinds of dot and of letter that conversion would fold
            // into an ordinary name.
            "a@example\u{3002}com",
            "a@\u{ff45}xample.com",
            "a@exam\u{ad}ple.com",
            // Labels that are not valid names.
            "a@xn--a.example",
            "a@xn--.example",
            "a@ab--cd.example",
            // Characters that change direction or join, and a space.
            "a@exa\u{202e}mple.com",
            "a@exa\u{200d}mple.com",
            "a@exa mple.com",
            // Mixed directions inside one label.
            "a@\u{645}a.example",
        ];
        for address in refused {
            assert!(Address::parse(address).is_none(), "{address:?}");
        }
        // The local part is still ASCII only.
        assert!(Address::parse("b\u{fc}cher@b\u{fc}cher.example").is_none());
    }

    #[test]
    fn the_lengths_are_the_ones_mail_transport_sets() {
        let local = |n: usize| format!("{}@example.com", "a".repeat(n));
        assert!(Address::parse(&local(64)).is_some());
        assert!(Address::parse(&local(65)).is_none());
        let label = |n: usize| format!("a@{}.example", "b".repeat(n));
        assert!(Address::parse(&label(63)).is_some());
        assert!(Address::parse(&label(64)).is_none());
        // Four labels of 63, 63, 63 and 61 with their dots: 253 bytes of
        // domain, and one more is too long.
        let domain = |last: usize| format!("a@{0}.{0}.{0}.{1}", "b".repeat(63), "c".repeat(last));
        assert!(Address::parse(&domain(61)).is_some());
        assert_eq!(domain(61).len() - 2, 253);
        assert!(Address::parse(&domain(62)).is_none());
    }

    #[test]
    fn a_subject_stays_on_one_line_and_runs_one_way() {
        for subject in [
            "Plain",
            "",
            "\u{4f60}\u{597d} / \u{645}\u{631}\u{62d}\u{628}\u{627} / \u{1f600}",
            "tab is a control character, a space is not",
        ] {
            let json = format!("\"{subject}\"");
            assert!(Send::parse(&with("subject", &json)).is_ok(), "{subject}");
        }
        for subject in [
            "a\\nBcc: x@example.com",
            "a\\r\\nBcc: x@example.com",
            "a\\rb",
            "a\\tb",
            "a\\u0000b",
            "a\\u001fb",
            "a\u{7f}b",
            "a\u{85}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{200f}b",
            "a\u{61c}b",
        ] {
            let json = format!("\"{subject}\"");
            assert_eq!(
                Send::parse(&with("subject", &json)),
                Err(ParamError::Subject),
                "{subject:?}"
            );
        }
    }

    #[test]
    fn a_body_keeps_its_lines_and_has_no_carriage_return() {
        for body in [
            "",
            "one\\ntwo\\n\\n.\\n..three\\tfour",
            "\u{4f60}\u{597d}\\n\u{1f600}",
            // Shown with marks, not refused.
            "a\u{202e}b",
        ] {
            let json = format!("\"{body}\"");
            assert!(Send::parse(&with("body", &json)).is_ok(), "{body}");
        }
        for body in ["a\\r\\nb", "a\\rb", "\\r"] {
            let json = format!("\"{body}\"");
            assert_eq!(
                Send::parse(&with("body", &json)),
                Err(ParamError::Body),
                "{body}"
            );
        }
    }

    #[test]
    fn a_reply_names_one_plain_message_id() {
        let accepted = [
            "<abc@example.com>",
            "<CAF=x+y_z.123@mail.example.com>",
            "<1.2.3@host>",
        ];
        for id in accepted {
            let send = Send::parse(&with("in_reply_to", &format!("\"{id}\""))).unwrap();
            assert_eq!(send.in_reply_to.unwrap().as_str(), id);
        }
        let refused = [
            "",
            "abc@example.com",
            "<abc@example.com",
            "<abc>",
            "<@example.com>",
            "<abc@>",
            "<a b@example.com>",
            "<abc@example.com> <def@example.com>",
            "<abc@example.com>\\r\\nBcc: x@example.com",
            "<abc@[192.0.2.1]>",
            "<\\\"abc\\\"@example.com>",
            "<abc@ex\u{e4}mple.com>",
            "<a..b@example.com>",
        ];
        for id in refused {
            assert_eq!(
                Send::parse(&with("in_reply_to", &format!("\"{id}\""))),
                Err(ParamError::MessageId),
                "{id}"
            );
        }
        // 997 bytes fit a header line; 998 do not.
        let long = |n: usize| format!("<{}@example.com>", "a".repeat(n - 14));
        assert_eq!(long(997).len(), 997);
        assert!(MessageId::parse(&long(997)).is_some());
        assert!(MessageId::parse(&long(998)).is_none());
    }
}
