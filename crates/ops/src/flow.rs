//! The parameters of `flow.release`.
//!
//! An object with the one key `text`: the complete text that would leave a
//! private workspace. It is not empty. There is no key for an attachment, a
//! file name, a title or anything else that could ride along.
//!
//! What the text contains is not judged here. Invisible characters, long
//! encoded runs and odd addresses are marked when the card shows it, and
//! the person who reads it decides.
//!
//! A package list, the other thing that can be released, is not here yet.

use tovrel_manifest::{Key, Value, decode};

use crate::ParamError;

/// The parameters of `flow.release`, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// The text, exactly as it would leave.
    pub text: String,
}

impl Release {
    /// Checks parameters as they arrived.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParamError> {
        let Ok(Value::Object(members)) = decode(bytes, 1) else {
            return Err(ParamError::Shape);
        };
        if members.len() != 1 {
            return Err(ParamError::Shape);
        }
        let text = Key::new("text").and_then(|key| members.get(&key));
        match text {
            Some(Value::Str(text)) if text.is_empty() => Err(ParamError::Text),
            Some(Value::Str(text)) => Ok(Self { text: text.clone() }),
            Some(Value::Bool(_) | Value::Int(_) | Value::Array(_) | Value::Object(_)) | None => {
                Err(ParamError::Shape)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_release_is_one_text_and_nothing_beside_it() {
        let release =
            Release::parse("{\"text\":\"line one\\nline two \u{202e}\"}".as_bytes()).unwrap();
        assert_eq!(release.text, "line one\nline two \u{202e}");
        assert_eq!(Release::parse(br#"{"text":""}"#), Err(ParamError::Text));
        let refused: [&[u8]; 8] = [
            b"",
            b"{}",
            br#""text""#,
            br#"{"text":["x"]}"#,
            br#"{"text":1}"#,
            br#"{"title":"t"}"#,
            br#"{"file":"notes.txt","text":"x"}"#,
            br#"{"text": "x"}"#,
        ];
        for bytes in refused {
            assert_eq!(
                Release::parse(bytes),
                Err(ParamError::Shape),
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
    }
}
