//! The parameters of `timer.create` and `timer.change`: the complete
//! settings of a repeating scheduled task.
//!
//! An object with these keys and no others:
//!
//! | key | value |
//! | --- | --- |
//! | `task` | the whole task, as text; not empty |
//! | `time` | the local time, `HH:MM` |
//! | `repeat` | `daily`, `weekdays`, `weekly` or `monthly` |
//! | `weekdays` | only with `weekly`: `mon` to `sun`, at least one, in the order of the week, none twice |
//! | `month_day` | only with `monthly`: 1 to 31 |
//! | `timezone` | an IANA time zone name |
//! | `missed` | `run_once` or `skip`: what to do about a run that was missed |
//! | `private` | whether the task runs in a private workspace |
//! | `connections` | the identifiers of the connections it needs, ascending, none twice |
//! | `public_query` | optional: the fixed text of a public query; not empty |
//! | `timer`, `version` | only for a change, and then both: the task that is changed and the version of its settings the change was made from |
//!
//! There is no cron expression. Lists have one accepted order, so the same
//! settings are the same bytes.
//!
//! **The time zone is checked for its form only**, the characters and
//! shape of an IANA name. Whether such a zone exists is checked where there
//! is a time zone database: this crate has none, on purpose, and the times
//! of the next runs are computed elsewhere.

use tovrel_manifest::{Key, Value, decode};

use crate::ParamError;

/// How deeply these parameters nest: the object, and the lists in it.
const DEPTH: usize = 2;

/// A day of the week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

impl Weekday {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "mon" => Self::Mon,
            "tue" => Self::Tue,
            "wed" => Self::Wed,
            "thu" => Self::Thu,
            "fri" => Self::Fri,
            "sat" => Self::Sat,
            "sun" => Self::Sun,
            _ => return None,
        })
    }
}

/// When the task repeats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Repeat {
    /// Every day.
    Daily,
    /// Monday to Friday.
    Weekdays,
    /// On these days of the week.
    Weekly(Vec<Weekday>),
    /// On this day of the month; a month without it is skipped.
    Monthly(u8),
}

/// What to do about a run that was missed while the host was off or paused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missed {
    /// Run the most recent missed one, once.
    RunOnce,
    /// Wait for the next time.
    Skip,
}

/// The task a change applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    /// The scheduled task's identifier.
    pub timer: [u8; 16],
    /// The version of its settings the user was shown.
    pub version: u64,
}

/// The settings of a repeating scheduled task, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// The whole task.
    pub task: String,
    /// The hour of the local time, 0 to 23.
    pub hour: u8,
    /// The minute, 0 to 59.
    pub minute: u8,
    /// When it repeats.
    pub repeat: Repeat,
    /// The IANA time zone name, checked for form only.
    pub timezone: String,
    /// What to do about a missed run.
    pub missed: Missed,
    /// Whether it runs in a private workspace.
    pub private: bool,
    /// The connections it needs.
    pub connections: Vec<[u8; 16]>,
    /// The fixed text of a public query, if it has one.
    pub public_query: Option<String>,
    /// For `timer.change`: what is changed.
    pub change: Option<Change>,
}

fn hex16(text: &str) -> Option<[u8; 16]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != 16 {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 16];
    for (slot, [high, low]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(out)
}

/// `HH:MM`, with both digits of each.
fn time(text: &str) -> Option<(u8, u8)> {
    let [h1, h2, b':', m1, m2] = text.as_bytes() else {
        return None;
    };
    let two = |tens: u8, ones: u8| {
        (tens.is_ascii_digit() && ones.is_ascii_digit()).then(|| (tens - b'0') * 10 + (ones - b'0'))
    };
    let (hour, minute) = (two(*h1, *h2)?, two(*m1, *m2)?);
    (hour < 24 && minute < 60).then_some((hour, minute))
}

/// The form of an IANA time zone name: parts of letters, digits, `_`, `+`
/// and `-`, starting with a letter, with `/` between them.
fn is_zone_name(text: &str) -> bool {
    !text.is_empty()
        && text.split('/').all(|part| {
            part.bytes()
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic())
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_+-".contains(&byte))
        })
}

/// Strictly ascending: sorted, and nothing twice.
fn ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| match pair {
        [first, second] => first < second,
        _ => true,
    })
}

fn text(value: Option<&Value>) -> Result<&str, ParamError> {
    match value {
        Some(Value::Str(text)) => Ok(text),
        Some(Value::Bool(_) | Value::Int(_) | Value::Array(_) | Value::Object(_)) | None => {
            Err(ParamError::Shape)
        }
    }
}

fn texts(value: Option<&Value>) -> Result<Vec<&str>, ParamError> {
    let Some(Value::Array(items)) = value else {
        return Err(ParamError::Shape);
    };
    items.iter().map(|item| text(Some(item))).collect()
}

impl Schedule {
    /// Checks parameters as they arrived. `change` says which operation
    /// they are for: a change must name the task and version, and a new
    /// task must not.
    pub fn parse(bytes: &[u8], change: bool) -> Result<Self, ParamError> {
        let Ok(Value::Object(members)) = decode(bytes, DEPTH) else {
            return Err(ParamError::Shape);
        };
        const KEYS: [&str; 12] = [
            "connections",
            "missed",
            "month_day",
            "private",
            "public_query",
            "repeat",
            "task",
            "time",
            "timer",
            "timezone",
            "version",
            "weekdays",
        ];
        if members.keys().any(|key| !KEYS.contains(&key.as_str())) {
            return Err(ParamError::Shape);
        }
        let get = |name: &str| Key::new(name).and_then(|key| members.get(&key));
        let bad = ParamError::Schedule;

        let task = text(get("task"))?;
        if task.is_empty() {
            return Err(bad);
        }
        let (hour, minute) = time(text(get("time"))?).ok_or(bad)?;
        let repeat = match (text(get("repeat"))?, get("weekdays"), get("month_day")) {
            ("daily", None, None) => Repeat::Daily,
            ("weekdays", None, None) => Repeat::Weekdays,
            ("weekly", days @ Some(_), None) => {
                let days = texts(days)?
                    .into_iter()
                    .map(Weekday::from_name)
                    .collect::<Option<Vec<_>>>()
                    .ok_or(bad)?;
                if days.is_empty() || !ascending(&days) {
                    return Err(bad);
                }
                Repeat::Weekly(days)
            }
            ("monthly", None, Some(Value::Int(day))) => match u8::try_from(day.get()) {
                Ok(day @ 1..=31) => Repeat::Monthly(day),
                Ok(_) | Err(_) => return Err(bad),
            },
            _ => return Err(bad),
        };
        let timezone = text(get("timezone"))?;
        if !is_zone_name(timezone) {
            return Err(bad);
        }
        let missed = match text(get("missed"))? {
            "run_once" => Missed::RunOnce,
            "skip" => Missed::Skip,
            _ => return Err(bad),
        };
        let Some(Value::Bool(private)) = get("private") else {
            return Err(ParamError::Shape);
        };
        let connections = texts(get("connections"))?
            .into_iter()
            .map(hex16)
            .collect::<Option<Vec<_>>>()
            .ok_or(bad)?;
        if !ascending(&connections) {
            return Err(bad);
        }
        let public_query = match get("public_query") {
            None => None,
            Some(value) => {
                let query = text(Some(value))?;
                if query.is_empty() {
                    return Err(bad);
                }
                Some(query.to_owned())
            }
        };
        let named = match (get("timer"), get("version")) {
            (None, None) => None,
            (Some(timer), Some(Value::Int(version))) => Some(Change {
                timer: hex16(text(Some(timer))?).ok_or(bad)?,
                version: version.get(),
            }),
            _ => return Err(ParamError::Shape),
        };
        if named.is_some() != change {
            return Err(bad);
        }
        Ok(Self {
            task: task.to_owned(),
            hour,
            minute,
            repeat,
            timezone: timezone.to_owned(),
            missed,
            private: *private,
            connections,
            public_query,
            change: named,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Settings with members replaced, added or (with `None`) removed.
    fn with(changes: &[(&str, Option<&str>)]) -> Vec<u8> {
        let mut members = vec![
            ("connections", "[]".to_owned()),
            ("missed", "\"run_once\"".to_owned()),
            ("private", "false".to_owned()),
            ("repeat", "\"daily\"".to_owned()),
            ("task", "\"Summarize the news.\"".to_owned()),
            ("time", "\"08:00\"".to_owned()),
            ("timezone", "\"Asia/Shanghai\"".to_owned()),
        ];
        for (key, json) in changes {
            members.retain(|(name, _)| name != key);
            if let Some(json) = json {
                members.push((key, (*json).to_owned()));
            }
        }
        members.sort();
        let body: Vec<String> = members
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        format!("{{{}}}", body.join(",")).into_bytes()
    }

    fn parse(changes: &[(&str, Option<&str>)]) -> Result<Schedule, ParamError> {
        Schedule::parse(&with(changes), false)
    }

    #[test]
    fn plain_settings_are_read_as_they_are_written() {
        let schedule = parse(&[]).unwrap();
        assert_eq!(schedule.task, "Summarize the news.");
        assert_eq!((schedule.hour, schedule.minute), (8, 0));
        assert_eq!(schedule.repeat, Repeat::Daily);
        assert_eq!(schedule.timezone, "Asia/Shanghai");
        assert_eq!(schedule.missed, Missed::RunOnce);
        assert!(!schedule.private);
        assert_eq!(schedule.connections, Vec::<[u8; 16]>::new());
        assert_eq!((schedule.public_query, schedule.change), (None, None));

        let id = "0a".repeat(16);
        let later = "0b".repeat(16);
        let schedule = parse(&[
            ("repeat", Some("\"weekly\"")),
            ("weekdays", Some("[\"mon\",\"thu\",\"sun\"]")),
            ("time", Some("\"23:59\"")),
            ("missed", Some("\"skip\"")),
            ("private", Some("true")),
            ("connections", Some(&format!("[\"{id}\",\"{later}\"]"))),
            ("public_query", Some("\"weather in Paris\"")),
        ])
        .unwrap();
        assert_eq!(
            schedule.repeat,
            Repeat::Weekly(vec![Weekday::Mon, Weekday::Thu, Weekday::Sun])
        );
        assert_eq!((schedule.hour, schedule.minute), (23, 59));
        assert_eq!(schedule.connections, [[0x0a; 16], [0x0b; 16]]);
        assert_eq!(schedule.public_query.as_deref(), Some("weather in Paris"));
        assert!(schedule.private);

        let schedule =
            parse(&[("repeat", Some("\"monthly\"")), ("month_day", Some("31"))]).unwrap();
        assert_eq!(schedule.repeat, Repeat::Monthly(31));
        assert_eq!(
            parse(&[("repeat", Some("\"weekdays\""))]).unwrap().repeat,
            Repeat::Weekdays
        );
    }

    #[test]
    fn the_keys_and_types_are_fixed() {
        for changes in [
            [("task", None)],
            [("time", None)],
            [("timezone", None)],
            [("missed", None)],
            [("private", None)],
            [("connections", None)],
            [("repeat", None)],
            [("cron", Some("\"* * * * *\""))],
            [("budget", Some("5"))],
            [("private", Some("\"false\""))],
            [("connections", Some("\"x\""))],
            [("task", Some("[\"x\"]"))],
            [("time", Some("800"))],
        ] {
            assert_eq!(parse(&changes), Err(ParamError::Shape), "{changes:?}");
        }
        assert_eq!(Schedule::parse(b"{}", false), Err(ParamError::Shape));
        assert_eq!(Schedule::parse(b"", false), Err(ParamError::Shape));
    }

    #[test]
    fn values_have_one_accepted_writing() {
        let id = "0a".repeat(16);
        let later = "0b".repeat(16);
        let refused: Vec<Vec<(&str, Option<String>)>> = vec![
            vec![("task", Some("\"\"".into()))],
            // Times.
            vec![("time", Some("\"8:00\"".into()))],
            vec![("time", Some("\"24:00\"".into()))],
            vec![("time", Some("\"08:60\"".into()))],
            vec![("time", Some("\"08:00:00\"".into()))],
            vec![("time", Some("\"0800\"".into()))],
            vec![("time", Some("\"\u{0660}8:00\"".into()))],
            // Repeat rules and what goes with them.
            vec![("repeat", Some("\"hourly\"".into()))],
            vec![("repeat", Some("\"0 8 * * *\"".into()))],
            vec![("repeat", Some("\"weekly\"".into()))],
            vec![("weekdays", Some("[\"mon\"]".into()))],
            vec![("month_day", Some("1".into()))],
            vec![
                ("repeat", Some("\"weekly\"".into())),
                ("weekdays", Some("[]".into())),
            ],
            vec![
                ("repeat", Some("\"weekly\"".into())),
                ("weekdays", Some("[\"thu\",\"mon\"]".into())),
            ],
            vec![
                ("repeat", Some("\"weekly\"".into())),
                ("weekdays", Some("[\"mon\",\"mon\"]".into())),
            ],
            vec![
                ("repeat", Some("\"weekly\"".into())),
                ("weekdays", Some("[\"Monday\"]".into())),
            ],
            vec![
                ("repeat", Some("\"weekly\"".into())),
                ("weekdays", Some("[\"mon\"]".into())),
                ("month_day", Some("1".into())),
            ],
            vec![("repeat", Some("\"monthly\"".into()))],
            vec![
                ("repeat", Some("\"monthly\"".into())),
                ("month_day", Some("0".into())),
            ],
            vec![
                ("repeat", Some("\"monthly\"".into())),
                ("month_day", Some("32".into())),
            ],
            vec![
                ("repeat", Some("\"monthly\"".into())),
                ("month_day", Some("\"1\"".into())),
            ],
            // Time zones.
            vec![("timezone", Some("\"\"".into()))],
            vec![("timezone", Some("\"Asia/\"".into()))],
            vec![("timezone", Some("\"/Asia\"".into()))],
            vec![("timezone", Some("\"Asia Shanghai\"".into()))],
            vec![("timezone", Some("\"../etc/passwd\"".into()))],
            vec![("timezone", Some("\"+08:00\"".into()))],
            vec![("missed", Some("\"always\"".into()))],
            // Connections.
            vec![("connections", Some("[\"0a\"]".into()))],
            vec![("connections", Some(format!("[\"{}\"]", "0A".repeat(16))))],
            vec![("connections", Some(format!("[\"{later}\",\"{id}\"]")))],
            vec![("connections", Some(format!("[\"{id}\",\"{id}\"]")))],
            vec![("public_query", Some("\"\"".into()))],
        ];
        for changes in refused {
            let changes: Vec<(&str, Option<&str>)> = changes
                .iter()
                .map(|(key, json)| (*key, json.as_deref()))
                .collect();
            assert_eq!(parse(&changes), Err(ParamError::Schedule), "{changes:?}");
        }
        for zone in [
            "UTC",
            "Etc/GMT+8",
            "America/Argentina/Buenos_Aires",
            "America/Port-au-Prince",
        ] {
            let json = format!("\"{zone}\"");
            assert!(parse(&[("timezone", Some(&json))]).is_ok(), "{zone}");
        }
    }

    #[test]
    fn a_change_names_the_task_and_the_version_it_was_made_from() {
        let id = format!("\"{}\"", "0c".repeat(16));
        let changed = with(&[("timer", Some(&id)), ("version", Some("3"))]);
        let schedule = Schedule::parse(&changed, true).unwrap();
        assert_eq!(
            schedule.change,
            Some(Change {
                timer: [0x0c; 16],
                version: 3
            })
        );
        // The same bytes are not settings for a new task, and settings for
        // a new task are not a change.
        assert_eq!(Schedule::parse(&changed, false), Err(ParamError::Schedule));
        assert_eq!(Schedule::parse(&with(&[]), true), Err(ParamError::Schedule));
        // One without the other, or of the wrong kind.
        for changes in [
            vec![("timer", Some(id.as_str()))],
            vec![("version", Some("3"))],
            vec![("timer", Some(id.as_str())), ("version", Some("\"3\""))],
        ] {
            assert_eq!(
                Schedule::parse(&with(&changes), true),
                Err(ParamError::Shape),
                "{changes:?}"
            );
        }
        let short = with(&[("timer", Some("\"0c\"")), ("version", Some("3"))]);
        assert_eq!(Schedule::parse(&short, true), Err(ParamError::Schedule));
    }
}
