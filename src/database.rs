//! Takes the values out of the text of a database error. The database repeats them in its
//! message: `Duplicate entry 'ann@example.com' for key 'users.email'`. The SQLSTATE and the names
//! of tables, columns and constraints stay, and so does the SQL, which has only placeholders.

use laravel::db::{DatabaseError, ServerError};
use serde_json::Value;

use crate::redact::MASK;

/// What tells the text of a database error from any other text.
const MARKS: [&str; 14] = [
    " (Connection: ",
    "(SQLSTATE ",
    "Duplicate entry '",
    " value: '",
    "error in your SQL syntax",
    "out of range in '",
    "no partition for value ",
    "invalid input ",
    "syntax error in ",
    "malformed ",
    "out of range",
    "Key (",
    "Failing row contains (",
    "syntax error at or near ",
];

/// The places where a database repeats a value: what is before it, and what is after it, the
/// first that is there. An empty end is the end of the text. The value may hold quotes itself, so
/// each reaches as far as it can.
const VALUES: [(&str, &[&str]); 10] = [
    // MySQL
    ("Duplicate entry '", &["' for key ", ""]),
    (" value: '", &["' for column ", "' for function ", "'"]),
    (" string '", &["' from "]),
    (" out of range in '", &["'"]),
    (" no partition for value ", &[""]),
    // PostgreSQL and SQLite
    (": \"", &["\""]),
    ("value \"", &["\" is out of range", "\" for "]),
    // The same in a text written with `{:?}`, as a dump is.
    (": \\\"", &["\\\""]),
    ("value \\\"", &["\\\" is out of range", "\\\" for "]),
    ("Failing row contains (", &[")"]),
];

/// The message of a database error found in an error's causes, and what is sent in its place.
#[derive(Clone, Debug)]
pub(crate) struct Message {
    text: String,
    clean: String,
}

/// The messages of the database errors that caused `error`, those that hold a value.
pub(crate) fn messages(error: &laravel::Error) -> Vec<Message> {
    error
        .chain()
        .filter_map(|cause| {
            let server = cause
                .downcast_ref::<DatabaseError>()
                .and_then(DatabaseError::as_server_error);
            server.or_else(|| cause.downcast_ref::<ServerError>())
        })
        .map(|server| Message {
            text: server.message.clone(),
            clean: if server.code.as_deref() == Some("P0001") || server.mysql_errno == Some(1644) {
                // The words of a trigger or a procedure are its own: where a value is can't be told.
                MASK.to_owned()
            } else {
                without_values(&server.message)
            },
        })
        .filter(|message| !message.text.is_empty() && message.text != message.clean)
        .collect()
}

/// Cleans every string in `value`, at any depth.
pub(crate) fn clean(value: &mut Value, messages: &[Message]) {
    match value {
        Value::String(text) => clean_text(text, messages),
        Value::Object(map) => map.values_mut().for_each(|value| clean(value, messages)),
        Value::Array(values) => values.iter_mut().for_each(|value| clean(value, messages)),
        _ => {}
    }
}

/// Cleans the text of a database error, or a text that repeats it, such as a log line.
pub(crate) fn clean_text(text: &mut String, messages: &[Message]) {
    // The framework logs an error's causes as a JSON list, with their quotes escaped.
    if text.starts_with('[')
        && let Ok(mut causes @ Value::Array(_)) = serde_json::from_str(text)
    {
        let before = causes.clone();
        clean(&mut causes, messages);
        if causes != before {
            *text = causes.to_string();
        }
        return;
    }

    for message in messages {
        if text.contains(&message.text) {
            *text = text.replace(&message.text, &message.clean);
        }
    }
    bound_values(text);
    if !MARKS.iter().any(|mark| text.contains(mark)) {
        return;
    }

    // An error written with `{:?}` tells its message, its SQL and then its causes.
    let parts: Vec<String> = text
        .split("\n\nCaused by:")
        .map(|part| {
            let sql = part.rfind(" (Connection: ").unwrap_or(part.len());
            // `{:#}` tells the causes after the SQL.
            without_values(&part[..sql]) + &without_values(&part[sql..])
        })
        .collect();
    *text = parts.join("\n\nCaused by:");
}

/// Masks the values bound with `bind_visible`, which a query shows when written with `{:?}`:
/// `Binding { type_name: "&str", value: Some("\"ann@example.com\"") }`.
fn bound_values(text: &mut String) {
    const OPEN: &str = ", value: Some(\"";
    let mut from = 0;
    while let Some(binding) = text[from..].find("Binding { type_name: \"").map(|at| from + at)
        && let Some(start) = text[binding..].find(OPEN).map(|at| binding + at + OPEN.len())
    {
        let mut escaped = false;
        let end = text[start..].find(|c| {
            let ends = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            ends
        });
        let end = end.map_or(text.len(), |at| start + at);
        text.replace_range(start..end, MASK);
        from = start + MASK.len();
    }
}

fn without_values(message: &str) -> String {
    let mut text = near(message);
    for (open, closes) in VALUES {
        if let Some(start) = text.find(open).map(|at| at + open.len()) {
            mask(&mut text, start, closes);
        }
    }
    // `Key (email)=(ann@example.com) already exists.`
    if let Some(key) = text.find("Key (")
        && let Some(at) = text[key..].find(")=(")
    {
        let ends = [
            ") already exists",
            ") is not present in table ",
            ") is still referenced from table ",
            "",
        ];
        mask(&mut text, key + at + 3, &ends);
    }
    text
}

fn mask(text: &mut String, start: usize, closes: &[&str]) {
    if let Some(length) = closes.iter().find_map(|close| text[start..].rfind(close)) {
        text.replace_range(start..start + length, MASK);
    }
}

/// The SQL quoted in a syntax error, up to the first value in it. PostgreSQL and SQLite quote one
/// word, and a value has quotes of its own there.
fn near(message: &str) -> String {
    let mut text = message.to_owned();
    if let Some(start) = text.find(" near '").map(|at| at + 7)
        && let Some(end) = text[start..].rfind("' at line ").map(|at| start + at)
        && let Some(value) = text[start..end].find(|c: char| c == '\'' || c == '"' || c.is_ascii_digit())
    {
        text.replace_range(start + value..end, MASK);
    }
    if let Some(start) = text.find(" near \"").map(|at| at + 7)
        && let Some(end) = text[start..].rfind('"').map(|at| start + at)
    {
        let word = &text[start..end];
        if word.chars().count() > 1 && !word.chars().all(|c| c.is_alphanumeric() || c == '_') {
            text.replace_range(start..end, MASK);
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_leave_a_database_error_and_names_stay() {
        for (text, expected) in [
            (
                "Duplicate entry 'o'brien@x.test' for key 'users.email' (Connection: mysql, Driver: MySQL, SQL: INSERT INTO users (email) VALUES (?))",
                "Duplicate entry '***' for key 'users.email' (Connection: mysql, Driver: MySQL, SQL: INSERT INTO users (email) VALUES (?))",
            ),
            (
                "Duplicate entry 'a@x.test' for key 'users.email' (Connection: mysql, Driver: MySQL, SQL: SELECT ?): Duplicate entry 'a@x.test' for key 'users.email'",
                "Duplicate entry '***' for key 'users.email' (Connection: mysql, Driver: MySQL, SQL: SELECT ?): Duplicate entry '***' for key 'users.email'",
            ),
            (
                "Incorrect integer value: 'a 'b' c' for column 'age' at row 1",
                "Incorrect integer value: '***' for column 'age' at row 1",
            ),
            (
                "Truncated incorrect DOUBLE value: 'a@x.test'",
                "Truncated incorrect DOUBLE value: '***'",
            ),
            (
                "BIGINT UNSIGNED value is out of range in '(5 - 1234)'",
                "BIGINT UNSIGNED value is out of range in '***'",
            ),
            (
                "You have an error in your SQL syntax; near 'FORM users WHERE email = 'a@x.test'' at line 1",
                "You have an error in your SQL syntax; near 'FORM users WHERE email = ***' at line 1",
            ),
            (
                "Data too long for column 'name' at row 1",
                "Data too long for column 'name' at row 1",
            ),
            (
                "saving: invalid input syntax for type integer: \"a \"b\" c\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT * FROM \"users\")",
                "saving: invalid input syntax for type integer: \"***\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT * FROM \"users\")",
            ),
            (
                "duplicate key value violates unique constraint \"users_email_unique\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT 1)",
                "duplicate key value violates unique constraint \"users_email_unique\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT 1)",
            ),
            (
                "value \"99999999999\" is out of range for type integer",
                "value \"***\" is out of range for type integer",
            ),
            (
                "invalid value \"a@x.\" for \"YYYY\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT 1)",
                "invalid value \"***\" for \"YYYY\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT 1)",
            ),
            (
                r#""invalid input syntax for type integer: \"a@x.test\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT 1)""#,
                r#""invalid input syntax for type integer: \"***\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT 1)""#,
            ),
            ("syntax error at or near \"FORM\"", "syntax error at or near \"FORM\""),
            (
                "syntax error at or near \"'a@x.test'\"",
                "syntax error at or near \"***\"",
            ),
            (
                "Key (lower(email), name)=(a@x.test, A)n) already exists.",
                "Key (lower(email), name)=(***) already exists.",
            ),
            (
                "Failing row contains (1, a@x.test, null).",
                "Failing row contains (***).",
            ),
            (
                "Error { error: malformed array literal: \"a@x.test\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT 1)\n\nCaused by:\n    malformed array literal: \"a@x.test\" }",
                "Error { error: malformed array literal: \"***\" (Connection: pg, Driver: PostgreSQL, SQL: SELECT 1)\n\nCaused by:\n    malformed array literal: \"***\" }",
            ),
            (
                r#"["malformed array literal: \"a@x.test\"","other"]"#,
                r#"["malformed array literal: \"***\"","other"]"#,
            ),
            (
                "the mail to \"Ann\": \"a@x.test\" failed near 'x'",
                "the mail to \"Ann\": \"a@x.test\" failed near 'x'",
            ),
        ] {
            let mut cleaned = text.to_owned();
            clean_text(&mut cleaned, &[]);
            assert_eq!(cleaned, expected);
        }
    }

    #[test]
    fn a_query_written_whole_shows_no_value() {
        let mut text = r#"[Binding { type_name: "i32", value: None }, Binding { type_name: "&str", value: Some("\"a\\\"b@x.test\"") }, Binding { type_name: "i64", value: Some("7") }], read: false"#.to_owned();

        clean_text(&mut text, &[]);

        assert!(!text.contains("x.test") && !text.contains('7'), "{text}");
        assert!(text.ends_with(r#"value: Some("***") }], read: false"#), "{text}");
    }

    #[test]
    fn a_message_seen_in_an_error_is_taken_out_everywhere() {
        let messages = [Message {
            text: "User \"a@x.test\" is known".into(),
            clean: MASK.into(),
        }];
        let mut value = serde_json::json!({
            "error": "saving: User \"a@x.test\" is known",
            "causes": serde_json::json!(["User \"a@x.test\" is known"]).to_string(),
        });

        clean(&mut value, &messages);

        assert_eq!(
            value,
            serde_json::json!({"error": "saving: ***", "causes": "[\"***\"]"})
        );
    }
}
