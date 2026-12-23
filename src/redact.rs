//! Hides secrets before anything leaves the app, as the PHP package's `Redactor` does.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::config::matches;
use crate::sql::secret_values;

/// What a secret value becomes.
pub(crate) const MASK: &str = "***";

/// Masks the values of secret keys. A key is secret when it matches one of the patterns
/// (`*token*`, `authorization`): `*` stands for anything, letters of any case match, and `-` and
/// `_` are the same, so `*api_key*` also covers the `X-Api-Key` header.
#[derive(Debug, Clone)]
pub(crate) struct Redactor {
    patterns: Vec<String>,
}

impl Redactor {
    pub(crate) fn new(patterns: &[String]) -> Self {
        Self {
            patterns: patterns.iter().map(|pattern| normalize(pattern)).collect(),
        }
    }

    pub(crate) fn sensitive(&self, key: &str) -> bool {
        let key = normalize(key);
        self.patterns.iter().any(|pattern| matches(pattern, &key))
    }

    /// The value with every secret key's value masked, at any depth.
    pub(crate) fn redact(&self, value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, value) in map.iter_mut() {
                    if self.sensitive(key) {
                        *value = Value::String(MASK.to_owned());
                    } else {
                        self.redact(value);
                    }
                }
            }
            Value::Array(values) => values.iter_mut().for_each(|value| self.redact(value)),
            _ => {}
        }
    }

    /// The values bound with `bind_visible`, written as `{:?}` writes them. A value is masked when
    /// the SQL compares it with a secret column or writes it there, and so are the secret keys of a
    /// JSON value and the same text elsewhere in the statement.
    pub(crate) fn bindings(&self, sql: &str, bindings: Vec<String>) -> Vec<Value> {
        let secret = if self.mentioned(sql) {
            secret_values(sql, self)
        } else {
            BTreeMap::new()
        };
        // A statement that wasn't read right: which value is whose can't be told.
        let misread = self.mentioned(sql) && secret.len() != bindings.len();
        let is_secret = |position: usize| misread || secret.get(&position) == Some(&true);
        // A search over a name and an email gives both the same text: it is secret in both places.
        let values: Vec<String> = bindings
            .iter()
            .enumerate()
            .filter(|(position, value)| is_secret(*position) && value.contains('"') && plain(value) != "\"\"")
            .map(|(_, value)| plain(value).to_owned())
            .collect();

        bindings
            .into_iter()
            .enumerate()
            .map(|(position, value)| {
                if is_secret(position) || values.iter().any(|secret| secret == plain(&value)) {
                    MASK.into()
                } else {
                    self.debugged(value).into()
                }
            })
            .collect()
    }

    /// A value as `{:?}` writes it, with the secret keys of its JSON masked. A struct with a
    /// secret field is masked whole.
    fn debugged(&self, value: String) -> String {
        if !self.mentioned(&value) {
            return value;
        }
        let Ok(text) = serde_json::from_str::<String>(plain(&value)) else {
            return MASK.to_owned();
        };
        match serde_json::from_str(&text) {
            Ok(mut json @ (Value::Object(_) | Value::Array(_))) => {
                self.redact(&mut json);
                format!("{:?}", json.to_string())
            }
            _ => value,
        }
    }

    /// Whether the text may hold a secret name: the longest plain part of any pattern.
    fn mentioned(&self, text: &str) -> bool {
        let text = normalize(text);
        self.patterns.iter().any(|pattern| {
            let part = pattern.split('*').max_by_key(|part| part.len());
            part.is_some_and(|part| text.contains(part))
        })
    }

    /// A query string, such as `page=2&token=abc`, with the values of secret keys masked.
    pub(crate) fn query(&self, query: &str) -> String {
        query
            .split('&')
            .map(|pair| match pair.split_once('=') {
                Some((key, _)) if self.sensitive(key) => format!("{key}={MASK}"),
                _ => pair.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("&")
    }
}

/// `"ann"` of `Some("ann")`.
fn plain(value: &str) -> &str {
    value
        .strip_prefix("Some(")
        .and_then(|value| value.strip_suffix(')'))
        .unwrap_or(value)
}

fn normalize(key: &str) -> String {
    key.to_lowercase().replace('-', "_")
}

/// Cuts strings longer than `max` bytes, at any depth, with a marker saying how much went.
pub(crate) fn truncate(value: &mut Value, max: usize) {
    match value {
        Value::String(text) => truncate_text(text, max),
        Value::Object(map) => map.values_mut().for_each(|value| truncate(value, max)),
        Value::Array(values) => values.iter_mut().for_each(|value| truncate(value, max)),
        _ => {}
    }
}

pub(crate) fn truncate_text(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let cut = text.len() - end;
    text.truncate(end);
    text.push_str(&format!("… [{cut} more bytes]"));
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn redactor() -> Redactor {
        Redactor::new(&[
            "*token*".into(),
            "*api_key*".into(),
            "authorization".into(),
            "*password*".into(),
        ])
    }

    #[test]
    fn secret_keys_are_masked_at_any_depth() {
        let mut value = json!({
            "Authorization": "Bearer abc",
            "X-Api-Key": "k",
            "user": {"email": "a@example.com", "remember_token": "t"},
            "list": [{"password": "p"}],
        });

        redactor().redact(&mut value);

        assert_eq!(
            value,
            json!({
                "Authorization": "***",
                "X-Api-Key": "***",
                "user": {"email": "a@example.com", "remember_token": "***"},
                "list": [{"password": "***"}],
            })
        );
    }

    #[test]
    fn query_values_of_secret_keys_are_masked() {
        assert_eq!(redactor().query("page=2&api_token=abc&q"), "page=2&api_token=***&q");
    }

    #[test]
    fn values_of_secret_columns_are_masked() {
        let redactor = Redactor::new(&["*email*".into()]);
        let bindings = |sql: &str, values: &[&str]| {
            let shown = values.iter().map(|value| (*value).to_owned()).collect();
            json!(redactor.bindings(sql, shown))
        };

        assert_eq!(
            bindings(
                "select * from users where email = $1 and name = $2",
                &[r#""a@x.test""#, r#""Ann""#]
            ),
            json!(["***", r#""Ann""#])
        );
        assert_eq!(
            bindings(
                "select * from users where name ilike ? or email ilike ? or id = ?",
                &[r#"Some("%ann%")"#, r#""%ann%""#, "7"]
            ),
            json!(["***", "***", "7"])
        );
        assert_eq!(
            bindings(
                "update users set data = ?, note = ?, extra = ?",
                &[
                    r#""{\"city\":\"Lviv\",\"email\":\"a@x.test\"}""#,
                    r#""by email""#,
                    r#"Contact { email: "a@x.test" }"#
                ]
            ),
            json!([r#""{\"city\":\"Lviv\",\"email\":\"***\"}""#, r#""by email""#, "***"])
        );
        assert_eq!(
            bindings("select 'it\\'s' where email = ? and id = ?", &[r#""a@x.test""#, "7"]),
            json!(["***", "***"])
        );
    }

    #[test]
    fn long_text_is_cut_on_a_character_boundary() {
        let mut text = "aé".repeat(4);
        truncate_text(&mut text, 4);
        assert_eq!(text, "aéa… [8 more bytes]");
    }
}
