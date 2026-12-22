//! Hides secrets before anything leaves the app, as the PHP package's `Redactor` does.

use serde_json::Value;

use crate::config::matches;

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
    fn long_text_is_cut_on_a_character_boundary() {
        let mut text = "aé".repeat(4);
        truncate_text(&mut text, 4);
        assert_eq!(text, "aéa… [8 more bytes]");
    }
}
