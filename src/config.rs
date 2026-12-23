use laravel::config::Env;

/// Wiretap's settings, read from `WIRETAP_*` variables, with the same names as the PHP package.
///
/// An application may change them in `with_config`:
///
/// ```no_run
/// use wiretap_laravel::WiretapConfig;
///
/// laravel::Application::configure().with_config(|config, _| {
///     config.section_mut::<WiretapConfig>().ignore_paths.push("up".into());
/// });
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WiretapConfig {
    /// Whether anything is recorded and sent (`WIRETAP_ENABLED`). Off unless set.
    pub enabled: bool,
    /// Where the payloads go (`WIRETAP_URL`), Wiretap's ingest port.
    pub url: String,
    /// The key the server asks for (`WIRETAP_INGEST_KEY`), sent as `X-Wiretap-Key`.
    pub ingest_key: Option<String>,
    /// How long one send may take, in milliseconds (`WIRETAP_TIMEOUT_MS`).
    pub timeout_ms: u64,
    /// The share of traces sent, from `0` to `1` (`WIRETAP_SAMPLE`). The choice depends on the
    /// trace id only, as the server's own sampling does, so a trace is kept or dropped whole. A
    /// request, job or command that failed is always sent.
    pub sample: f64,
    /// At most this many spans per request, job or command (`WIRETAP_MAX_EVENTS`); past it they
    /// are only counted. Exceptions are always kept.
    pub max_events: usize,
    /// Longer text (SQL, log lines, values) is cut to this many bytes (`WIRETAP_MAX_STRING_BYTES`).
    pub max_string_bytes: usize,
    /// The largest payload sent, before gzip (`WIRETAP_MAX_PAYLOAD_BYTES`).
    pub max_payload_bytes: usize,
    /// How many finished traces wait to be sent (`WIRETAP_BUFFER_SIZE`). When the buffer is full
    /// the oldest is dropped and counted.
    pub buffer_size: usize,
    /// Keys whose values become `***` before anything leaves the app, at any depth: headers, query
    /// values, log fields. `*` stands for anything; case and `-`/`_` don't matter.
    /// `WIRETAP_MASK_FIELDS` (comma-separated) adds to the defaults.
    pub mask_fields: Vec<String>,
    /// Request paths that are not recorded, without the leading `/`; `*` stands for anything.
    pub ignore_paths: Vec<String>,
    /// Console commands that are not recorded; `*` stands for anything. Long-running commands
    /// such as `serve` and `queue:work` are never recorded: their requests and jobs are.
    pub ignore_commands: Vec<String>,
}

const MASK_FIELDS: [&str; 14] = [
    "*password*",
    "*token*",
    "*secret*",
    "*api_key*",
    "*apikey*",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "php-auth-pw",
    "*credit_card*",
    "*card_number*",
    "cvv",
    "cvc",
];

const IGNORE_COMMANDS: [&str; 10] = [
    "schedule:run",
    "schedule:work",
    "queue:work",
    "queue:listen",
    "queue:restart",
    "list",
    "help",
    "env",
    "route:*",
    "config:*",
];

impl WiretapConfig {
    pub(crate) fn from_env(env: &Env) -> Self {
        let mut mask_fields: Vec<String> = MASK_FIELDS.iter().map(|&field| field.to_owned()).collect();
        if let Some(extra) = env.get::<String>("WIRETAP_MASK_FIELDS") {
            mask_fields.extend(
                extra
                    .split(',')
                    .map(str::trim)
                    .filter(|field| !field.is_empty())
                    .map(str::to_owned),
            );
        }

        Self {
            enabled: env.get("WIRETAP_ENABLED").unwrap_or(false),
            url: env
                .get("WIRETAP_URL")
                .unwrap_or_else(|| "http://localhost:9090/ingest".to_owned()),
            ingest_key: env.get::<String>("WIRETAP_INGEST_KEY").filter(|key| !key.is_empty()),
            timeout_ms: env.get("WIRETAP_TIMEOUT_MS").unwrap_or(2000),
            sample: env.get("WIRETAP_SAMPLE").unwrap_or(1.0),
            max_events: env.get("WIRETAP_MAX_EVENTS").unwrap_or(2000),
            max_string_bytes: env.get("WIRETAP_MAX_STRING_BYTES").unwrap_or(65_536),
            max_payload_bytes: env.get("WIRETAP_MAX_PAYLOAD_BYTES").unwrap_or(50 * 1024 * 1024),
            buffer_size: env.get("WIRETAP_BUFFER_SIZE").unwrap_or(1000),
            mask_fields,
            ignore_paths: Vec::new(),
            ignore_commands: IGNORE_COMMANDS.iter().map(|&command| command.to_owned()).collect(),
        }
    }
}

/// Whether `value` matches `pattern`, where `*` stands for any run of characters.
pub(crate) fn matches(pattern: &str, value: &str) -> bool {
    let Some((first, rest)) = pattern.split_once('*') else {
        return pattern == value;
    };
    let Some(mut value) = value.strip_prefix(first) else {
        return false;
    };

    let mut parts: Vec<&str> = rest.split('*').collect();
    let last = parts.pop().unwrap_or_default();
    for part in parts {
        match value.find(part) {
            Some(at) => value = &value[at + part.len()..],
            None => return false,
        }
    }
    value.len() >= last.len() && value.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stars_stand_for_anything() {
        assert!(matches("*token*", "remember_token"));
        assert!(matches("*token*", "token"));
        assert!(matches("route:*", "route:list"));
        assert!(matches("a*b*c", "a-b-c"));
        assert!(!matches("a*b*c", "a-c"));
        assert!(matches("cookie", "cookie"));
        assert!(!matches("cookie", "set-cookie"));
        assert!(!matches("ab*ba", "aba"));
    }

    #[test]
    fn env_names_match_the_php_package() {
        let env = Env::from_iter([
            ("WIRETAP_ENABLED", "true"),
            ("WIRETAP_URL", "http://wiretap:9090/ingest"),
            ("WIRETAP_INGEST_KEY", "key"),
            ("WIRETAP_SAMPLE", "0.5"),
            ("WIRETAP_MASK_FIELDS", "ssn, pin"),
        ]);

        let config = WiretapConfig::from_env(&env);

        assert!(config.enabled);
        assert_eq!(config.url, "http://wiretap:9090/ingest");
        assert_eq!(config.ingest_key.as_deref(), Some("key"));
        assert!((config.sample - 0.5).abs() < f64::EPSILON);
        assert!(config.mask_fields.contains(&"*password*".to_owned()));
        assert!(config.mask_fields.ends_with(&["ssn".to_owned(), "pin".to_owned()]));
    }

    #[test]
    fn off_unless_enabled() {
        assert!(!WiretapConfig::from_env(&Env::default()).enabled);
    }
}
