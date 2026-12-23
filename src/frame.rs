//! A request, job, command or scheduled task being recorded, and what it becomes in format v2.

use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::{WiretapConfig, matches};
use crate::database;
use crate::redact::{Redactor, truncate, truncate_text};

/// What a trace is, as the server names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TraceKind {
    Request,
    Job,
    Command,
    Schedule,
}

/// What a span inside a trace is, as the server names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SpanKind {
    Query,
    Transaction,
    Cache,
    Http,
    Mail,
    Log,
    View,
    Exception,
    Validation,
    Dump,
}

impl SpanKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Transaction => "transaction",
            Self::Cache => "cache",
            Self::Http => "http",
            Self::Mail => "mail",
            Self::Log => "log",
            Self::View => "view",
            Self::Exception => "exception",
            Self::Validation => "validation",
            Self::Dump => "dump",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SpanStatus {
    Ok,
    Error,
}

/// A trace as format v2 sends it.
#[derive(Debug, Serialize)]
pub(crate) struct TraceOut {
    pub trace_id: String,
    pub span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    pub kind: TraceKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<i64>,
    pub started_at: f64,
    pub duration_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub attributes: Map<String, Value>,
}

/// A span as format v2 sends it.
#[derive(Debug, Serialize)]
pub(crate) struct SpanOut {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: String,
    pub kind: SpanKind,
    pub name: String,
    pub started_at: f64,
    pub duration_ms: f64,
    pub status: SpanStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub attributes: Map<String, Value>,
}

/// A finished trace with its spans, waiting to be sent.
#[derive(Debug)]
pub(crate) struct Finished {
    pub trace: TraceOut,
    pub spans: Vec<SpanOut>,
}

/// Something that happened inside a frame, before it gets its ids.
#[derive(Debug)]
pub(crate) struct Recorded {
    pub kind: SpanKind,
    pub name: String,
    pub started_at: f64,
    pub duration_ms: f64,
    pub failed: bool,
    pub location: Option<String>,
    pub attributes: Map<String, Value>,
}

impl Recorded {
    pub(crate) fn now(kind: SpanKind, name: impl Into<String>) -> Self {
        Self {
            kind,
            name: name.into(),
            started_at: unix_now(),
            duration_ms: 0.0,
            failed: false,
            location: None,
            attributes: Map::new(),
        }
    }

    /// A span that took `duration_ms` and ended now.
    pub(crate) fn ended(kind: SpanKind, name: impl Into<String>, duration_ms: f64) -> Self {
        let mut recorded = Self::now(kind, name);
        recorded.started_at -= duration_ms / 1000.0;
        recorded.duration_ms = duration_ms;
        recorded
    }

    pub(crate) fn attribute(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.attributes.insert(key.to_owned(), value.into());
        self
    }
}

/// A request, job, command or scheduled task being recorded.
#[derive(Debug)]
pub(crate) struct Frame {
    pub kind: TraceKind,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    started_at: f64,
    started: Instant,
    /// The framework span's fields, such as a request's method, route and status.
    pub fields: Map<String, Value>,
    /// What the adapter learned besides, such as a request's headers or a job's outcome.
    pub attributes: Map<String, Value>,
    pub error: Option<String>,
    /// The messages of the database errors it saw, whose values are taken out of everything it sends.
    pub database_errors: Vec<database::Message>,
    spans: Vec<Recorded>,
    dropped: BTreeMap<&'static str, u64>,
}

impl Frame {
    /// A frame that continues `parent` (trace id and span id), or starts a trace of its own.
    pub(crate) fn new(kind: TraceKind, fields: Map<String, Value>, parent: Option<(String, String)>) -> Self {
        let (trace_id, parent_span_id) = match parent {
            Some((trace_id, span_id)) => (trace_id, Some(span_id)),
            None => (new_trace_id(), None),
        };

        Self {
            kind,
            trace_id,
            span_id: new_span_id(),
            parent_span_id,
            started_at: unix_now(),
            started: Instant::now(),
            fields,
            attributes: Map::new(),
            error: None,
            database_errors: Vec::new(),
            spans: Vec::new(),
            dropped: BTreeMap::new(),
        }
    }

    /// The `traceparent` that continues this frame, for a job it queues.
    pub(crate) fn traceparent(&self) -> String {
        format!("00-{}-{}-01", self.trace_id, self.span_id)
    }

    /// Joins the trace `traceparent` names, as the frame's parent.
    pub(crate) fn continue_from(&mut self, traceparent: &str) {
        if let Some((trace_id, span_id)) = parse_traceparent(traceparent) {
            self.trace_id = trace_id;
            self.parent_span_id = Some(span_id);
        }
    }

    /// Keeps a span, or only counts it once the frame holds `max` of them. Exceptions are always kept.
    pub(crate) fn record(&mut self, recorded: Recorded, config: &WiretapConfig) {
        if self.spans.len() >= config.max_events && recorded.kind != SpanKind::Exception {
            *self.dropped.entry(recorded.kind.as_str()).or_default() += 1;
            return;
        }
        self.spans.push(recorded);
    }

    /// The frame as format v2, or `None` when it is not sent: an ignored path, or a trace the
    /// sample leaves out.
    pub(crate) fn finish(mut self, config: &WiretapConfig, redactor: &Redactor) -> Option<Finished> {
        let duration_ms = self.started.elapsed().as_secs_f64() * 1000.0;
        let field = |name: &str| self.fields.get(name).and_then(text);

        let mut trace = TraceOut {
            trace_id: self.trace_id.clone(),
            span_id: self.span_id.clone(),
            parent_span_id: self.parent_span_id.clone(),
            kind: self.kind,
            name: String::new(),
            method: None,
            path: None,
            status: None,
            started_at: self.started_at,
            duration_ms,
            error: self.error.take(),
            attributes: std::mem::take(&mut self.attributes),
        };

        match self.kind {
            TraceKind::Request => {
                let method = field("method").unwrap_or_else(|| "GET".to_owned());
                let path = field("path").unwrap_or_else(|| "/".to_owned());
                if config
                    .ignore_paths
                    .iter()
                    .any(|pattern| matches(pattern, path.trim_start_matches('/')))
                {
                    return None;
                }
                let route = field("route").or_else(|| field("http.route"));
                trace.name = format!("{method} {}", route.as_deref().unwrap_or(&path));
                trace.status = self.fields.get("http.response.status_code").and_then(Value::as_i64);
                trace.method = Some(method);
                trace.path = Some(path);
                if let Some(route) = route {
                    trace.attributes.insert("route".into(), route.into());
                }
                if let Some(id) = field("id") {
                    trace.attributes.insert("request_id".into(), id.into());
                }
            }
            TraceKind::Job => {
                trace.name = field("job").unwrap_or_default();
                for (from, to) in [("id", "job_id"), ("connection", "connection"), ("queue", "queue")] {
                    if let Some(value) = field(from) {
                        trace.attributes.insert(to.into(), value.into());
                    }
                }
                if let Some(attempt) = self.fields.get("attempt") {
                    trace.attributes.insert("attempt".into(), attempt.clone());
                }
            }
            TraceKind::Command => {
                trace.name = field("command").unwrap_or_default();
                trace.status = Some(
                    self.fields
                        .get("process.exit.code")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                );
            }
            TraceKind::Schedule => {
                trace.name = field("task").unwrap_or_default();
            }
        }

        // What failed is sent whatever the share.
        let failed = trace.error.is_some()
            || self.spans.iter().any(|span| span.kind == SpanKind::Exception)
            || match self.kind {
                TraceKind::Request => trace.status.is_some_and(|status| status >= 500),
                _ => trace.status.is_some_and(|status| status != 0),
            };
        if !failed && !keeps(&trace.trace_id, config.sample) {
            return None;
        }

        if !self.dropped.is_empty() {
            trace.attributes.insert("dropped_events".into(), json!(self.dropped));
        }
        trace.attributes.insert("pid".into(), std::process::id().into());
        redactor.redact_map(&mut trace.attributes);
        clean_map(&mut trace.attributes, &self.database_errors);
        if let Some(error) = &mut trace.error {
            database::clean_text(error, &self.database_errors);
        }
        truncate_map(&mut trace.attributes, config.max_string_bytes);
        truncate_text(&mut trace.name, config.max_string_bytes);

        let spans = self
            .spans
            .into_iter()
            .map(|mut recorded| {
                database::clean_text(&mut recorded.name, &self.database_errors);
                clean_map(&mut recorded.attributes, &self.database_errors);
                truncate_text(&mut recorded.name, config.max_string_bytes);
                truncate_map(&mut recorded.attributes, config.max_string_bytes);
                SpanOut {
                    trace_id: trace.trace_id.clone(),
                    span_id: new_span_id(),
                    parent_span_id: trace.span_id.clone(),
                    kind: recorded.kind,
                    name: recorded.name,
                    started_at: recorded.started_at,
                    duration_ms: recorded.duration_ms.max(0.0),
                    status: if recorded.failed {
                        SpanStatus::Error
                    } else {
                        SpanStatus::Ok
                    },
                    location: recorded.location,
                    attributes: recorded.attributes,
                }
            })
            .collect();

        Some(Finished { trace, spans })
    }
}

impl Redactor {
    pub(crate) fn redact_map(&self, map: &mut Map<String, Value>) {
        let mut value = Value::Object(std::mem::take(map));
        self.redact(&mut value);
        if let Value::Object(redacted) = value {
            *map = redacted;
        }
    }
}

fn clean_map(map: &mut Map<String, Value>, errors: &[database::Message]) {
    map.values_mut().for_each(|value| database::clean(value, errors));
}

fn truncate_map(map: &mut Map<String, Value>, max: usize) {
    map.values_mut().for_each(|value| truncate(value, max));
}

/// A field's value as text: a string as it is, a number or bool written out.
pub(crate) fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// Seconds since the Unix epoch, with a fraction.
pub(crate) fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

/// A W3C trace id: 32 hex digits, never all zeros.
pub(crate) fn new_trace_id() -> String {
    format!("{:032x}", fastrand::u128(1..))
}

/// A W3C span id: 16 hex digits, never all zeros.
pub(crate) fn new_span_id() -> String {
    format!("{:016x}", fastrand::u64(1..))
}

/// The trace id and span id of a `traceparent` (`00-<trace id>-<span id>-<flags>`).
pub(crate) fn parse_traceparent(header: &str) -> Option<(String, String)> {
    let header = header.trim().to_ascii_lowercase();
    let mut parts = header.split('-');
    let (version, trace_id, span_id, flags) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let hex = |part: &str, len: usize| part.len() == len && part.bytes().all(|byte| byte.is_ascii_hexdigit());
    if parts.next().is_some() || !hex(version, 2) || !hex(trace_id, 32) || !hex(span_id, 16) || !hex(flags, 2) {
        return None;
    }
    if trace_id.bytes().all(|byte| byte == b'0') || span_id.bytes().all(|byte| byte == b'0') {
        return None;
    }
    Some((trace_id.to_owned(), span_id.to_owned()))
}

/// Whether a trace is kept when only `rate` of them are: the same choice as the server's
/// `WIRETAP_SAMPLE`, so both keep the same traces.
pub(crate) fn keeps(trace_id: &str, rate: f64) -> bool {
    if rate >= 1.0 {
        return true;
    }
    if rate <= 0.0 || rate.is_nan() {
        return false;
    }

    #[expect(clippy::cast_precision_loss, reason = "a share, not a count")]
    let share = hash(trace_id.as_bytes()) as f64 / u64::MAX as f64;
    share < rate
}

/// FNV-1a, 64 bits, followed by a mix so close inputs spread over the whole range.
fn hash(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^ (hash >> 33)
}

#[cfg(test)]
mod tests {
    use laravel::config::Env;

    use super::*;

    fn config() -> WiretapConfig {
        WiretapConfig::from_env(&Env::default())
    }

    fn redactor() -> Redactor {
        Redactor::new(&config().mask_fields)
    }

    fn fields(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => unreachable!(),
        }
    }

    #[test]
    fn a_database_error_is_sent_without_values() {
        let text = "Duplicate entry 'a@x.test' for key 'users.email' (Connection: mysql, Driver: MySQL, SQL: SELECT ?)";
        let mut frame = Frame::new(TraceKind::Job, Map::new(), None);
        frame.error = Some(format!("DatabaseError: {text}"));
        frame.record(
            Recorded::now(SpanKind::Exception, "DatabaseError").attribute("message", text),
            &config(),
        );
        frame.record(
            Recorded::now(SpanKind::Log, format!("Import: {text}"))
                .attribute("context", json!({"error": text, "causes": json!([text]).to_string()})),
            &config(),
        );

        let finished = frame.finish(&config(), &redactor()).unwrap();

        let sent = json!([finished.trace, finished.spans]).to_string();
        assert!(!sent.contains("a@x.test"), "{sent}");
        assert_eq!(sent.matches("Duplicate entry '***' for key 'users.email'").count(), 5);
    }

    #[test]
    fn a_request_is_named_by_its_route_and_keeps_its_status() {
        let mut frame = Frame::new(
            TraceKind::Request,
            fields(json!({"method": "GET", "path": "/orders/7", "id": "r1"})),
            None,
        );
        frame.fields.insert("route".into(), json!("/orders/{order}"));
        frame.fields.insert("http.response.status_code".into(), json!(404));
        frame.record(Recorded::now(SpanKind::Log, "hello"), &config());

        let finished = frame.finish(&config(), &redactor()).unwrap();

        assert_eq!(finished.trace.name, "GET /orders/{order}");
        assert_eq!(finished.trace.path.as_deref(), Some("/orders/7"));
        assert_eq!(finished.trace.status, Some(404));
        assert_eq!(finished.trace.attributes["request_id"], json!("r1"));
        assert_eq!(finished.spans[0].parent_span_id, finished.trace.span_id);
        assert_eq!(finished.spans[0].trace_id, finished.trace.trace_id);
    }

    #[test]
    fn spans_past_the_limit_are_counted_but_exceptions_kept() {
        let mut config = config();
        config.max_events = 1;
        let mut frame = Frame::new(TraceKind::Command, fields(json!({"command": "import"})), None);
        frame.record(Recorded::now(SpanKind::Query, "select 1"), &config);
        frame.record(Recorded::now(SpanKind::Query, "select 2"), &config);
        frame.record(Recorded::now(SpanKind::Exception, "Boom"), &config);

        let finished = frame.finish(&config, &redactor()).unwrap();

        assert_eq!(finished.spans.len(), 2);
        assert_eq!(finished.trace.attributes["dropped_events"], json!({"query": 1}));
        assert_eq!(finished.trace.status, Some(0));
    }

    #[test]
    fn ignored_paths_and_sampled_out_traces_are_not_sent() {
        let mut config = config();
        config.ignore_paths = vec!["health/*".into()];
        let frame = Frame::new(TraceKind::Request, fields(json!({"path": "/health/db"})), None);
        assert!(frame.finish(&config, &redactor()).is_none());

        config.sample = 0.0;
        let frame = Frame::new(TraceKind::Job, fields(json!({"job": "SendMail"})), None);
        assert!(frame.finish(&config, &redactor()).is_none());
    }

    #[test]
    fn what_failed_is_sent_whatever_the_sample() {
        let mut config = config();
        config.sample = 0.0;

        let mut frame = Frame::new(TraceKind::Job, fields(json!({"job": "SendMail"})), None);
        frame.error = Some("Boom".into());
        assert!(frame.finish(&config, &redactor()).is_some());

        let mut frame = Frame::new(TraceKind::Job, fields(json!({"job": "SendMail"})), None);
        frame.record(Recorded::now(SpanKind::Exception, "Boom"), &config);
        assert!(frame.finish(&config, &redactor()).is_some());

        for (kind, status, sent) in [
            (TraceKind::Request, json!({"http.response.status_code": 500}), true),
            (TraceKind::Request, json!({"http.response.status_code": 404}), false),
            (TraceKind::Command, json!({"process.exit.code": 1}), true),
            (TraceKind::Command, json!({"process.exit.code": 0}), false),
        ] {
            let frame = Frame::new(kind, fields(status.clone()), None);
            assert_eq!(frame.finish(&config, &redactor()).is_some(), sent, "{status}");
        }
    }

    #[test]
    fn a_frame_continues_a_traceparent() {
        let mut frame = Frame::new(TraceKind::Job, Map::new(), None);
        frame.continue_from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");

        assert_eq!(frame.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(frame.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert!(parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none());
        assert!(parse_traceparent("garbage").is_none());
    }

    #[test]
    fn ids_are_w3c_ones() {
        let (trace_id, span_id) = (new_trace_id(), new_span_id());
        assert_eq!(trace_id.len(), 32);
        assert_eq!(span_id.len(), 16);
        assert!(parse_traceparent(&format!("00-{trace_id}-{span_id}-01")).is_some());
    }

    #[test]
    fn sampling_matches_the_server() {
        let kept = (0..100).filter(|n| keeps(&format!("{n:032x}"), 0.5)).count();
        assert!((30..70).contains(&kept));
        assert!(keeps("anything", 1.0));
        assert!(!keeps("anything", 0.0));
    }
}
