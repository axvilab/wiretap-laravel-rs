//! The `tracing` layer: Laravel Rust's own spans become Wiretap's traces and spans.
//!
//! The framework opens a span for each request (`laravel::request`), job (`laravel::queue`),
//! console command (`laravel::console`) and scheduled task (`laravel::schedule`); each becomes a
//! frame, which collects what happens inside it until the span closes. Cache calls, outgoing HTTP
//! calls and mail have spans of their own inside it; log lines and rendered views are events.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::Registry;
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::{LookupSpan, SpanRef};

use crate::config::{WiretapConfig, matches};
use crate::frame::{Frame, Recorded, SpanKind, TraceKind, text, unix_now};
use crate::redact::Redactor;
use crate::sender::Buffer;

/// The target of the adapter's own log lines, which it never records.
pub(crate) const OWN_TARGET: &str = "wiretap_laravel";

/// What the layer, the hooks and the sender share.
#[derive(Debug)]
pub(crate) struct Shared {
    pub config: WiretapConfig,
    pub redactor: Redactor,
    pub buffer: Arc<Buffer>,
}

/// The frame a span or event belongs to.
#[derive(Clone, Debug)]
pub(crate) struct FrameRef {
    frame: Arc<Mutex<Option<Frame>>>,
    pub shared: Arc<Shared>,
}

impl FrameRef {
    /// Runs `change` on the frame, unless it has ended.
    pub(crate) fn with<R>(&self, change: impl FnOnce(&mut Frame) -> R) -> Option<R> {
        let mut frame = self.frame.lock().unwrap_or_else(PoisonError::into_inner);
        frame.as_mut().map(change)
    }

    /// Keeps a span in the frame.
    pub(crate) fn record(&self, recorded: Recorded) {
        self.with(|frame| frame.record(recorded, &self.shared.config));
    }

    fn end(&self) -> Option<Frame> {
        self.frame.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// The frame the current span sits in, for hooks the framework calls in the work's own task:
/// query listeners, error reporters, event listeners, middleware and `wiretap!`.
pub(crate) fn current() -> Option<FrameRef> {
    let id = tracing::Span::current().id()?;
    tracing::dispatcher::get_default(|dispatch| {
        let registry = dispatch.downcast_ref::<Registry>()?;
        frame_in(registry.span(&id)?.scope())
    })
}

/// The nearest frame among `spans`, innermost first. Work the framework marks untraced, such as a
/// worker's bookkeeping queries, belongs to none.
fn frame_in<'a, R: LookupSpan<'a> + 'a>(spans: impl Iterator<Item = SpanRef<'a, R>>) -> Option<FrameRef> {
    for span in spans {
        let extensions = span.extensions();
        if extensions.get::<Untraced>().is_some() {
            return None;
        }
        if let Some(frame) = extensions.get::<FrameRef>() {
            return Some(frame.clone());
        }
    }
    None
}

/// What a framework span is to Wiretap.
enum Role {
    Frame(TraceKind),
    Child(SpanKind),
    Untraced,
}

fn role(metadata: &Metadata<'_>) -> Option<Role> {
    Some(match (metadata.target(), metadata.name()) {
        ("laravel::request", "request") => Role::Frame(TraceKind::Request),
        ("laravel::queue", "job") => Role::Frame(TraceKind::Job),
        ("laravel::console", "command") => Role::Frame(TraceKind::Command),
        ("laravel::schedule", "scheduled_task") => Role::Frame(TraceKind::Schedule),
        ("laravel::cache", "cache") => Role::Child(SpanKind::Cache),
        ("laravel::http::client", "http_client") => Role::Child(SpanKind::Http),
        ("laravel::mail", "mail") => Role::Child(SpanKind::Mail),
        ("laravel::untraced", _) => Role::Untraced,
        _ => return None,
    })
}

fn is_framework(target: &str) -> bool {
    target.starts_with("laravel::") || target.starts_with("laravel_") || target == "laravel"
}

/// Which spans and events the layer takes, decided once per call site: the framework spans it
/// knows, views, the framework's warnings and errors, and the application's log lines at the
/// level its logger writes.
pub(crate) fn wanted(metadata: &Metadata<'_>, log_level: Level) -> bool {
    let target = metadata.target();
    if target.starts_with(OWN_TARGET) {
        return false;
    }
    if metadata.is_span() {
        return role(metadata).is_some();
    }
    if target == "laravel::view" {
        return true;
    }
    if is_framework(target) {
        return *metadata.level() <= Level::WARN;
    }
    *metadata.level() <= log_level
}

/// A span inside a frame, until it closes.
struct Child {
    kind: SpanKind,
    fields: Map<String, Value>,
    started_at: f64,
    started: Instant,
    frame: FrameRef,
}

/// Marks a span whose work isn't recorded.
struct Untraced;

pub(crate) struct WiretapLayer {
    shared: Arc<Shared>,
}

impl WiretapLayer {
    pub(crate) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

impl<S> Layer<S> for WiretapLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attributes: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(role) = role(attributes.metadata()) else {
            return;
        };
        let Some(span) = ctx.span(id) else {
            return;
        };
        let parent = span.parent().and_then(|parent| frame_in(parent.scope()));
        let mut fields = Map::new();
        attributes.record(&mut Fields(&mut fields));

        match role {
            Role::Untraced => {
                span.extensions_mut().insert(Untraced);
            }
            Role::Frame(kind) => {
                if kind == TraceKind::Command && self.ignored_command(&fields) {
                    return;
                }
                let parent =
                    parent.and_then(|parent| parent.with(|frame| (frame.trace_id.clone(), frame.span_id.clone())));
                let frame = FrameRef {
                    frame: Arc::new(Mutex::new(Some(Frame::new(kind, fields, parent)))),
                    shared: Arc::clone(&self.shared),
                };
                span.extensions_mut().insert(frame);
            }
            Role::Child(kind) => {
                if let Some(frame) = parent {
                    span.extensions_mut().insert(Child {
                        kind,
                        fields,
                        started_at: unix_now(),
                        started: Instant::now(),
                        frame,
                    });
                }
            }
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut extensions = span.extensions_mut();
        if let Some(child) = extensions.get_mut::<Child>() {
            values.record(&mut Fields(&mut child.fields));
        } else if let Some(frame) = extensions.get_mut::<FrameRef>() {
            frame.with(|frame| values.record(&mut Fields(&mut frame.fields)));
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let Some(frame) = ctx.event_scope(event).and_then(|scope| frame_in(scope)) else {
            return;
        };
        let metadata = event.metadata();
        let mut fields = Map::new();
        event.record(&mut Fields(&mut fields));

        if metadata.target() == "laravel::view" {
            if let Some(view) = fields.get("view").and_then(text) {
                let duration_ms = fields.get("duration_ms").and_then(Value::as_f64).unwrap_or_default();
                frame.record(Recorded::ended(SpanKind::View, view, duration_ms));
            }
            return;
        }

        let message = fields
            .remove("message")
            .and_then(|message| text(&message))
            .unwrap_or_default();
        let level = *metadata.level();
        let mut target = metadata.target().to_owned();
        let mut location = metadata
            .file()
            .zip(metadata.line())
            .map(|(file, line)| format!("{file}:{line}"));

        // A record of the `log` crate, such as sqlx's, names its real target and place in fields.
        if target == "log" {
            if let Some(real) = fields.remove("log.target").as_ref().and_then(text) {
                target = real;
            }
            let file = fields.remove("log.file").as_ref().and_then(text);
            let line = fields.remove("log.line").as_ref().and_then(text);
            fields.remove("log.module_path");
            if let (Some(file), Some(line)) = (file, line) {
                location = Some(format!("{file}:{line}"));
            }
            if is_framework(&target) && level > Level::WARN {
                return;
            }
        }

        let mut recorded = Recorded::now(SpanKind::Log, message)
            .attribute("level", level.as_str().to_ascii_lowercase())
            .attribute("target", target);
        recorded.failed = level == Level::ERROR;
        recorded.location = location;
        if !fields.is_empty() {
            let mut context = Value::Object(fields);
            self.shared.redactor.redact(&mut context);
            recorded.attributes.insert("context".into(), context);
        }
        frame.record(recorded);
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(&id) else {
            return;
        };
        let mut extensions = span.extensions_mut();
        if let Some(child) = extensions.remove::<Child>() {
            let frame = child.frame.clone();
            frame.record(child.finish());
        } else if let Some(frame) = extensions.remove::<FrameRef>()
            && let Some(ended) = frame.end()
            && let Some(finished) = ended.finish(&self.shared.config, &self.shared.redactor)
        {
            self.shared.buffer.push(finished);
        }
    }
}

impl WiretapLayer {
    fn ignored_command(&self, fields: &Map<String, Value>) -> bool {
        let command = fields.get("command").and_then(text).unwrap_or_default();
        self.shared
            .config
            .ignore_commands
            .iter()
            .any(|pattern| matches(pattern, &command))
    }
}

impl Child {
    fn finish(self) -> Recorded {
        let duration_ms = self.started.elapsed().as_secs_f64() * 1000.0;
        let field = |name: &str| self.fields.get(name).and_then(text);
        let failed = field("otel.status_code").is_some_and(|status| status.eq_ignore_ascii_case("error"));

        let mut recorded = match self.kind {
            SpanKind::Cache => {
                let operation = field("otel.name").unwrap_or_default();
                let mut recorded = Recorded::now(SpanKind::Cache, field("cache.key").unwrap_or_default())
                    .attribute("operation", operation.trim_start_matches("cache."))
                    .attribute("store", field("cache.store").unwrap_or_default());
                if let Some(hit) = self.fields.get("cache.hit") {
                    recorded.attributes.insert("hit".into(), hit.clone());
                }
                recorded
            }
            SpanKind::Http => {
                let method = field("method").unwrap_or_else(|| "GET".to_owned());
                let url = field("url").unwrap_or_default();
                let status = self
                    .fields
                    .get("http.response.status_code")
                    .or_else(|| self.fields.get("status"))
                    .and_then(Value::as_i64);
                let mut recorded = Recorded::now(SpanKind::Http, format!("{method} {url}"))
                    .attribute("method", method)
                    .attribute("url", url);
                if let Some(status) = status {
                    recorded.attributes.insert("status".into(), status.into());
                }
                recorded.failed = status.is_none_or(|status| status >= 500);
                recorded
            }
            _ => {
                let mut recorded = if field("otel.name").as_deref() == Some("mail.render") {
                    Recorded::now(SpanKind::Mail, field("mail.mailable").unwrap_or_default())
                        .attribute("operation", "render")
                } else {
                    Recorded::now(
                        SpanKind::Mail,
                        format!("send via {}", field("mail.mailer").unwrap_or_default()),
                    )
                    .attribute("operation", "send")
                };
                for (from, to) in [
                    ("mail.mailer", "mailer"),
                    ("mail.transport", "transport"),
                    ("mail.message.id", "message_id"),
                    ("mail.provider.message_id", "provider_message_id"),
                ] {
                    if let Some(value) = field(from) {
                        recorded.attributes.insert(to.into(), value.into());
                    }
                }
                if let Some(recipients) = self.fields.get("mail.recipients") {
                    recorded.attributes.insert("recipients".into(), recipients.clone());
                }
                recorded
            }
        };

        recorded.started_at = self.started_at;
        recorded.duration_ms = duration_ms;
        recorded.failed |= failed;
        recorded
    }
}

/// Collects a span's or event's fields as JSON values.
struct Fields<'a>(&'a mut Map<String, Value>);

impl Visit for Fields<'_> {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.0.insert(field.name().to_owned(), value.to_string().into());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}").into());
    }
}

#[cfg(test)]
mod tests {
    use laravel::config::Env;
    use laravel::http::client::PendingRequest;
    use serde_json::json;
    use tracing_subscriber::filter::filter_fn;
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;
    use crate::frame::{Finished, SpanStatus};

    /// Runs `work` with the layer installed and returns what it would send.
    fn recorded(config: WiretapConfig, work: impl FnOnce()) -> Vec<Finished> {
        let buffer = Arc::new(Buffer::new(100));
        let shared = Arc::new(Shared {
            redactor: Redactor::new(&config.mask_fields),
            config,
            buffer: Arc::clone(&buffer),
        });
        let layer = WiretapLayer::new(shared).with_filter(filter_fn(|metadata| wanted(metadata, Level::INFO)));
        tracing::subscriber::with_default(Registry::default().with(layer), work);
        buffer.drain()
    }

    fn config() -> WiretapConfig {
        WiretapConfig::from_env(&Env::default())
    }

    #[test]
    fn a_request_span_becomes_a_trace_with_what_happened_inside() {
        let finished = recorded(config(), || {
            let request = tracing::info_span!(
                target: "laravel::request",
                "request",
                id = "r1",
                method = "GET",
                path = "/orders/7",
                route = tracing::field::Empty,
                http.response.status_code = tracing::field::Empty,
            );
            let _entered = request.enter();
            request.record("route", "/orders/{order}");

            let cache = tracing::debug_span!(
                target: "laravel::cache",
                "cache",
                otel.name = "cache.get",
                cache.store = "memory",
                cache.key = "orders:7",
                cache.hit = tracing::field::Empty,
            );
            cache.in_scope(|| cache.record("cache.hit", true));
            drop(cache);

            tracing::info!(target: "app::orders", api_token = "secret", "Showing an order");
            tracing::debug!(target: "app::orders", "Too quiet to keep");
            tracing::debug!(target: "laravel::view", view = "orders.show", duration_ms = 1.5, "View rendered");
            tracing::info!(target: "laravel::request", status = 200, "GET /orders/7 200");
            let value = crate::wiretap!(7_i64, "order id");
            assert_eq!(value, 7);
            current().unwrap().record(Recorded::now(SpanKind::Query, "select 1"));

            request.record("http.response.status_code", 200);
        });

        assert_eq!(finished.len(), 1);
        let Finished { trace, spans } = &finished[0];
        assert_eq!(trace.name, "GET /orders/{order}");
        assert_eq!(trace.status, Some(200));
        let kinds: Vec<_> = spans.iter().map(|span| (span.kind, span.name.as_str())).collect();
        assert_eq!(
            kinds,
            [
                (SpanKind::Cache, "orders:7"),
                (SpanKind::Log, "Showing an order"),
                (SpanKind::View, "orders.show"),
                (SpanKind::Dump, "order id"),
                (SpanKind::Query, "select 1"),
            ]
        );
        assert_eq!(spans[0].attributes["hit"], json!(true));
        assert_eq!(spans[1].attributes["context"], json!({"api_token": "***"}));
        assert!(spans[3].location.as_deref().unwrap().starts_with("src/layer.rs:"));
        assert!(spans.iter().all(|span| span.status == SpanStatus::Ok));
    }

    #[test]
    fn a_nested_frame_continues_the_outer_trace() {
        let finished = recorded(config(), || {
            let command = tracing::info_span!(target: "laravel::console", "command", command = "import");
            let _entered = command.enter();
            let job = tracing::info_span!(target: "laravel::queue", "job", id = "j1", job = "app::Import");
            job.in_scope(|| tracing::warn!(target: "app", "inside the job"));
            drop(job);
            tracing::warn!(target: "app", "after the job");
        });

        let [job, command] = &finished[..] else {
            panic!("two traces expected, got {finished:?}");
        };
        assert_eq!(job.trace.trace_id, command.trace.trace_id);
        assert_eq!(job.trace.parent_span_id.as_ref(), Some(&command.trace.span_id));
        assert_eq!(job.spans[0].name, "inside the job");
        assert_eq!(command.spans[0].name, "after the job");
    }

    #[test]
    fn untraced_work_and_ignored_commands_are_not_recorded() {
        let finished = recorded(config(), || {
            let worker = tracing::info_span!(target: "laravel::console", "command", command = "queue:work");
            let _entered = worker.enter();
            tracing::warn!(target: "app", "outside any frame");
            assert!(current().is_none());

            let job = tracing::info_span!(target: "laravel::queue", "job", job = "app::Ship");
            let _job = job.enter();
            let untraced = tracing::debug_span!(target: "laravel::untraced", "untraced");
            untraced.in_scope(|| assert!(current().is_none()));
        });

        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].trace.name, "app::Ship");
        assert!(finished[0].spans.is_empty());
    }

    #[test]
    fn an_outgoing_call_carries_the_trace_it_is_made_in() {
        let mut sent = None;
        let finished = recorded(config(), || {
            let job = tracing::info_span!(target: "laravel::queue", "job", id = "j1", job = "app::Sync");
            let _entered = job.enter();
            let request = crate::hooks::send_traceparent(PendingRequest::new().get("http://inventory.test/stock"));
            sent = request.header_value("traceparent").map(str::to_owned);

            let own =
                PendingRequest::new().header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
            let own = crate::hooks::send_traceparent(own);
            assert_eq!(
                own.header_value("traceparent"),
                Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            );
        });

        let trace = &finished[0].trace;
        assert_eq!(sent, Some(format!("00-{}-{}-01", trace.trace_id, trace.span_id)));
        let outside = crate::hooks::send_traceparent(PendingRequest::new());
        assert!(outside.header_value("traceparent").is_none());
    }
}
