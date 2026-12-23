//! What the framework tells the adapter besides its spans: queries, errors, the outcome of jobs
//! and scheduled tasks, a request's headers, and `wiretap!` values.

use std::fmt::Debug;

use laravel::db::QueryInfo;
use laravel::event::Event;
use laravel::http::client::PendingRequest;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::queue::events::{JobOutcome, JobProcessed};
use laravel::schedule::events::ScheduledTaskFinished;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};

use crate::database;
use crate::frame::{Recorded, SpanKind};
use crate::layer;

/// The hidden context value that carries a request's trace into the jobs it queues. The framework
/// keeps hidden values in the job's payload and restores them when the job runs.
pub(crate) const TRACE_CONTEXT: &str = "wiretap_traceparent";

/// Records a request's headers and query, joins the caller's trace when it sends `traceparent`,
/// and hands the trace on to the jobs the request queues.
pub(crate) struct RecordRequest;

impl Middleware for RecordRequest {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Some(frame) = layer::current() else {
            return Ok(next.run(request).await);
        };

        let mut headers = Map::new();
        for (name, value) in request.headers() {
            let value = value.to_str().unwrap_or("<binary>");
            headers.entry(name.as_str()).or_insert_with(|| value.into());
        }
        let mut details = json!({ "headers": headers, "ip": request.ip().to_string() });
        frame.shared.redactor.redact(&mut details);
        if let Some(query) = request.uri().query().filter(|query| !query.is_empty()) {
            details["query"] = frame.shared.redactor.query(query).into();
        }

        let traceparent = frame.with(|frame| {
            if let Some(header) = request.header("traceparent") {
                frame.continue_from(header);
            }
            frame.attributes.insert("request".into(), details);
            frame.traceparent()
        });
        if let Some(traceparent) = traceparent {
            laravel::context::add_hidden(TRACE_CONTEXT, traceparent);
        }

        Ok(next.run(request).await)
    }
}

/// Gives an outgoing call the `traceparent` of the request, job or command it is made in, unless
/// the call sets its own.
pub(crate) fn send_traceparent(request: PendingRequest) -> PendingRequest {
    if request.header_value("traceparent").is_some() {
        return request;
    }
    match layer::current().and_then(|frame| frame.with(|frame| frame.traceparent())) {
        Some(traceparent) => request.header("traceparent", traceparent),
        None => request,
    }
}

/// A query or a transaction's begin, commit, rollback or savepoint, from `db::listen`.
pub(crate) fn record_query(query: &QueryInfo) {
    let Some(frame) = layer::current() else {
        return;
    };

    let duration_ms = query.elapsed.as_secs_f64() * 1000.0;
    let kind = if is_transaction(&query.sql) {
        SpanKind::Transaction
    } else {
        SpanKind::Query
    };
    let mut recorded =
        Recorded::ended(kind, query.sql.clone(), duration_ms).attribute("connection", query.connection.clone());
    recorded.location = Some(format!("{}:{}", query.location.file(), query.location.line()));

    // Values are known only for those bound with `bind_visible`. Without all of them the server
    // tells an N+1 loop by repetition alone, so a partial list would make it see duplicates.
    let values: Option<Vec<String>> = query.bindings.iter().map(|binding| binding.value.clone()).collect();
    match values {
        Some(values) if !values.is_empty() => recorded.attributes.insert(
            "bindings".into(),
            frame.shared.redactor.bindings(&query.sql, values).into(),
        ),
        _ if !query.bindings.is_empty() => recorded.attributes.insert(
            "binding_types".into(),
            query
                .bindings
                .iter()
                .map(|binding| binding.type_name)
                .collect::<Vec<_>>()
                .into(),
        ),
        _ => None,
    };

    frame.record(recorded);
}

fn is_transaction(sql: &str) -> bool {
    let word = sql.split_whitespace().next().unwrap_or_default();
    ["BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "START"]
        .iter()
        .any(|verb| word.eq_ignore_ascii_case(verb))
}

/// A failure the framework reports: a server error, a caught panic, a failed job or command.
pub(crate) fn record_error(error: &laravel::Error) {
    let Some(frame) = layer::current() else {
        return;
    };

    let class = error.type_name().to_owned();
    let message = error.to_string();
    let frames: Vec<Value> = error
        .frames()
        .into_iter()
        .map(|frame| {
            json!({
                "function": frame.function,
                "file": frame.file,
                "line": frame.line,
                "in_app": frame.in_app,
            })
        })
        .collect();

    let mut recorded = Recorded::now(SpanKind::Exception, class.clone())
        .attribute("message", message.clone())
        .attribute("trace", frames);
    recorded.failed = true;
    recorded.location = error
        .location()
        .map(|location| format!("{}:{}", location.file(), location.line()));

    frame.with(|frame| {
        frame.database_errors.extend(database::messages(error));
        frame.error.get_or_insert_with(|| format!("{class}: {message}"));
    });
    frame.record(recorded);
}

/// A rendered error response: the field errors of invalid input.
pub(crate) fn record_response(response: Response, error: &laravel::Error, _request: &Request) -> Response {
    if let Some(invalid) = error.downcast_ref::<InvalidInput>()
        && let Some(frame) = layer::current()
    {
        let errors = serde_json::to_value(invalid).unwrap_or_default();
        frame.record(Recorded::now(SpanKind::Validation, "validation").attribute("errors", errors));
    }
    response
}

/// A job's attempt ended: its outcome and error, and the trace of the request that queued it.
pub(crate) async fn job_processed(event: Event<JobProcessed>) {
    let Some(frame) = layer::current() else {
        return;
    };
    let traceparent: Option<String> = laravel::context::get_hidden(TRACE_CONTEXT);

    frame.with(|frame| {
        if let Some(traceparent) = &traceparent
            && frame.parent_span_id.is_none()
        {
            frame.continue_from(traceparent);
        }
        frame
            .attributes
            .insert("job_status".into(), outcome(event.outcome).into());
        if let Some(error) = &event.error {
            frame.database_errors.extend(database::messages(error));
            frame.error.get_or_insert_with(|| error.to_string());
        }
    });
}

fn outcome(outcome: JobOutcome) -> String {
    format!("{outcome:?}").to_ascii_lowercase()
}

/// A scheduled task ended: its exit code and error.
pub(crate) async fn task_finished(event: Event<ScheduledTaskFinished>) {
    let Some(frame) = layer::current() else {
        return;
    };
    let result = &event.result;

    frame.with(|frame| {
        if let Some(code) = result.exit_code {
            frame.attributes.insert("exit_code".into(), code.into());
        }
        if let Some(command) = &result.task.command {
            frame.attributes.insert("command".into(), command.clone().into());
        }
        frame
            .attributes
            .insert("expression".into(), result.task.expression.clone().into());
        if let Some(error) = &result.error {
            frame.database_errors.extend(database::messages(error));
            frame.error.get_or_insert_with(|| error.to_string());
        }
    });
}

/// Records `value` in the current request, job or command, for [`wiretap!`](crate::wiretap).
#[doc(hidden)]
pub fn dump<T: Debug>(value: T, label: Option<&str>, file: &str, line: u32) -> T {
    if let Some(frame) = layer::current() {
        let mut recorded =
            Recorded::now(SpanKind::Dump, label.unwrap_or("wiretap")).attribute("value", format!("{value:#?}"));
        recorded.location = Some(format!("{file}:{line}"));
        frame.record(recorded);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transactions_are_told_by_their_verb() {
        assert!(is_transaction("BEGIN"));
        assert!(is_transaction("  savepoint sp1"));
        assert!(is_transaction("RELEASE SAVEPOINT sp1"));
        assert!(!is_transaction("SELECT 1"));
        assert!(!is_transaction("begins_with_a_column"));
    }

    #[test]
    fn outcomes_read_as_words() {
        assert_eq!(outcome(JobOutcome::Succeeded), "succeeded");
    }
}
