//! Sends finished traces to Wiretap from a thread of its own, so a request never waits for it.
//!
//! Finished traces wait in a bounded buffer. The thread sends them in batches of format v2,
//! gzipped, at least once a second. When the buffer is full the oldest trace is dropped and
//! counted, so a Wiretap that is down or slow never costs the app more than the buffer's memory.

use std::collections::VecDeque;
use std::io::Write as _;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;
use serde_json::Value;

use crate::config::WiretapConfig;
use crate::frame::{Finished, SpanOut, TraceOut};
use crate::layer::OWN_TARGET;

/// The most traces in one payload.
const BATCH: usize = 100;
/// How long a trace waits at most before its batch goes.
const INTERVAL: Duration = Duration::from_secs(1);
/// How often a failure to send is logged at most.
const WARN_EVERY: Duration = Duration::from_secs(300);

/// Finished traces waiting to be sent.
#[derive(Debug)]
pub(crate) struct Buffer {
    state: Mutex<State>,
    /// Wakes the thread: a batch is full, or a flush was asked for.
    ready: Condvar,
    /// Wakes a flush: the buffer is empty and nothing is being sent.
    idle: Condvar,
    capacity: usize,
}

#[derive(Debug, Default)]
struct State {
    items: VecDeque<Finished>,
    /// Traces dropped because the buffer was full, since the start.
    dropped: u64,
    sending: bool,
    flushing: bool,
}

impl Buffer {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            ready: Condvar::new(),
            idle: Condvar::new(),
            capacity: capacity.max(1),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a finished trace, dropping the oldest when the buffer is full.
    pub(crate) fn push(&self, finished: Finished) {
        let mut state = self.state();
        if state.items.len() >= self.capacity {
            state.items.pop_front();
            state.dropped += 1;
        }
        state.items.push_back(finished);
        if state.items.len() >= BATCH {
            self.ready.notify_one();
        }
    }

    /// How many traces were dropped because the buffer was full.
    pub(crate) fn dropped(&self) -> u64 {
        self.state().dropped
    }

    /// Waits until every trace is sent, or `timeout` passes.
    pub(crate) fn flush(&self, timeout: Duration) {
        let mut state = self.state();
        state.flushing = true;
        self.ready.notify_one();
        let _ = self
            .idle
            .wait_timeout_while(state, timeout, |state| !state.items.is_empty() || state.sending)
            .unwrap_or_else(PoisonError::into_inner);
    }

    /// The next batch, once it is full, a second has passed or a flush asks for it.
    fn take(&self) -> Vec<Finished> {
        let state = self.state();
        let (mut state, _) = self
            .ready
            .wait_timeout_while(state, INTERVAL, |state| state.items.len() < BATCH && !state.flushing)
            .unwrap_or_else(PoisonError::into_inner);
        let count = state.items.len().min(BATCH);
        let batch: Vec<Finished> = state.items.drain(..count).collect();
        state.sending = !batch.is_empty();
        if state.items.is_empty() {
            state.flushing = false;
        }
        if !state.sending {
            self.idle.notify_all();
        }
        batch
    }

    /// Everything waiting, without sending it.
    #[cfg(test)]
    pub(crate) fn drain(&self) -> Vec<Finished> {
        self.state().items.drain(..).collect()
    }

    fn sent(&self) {
        let mut state = self.state();
        state.sending = false;
        if state.items.is_empty() {
            self.idle.notify_all();
        }
    }
}

/// Starts the thread that sends what `buffer` collects.
pub(crate) fn start(buffer: Arc<Buffer>, config: &WiretapConfig, service: String) {
    let mut sender = Sender {
        url: config.url.clone(),
        ingest_key: config.ingest_key.clone(),
        timeout: Duration::from_millis(config.timeout_ms.max(1)),
        max_payload_bytes: config.max_payload_bytes,
        service,
        warned_at: None,
        reported_drops: 0,
    };
    let started = std::thread::Builder::new()
        .name("wiretap".into())
        .spawn(move || sender.run(&buffer));
    if let Err(error) = started {
        tracing::warn!(target: OWN_TARGET, %error, "[Wiretap] the sender thread can't start, nothing will be sent");
    }
}

struct Sender {
    url: String,
    ingest_key: Option<String>,
    timeout: Duration,
    max_payload_bytes: usize,
    service: String,
    warned_at: Option<Instant>,
    reported_drops: u64,
}

impl Sender {
    fn run(&mut self, buffer: &Buffer) {
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime,
            Err(error) => {
                tracing::warn!(target: OWN_TARGET, %error, "[Wiretap] the sender can't start, nothing will be sent");
                return;
            }
        };
        let client = match reqwest::Client::builder().timeout(self.timeout).build() {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(target: OWN_TARGET, %error, "[Wiretap] the HTTP client can't start, nothing will be sent");
                return;
            }
        };

        loop {
            let batch = buffer.take();
            if !batch.is_empty() {
                for body in self.payloads(batch) {
                    if let Err(error) = runtime.block_on(self.post(&client, body)) {
                        self.warn(&format!("[Wiretap] can't reach the server at {}: {error}", self.url));
                    }
                }
            }
            let dropped = buffer.dropped();
            if dropped > self.reported_drops {
                let new = dropped - self.reported_drops;
                self.reported_drops = dropped;
                self.warn(&format!("[Wiretap] {new} traces were dropped: the buffer was full"));
            }
            buffer.sent();
        }
    }

    /// The batch as gzipped v2 payloads, each at most `max_payload_bytes` before gzip.
    fn payloads(&self, batch: Vec<Finished>) -> Vec<Vec<u8>> {
        let mut payloads = Vec::new();
        let mut pending = vec![batch];
        while let Some(mut part) = pending.pop() {
            let json = encode(&self.service, &part);
            if json.len() <= self.max_payload_bytes {
                payloads.push(gzip(&json));
                continue;
            }
            if part.len() > 1 {
                let half = part.split_off(part.len() / 2);
                pending.push(half);
                pending.push(part);
                continue;
            }
            // One trace too large: it goes without its spans, and says why.
            let mut finished = part.remove(0);
            let note = format!(
                "spans left out: {} bytes is over {}",
                json.len(),
                self.max_payload_bytes
            );
            finished.spans.clear();
            finished
                .trace
                .attributes
                .insert("wiretap_error".into(), Value::String(note));
            payloads.push(gzip(&encode(&self.service, &[finished])));
        }
        payloads
    }

    async fn post(&self, client: &reqwest::Client, body: Vec<u8>) -> Result<(), String> {
        let mut request = client
            .post(&self.url)
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(body);
        if let Some(key) = &self.ingest_key {
            request = request.header("x-wiretap-key", key);
        }
        let response = request.send().await.map_err(|error| error.to_string())?;
        if response.status().is_client_error() || response.status().is_server_error() {
            return Err(format!("HTTP {}", response.status().as_u16()));
        }
        Ok(())
    }

    fn warn(&mut self, message: &str) {
        let now = Instant::now();
        if self.warned_at.is_some_and(|at| now.duration_since(at) < WARN_EVERY) {
            return;
        }
        self.warned_at = Some(now);
        tracing::warn!(target: OWN_TARGET, "{message}");
    }
}

#[derive(Serialize)]
struct Payload<'a> {
    v: u8,
    resource: Resource<'a>,
    traces: Vec<&'a TraceOut>,
    spans: Vec<&'a SpanOut>,
}

#[derive(Serialize)]
struct Resource<'a> {
    service: &'a str,
    language: &'static str,
}

pub(crate) fn encode(service: &str, batch: &[Finished]) -> Vec<u8> {
    let payload = Payload {
        v: 2,
        resource: Resource {
            service,
            language: "rust",
        },
        traces: batch.iter().map(|finished| &finished.trace).collect(),
        spans: batch.iter().flat_map(|finished| &finished.spans).collect(),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

fn gzip(json: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(json.len() / 4), Compression::new(6));
    let _ = encoder.write_all(json);
    encoder.finish().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use laravel::config::Env;
    use serde_json::{Map, json};

    use super::*;
    use crate::frame::{Frame, Recorded, SpanKind, TraceKind};
    use crate::redact::Redactor;

    fn finished(name: &str) -> Finished {
        let config = WiretapConfig::from_env(&Env::default());
        let mut fields = Map::new();
        fields.insert("command".into(), json!(name));
        let mut frame = Frame::new(TraceKind::Command, fields, None);
        frame.record(Recorded::now(SpanKind::Log, "x".repeat(1000)), &config);
        frame.finish(&config, &Redactor::new(&[])).unwrap()
    }

    #[test]
    fn a_full_buffer_drops_the_oldest_and_counts_it() {
        let buffer = Buffer::new(2);
        buffer.push(finished("one"));
        buffer.push(finished("two"));
        buffer.push(finished("three"));

        assert_eq!(buffer.dropped(), 1);
        let batch = buffer.take();
        assert_eq!(
            batch
                .iter()
                .map(|finished| finished.trace.name.as_str())
                .collect::<Vec<_>>(),
            ["two", "three"]
        );
    }

    #[test]
    fn the_payload_is_format_v2() {
        let json: Value = serde_json::from_slice(&encode("shop", &[finished("import")])).unwrap();

        assert_eq!(json["v"], 2);
        assert_eq!(json["resource"], json!({"service": "shop", "language": "rust"}));
        assert_eq!(json["traces"][0]["kind"], "command");
        assert_eq!(json["spans"][0]["kind"], "log");
        assert_eq!(json["spans"][0]["parent_span_id"], json["traces"][0]["span_id"]);
    }

    #[test]
    fn large_batches_split_and_a_too_large_trace_loses_its_spans() {
        let sender = Sender {
            url: String::new(),
            ingest_key: None,
            timeout: Duration::from_secs(1),
            max_payload_bytes: 1500,
            service: "shop".into(),
            warned_at: None,
            reported_drops: 0,
        };
        assert_eq!(sender.payloads(vec![finished("a"), finished("b")]).len(), 2);

        let small = Sender {
            max_payload_bytes: 600,
            ..sender
        };
        let payloads = small.payloads(vec![finished("a")]);
        let mut json = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&payloads[0][..]), &mut json).unwrap();
        let json: Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(json["spans"], json!([]));
        assert!(
            json["traces"][0]["attributes"]["wiretap_error"]
                .as_str()
                .unwrap()
                .starts_with("spans left out")
        );
    }

    #[test]
    fn a_flush_returns_once_the_buffer_is_empty() {
        let buffer = Arc::new(Buffer::new(10));
        buffer.push(finished("one"));
        let worker = Arc::clone(&buffer);
        let thread = std::thread::spawn(move || {
            let batch = worker.take();
            worker.sent();
            batch.len()
        });

        buffer.flush(Duration::from_secs(5));

        assert_eq!(thread.join().unwrap(), 1);
        assert!(buffer.state().items.is_empty());
    }
}
