# Wiretap for Laravel Rust

Sends what your [Laravel Rust](https://github.com/laravel/rust-framework) application does to
[Wiretap](https://github.com/axvilab/wiretap), a server of your own that shows it: requests with
their queries, jobs, commands, logs and errors.

## Installation

You need Laravel Rust 0.5 and a
[running Wiretap server](https://github.com/axvilab/wiretap/blob/master/docs/start/installation.md).

```bash
cargo add wiretap-laravel
```

Add the provider in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(wiretap_laravel::Wiretap);
    })
```

and turn it on in `.env`:

```env
WIRETAP_ENABLED=true
WIRETAP_URL=http://localhost:9090/ingest
```

There is nothing else to set up. Laravel Rust picks the database driver; the crate's `sqlite`,
`postgres` and `mysql` features only matter when nothing else selects one.

To pass the trace on to the services the app calls, register its HTTP client with
`wiretap_laravel::http`. Each outgoing request then sends a `traceparent` header, so a service
that sends to Wiretap too joins the trace:

```rust
use laravel::http::client::Client;

Application::configure()
    .with_services(|app| {
        app.instance(wiretap_laravel::http(Client::new()));
    })
```

If you already register a client, wrap yours: `wiretap_laravel::http(Client::new().timeout(...))`.

## Look at a value

```rust
use wiretap_laravel::wiretap;

let total = wiretap!(order.total, "order total");
let user = wiretap!(User::find(1).await?);
```

The value (anything with `Debug`) appears in the trace of the request, job or command it ran in,
with the file and line, and is returned as it was. Nothing is printed.

## Settings

| Variable | Default | |
|---|---|---|
| `WIRETAP_ENABLED` | `false` | nothing is recorded or sent unless true |
| `WIRETAP_URL` | `http://localhost:9090/ingest` | Wiretap's ingest port |
| `WIRETAP_INGEST_KEY` | | the server's ingest key, sent as `X-Wiretap-Key` |
| `WIRETAP_SAMPLE` | `1` | the share of traces sent, chosen by trace id as the server does; a request, job or command that failed is always sent |
| `WIRETAP_MASK_FIELDS` | | more secret keys, comma-separated, on top of the defaults |
| `WIRETAP_TIMEOUT_MS` | `2000` | how long one send may take |
| `WIRETAP_MAX_EVENTS` | `2000` | spans kept per trace; more are counted in `dropped_events` |
| `WIRETAP_MAX_STRING_BYTES` | `65536` | longer text is cut, with a note of how much |
| `WIRETAP_MAX_PAYLOAD_BYTES` | `52428800` | the largest payload, before gzip |
| `WIRETAP_BUFFER_SIZE` | `1000` | finished traces waiting to be sent |

The service name is `APP_NAME`. Log lines are kept at the level of `LOG_LEVEL`.

`WiretapConfig` holds the same settings, plus the request paths and commands to leave out. Change
them in `with_config`:

```rust
.with_config(|config, _| {
    config.section_mut::<wiretap_laravel::WiretapConfig>().ignore_paths.push("up".into());
})
```

Values of secret keys become `***` before anything leaves the app: `*password*`, `*token*`,
`*secret*`, `*api_key*`, `*apikey*`, `authorization`, `proxy-authorization`, `cookie`,
`set-cookie`, `*credit_card*`, `*card_number*`, `cvv`, `cvc`, in headers, query strings and log
fields. Case and `-`/`_` don't matter, so `*api_key*` covers `X-Api-Key`. A value bound with
`bind_visible` is masked when the SQL compares it with a column of such a name or writes it there.

The text of a database error is sent without the values the database repeats in it: `Duplicate entry
'ann@example.com' for key 'users.email'` becomes `Duplicate entry '***' for key 'users.email'`. The
names of tables, columns and constraints stay, and so does the SQL: a value written into it instead
of bound is sent.

## What is collected

| Kind | What is kept | From |
|---|---|---|
| requests | method, route, path, status, time, headers, query, client IP, request id | the framework's `request` span; a global middleware |
| queries | SQL with placeholders, time, connection, the file and line that made it, value types | `db::listen` |
| transactions | begin, commit, rollback, savepoints | `db::listen` |
| N+1, duplicate and slow queries | flagged by the server from the above | |
| exceptions | type, message, place, the stack when captured | `errors().report_all` |
| validation | the field errors of invalid input | `errors().respond` |
| jobs | name, id, queue, connection, attempt, outcome, error; in the trace of the request that queued them | the `job` span, `JobProcessed` |
| commands | name, exit code, time | the `command` span |
| scheduled tasks | name, expression, exit code, error | the `scheduled_task` span, `ScheduledTaskFinished` |
| cache | key, operation, store, hit or miss | the `cache` span |
| outgoing HTTP | method, address (query values hidden by the framework), status, time | the `http_client` span |
| mail | the mailable, mailer, transport, number of recipients, message id | the `mail` spans |
| views | name, time | the framework's `View rendered` line |
| logs | message, level, target, fields, place | the `tracing` layer |
| `wiretap!` | the value, label, file and line | |

A request that sends a `traceparent` header joins the caller's trace. A job queued by a request
joins the request's trace: the trace travels in the job's hidden context. With
`wiretap_laravel::http`, outgoing requests send the trace on in a `traceparent` header.

## How it sends

Each request, job, command or task is sent when it ends, in batches of format v2, gzipped, from a
thread of its own; a request never waits for Wiretap. Finished traces wait in a buffer of
`WIRETAP_BUFFER_SIZE`; when Wiretap is down or slow and the buffer fills, the oldest trace is
dropped and the count is logged as a warning, at most every five minutes. When the application
stops, it waits up to two seconds for what is left, so a command or a worker run with
`--stop-when-empty` loses nothing.

## Not collected

Laravel Rust 0.5 has no hook for these, so they are left out:

- **Query values.** Listeners see only the type of each value, unless the query bound it with
  `bind_visible`; those values are sent, except those of secret columns. The server then tells an N+1 loop by repetition.
- **Mail content.** Spans don't carry addresses, subjects or bodies. To see whole mails, point the
  app's SMTP mailer at Wiretap's SMTP port (1025); they are stored there, without a link to the trace.
- **Queued jobs as spans in the request.** There is no event when a job is pushed; the job's trace
  hangs under the request instead.
- **The trace of a job queued from a command, a task or another job.** A job queued by a job
  joins the trace of the request that started the chain; one queued by a command starts its own.
- **Notifications, sign-ins, gates and policies, model events, broadcasts.**
- **Request and response bodies, the signed-in user, command arguments,** and the headers and
  bodies of outgoing calls.
- **Replay** of requests, jobs and commands.

## License

MIT. See [LICENSE](LICENSE).
