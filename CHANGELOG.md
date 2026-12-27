# Changelog

Wiretap's server has [its own](https://github.com/axvilab/wiretap/blob/master/CHANGELOG.md).

## 0.3.0 - 2026-12-27

- Laravel Rust 0.7 is required.

## 0.2.2 - 2026-12-23

- With `WIRETAP_SAMPLE` below `1`, a request, job or command that failed is always sent. Before, the share applied to it too.

## 0.2.1 - 2026-12-23

### Security
- The text of a database error is sent without the values the database repeats in it, such as `Duplicate entry '...' for key 'users.email'` or
  `invalid input syntax for type integer: "..."`: in exceptions, failed jobs, scheduled tasks and log lines, wrapped errors included.
  Before, they were sent. The names of tables, columns and constraints and the SQL with its placeholders stay. The message
  of a trigger or a procedure of your own becomes `***` once the error is reported; a log line that is all there is of it keeps its words.
- Values bound with `bind_visible` obey `WIRETAP_MASK_FIELDS`, by the rules of the PHP package: a value is masked when the SQL compares it with
  a secret column or writes it there (`lower(email) = $1`, `email::text ILIKE $1`, `data->>'email' = $1`), and so are the secret fields of
  a JSON value and the same text elsewhere in the query. Before, they were sent as they are.
- A failed query written with `{:?}`, such as a `QueryError` in a log line, is sent without the values bound with `bind_visible`.

If your users' data is private, look over what your Wiretap server already keeps: older traces may hold these values.

## 0.2.0 - 2026-12-22

- Laravel Rust 0.5 is required.
- The crate has its own repository, `axvilab/wiretap-laravel-rs`. Nothing changes in how it works.

## 0.1.0 - 2026-12-22

- Requests, queries with the place that ran them, transactions, exceptions, validation errors, jobs, commands, scheduled tasks, cache,
  outgoing HTTP, mail and logs, sent in format v2 from a background sender.
- `wiretap!(value)` to look at a value.
- `wiretap_laravel::http(client)` sends a `traceparent` header with outgoing requests, so the service called joins the trace.
