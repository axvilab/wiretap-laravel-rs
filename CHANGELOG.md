# Changelog

Wiretap's server has [its own](https://github.com/axvilab/wiretap/blob/master/CHANGELOG.md).

## 0.2.0 - 2026-12-22

- Laravel Rust 0.5 is required.
- The crate has its own repository, `axvilab/wiretap-laravel-rs`. Nothing changes in how it works.

## 0.1.0 - 2026-12-22

- Requests, queries with the place that ran them, transactions, exceptions, validation errors, jobs, commands, scheduled tasks, cache,
  outgoing HTTP, mail and logs, sent in format v2 from a background sender.
- `wiretap!(value)` to look at a value.
- `wiretap_laravel::http(client)` sends a `traceparent` header with outgoing requests, so the service called joins the trace.
