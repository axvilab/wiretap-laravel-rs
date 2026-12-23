//! Sends a Laravel Rust application's requests, queries, jobs, commands, scheduled tasks, cache
//! calls, outgoing HTTP calls, mail, logs and errors to [Wiretap](https://github.com/axvilab/wiretap).
//!
//! Add the provider in `src/app.rs` and set `WIRETAP_ENABLED=true`:
//!
//! ```no_run
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(wiretap_laravel::Wiretap);
//! });
//! ```
//!
//! Everything is recorded from the framework's own hooks and sent in batches from a thread of
//! its own, so a request never waits for Wiretap. [`wiretap!`] sends any value to Wiretap
//! without printing it.

mod config;
mod database;
mod frame;
mod hooks;
mod layer;
mod redact;
mod sender;
mod sql;

use std::sync::Arc;
use std::time::Duration;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::client::Client;
use tracing::Level;
use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::filter_fn;

pub use crate::config::WiretapConfig;
#[doc(hidden)]
pub use crate::hooks::dump as __dump;
use crate::layer::{Shared, WiretapLayer};
use crate::redact::Redactor;
use crate::sender::Buffer;

/// The service provider that connects the application to Wiretap.
///
/// It reads [`WiretapConfig`] from the `WIRETAP_*` variables and does nothing unless
/// `WIRETAP_ENABLED` is true.
#[derive(Clone, Copy, Debug, Default)]
pub struct Wiretap;

impl ServiceProvider for Wiretap {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(WiretapConfig::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<WiretapConfig>().clone();
        if !config.enabled {
            return;
        }
        let log_level = app.config().logging.level.as_str().parse().unwrap_or(Level::INFO);
        let service = app.config().app.name.clone();

        let buffer = Arc::new(Buffer::new(config.buffer_size));
        sender::start(Arc::clone(&buffer), &config, service);
        let shared = Arc::new(Shared {
            redactor: Redactor::new(&config.mask_fields),
            config,
            buffer: Arc::clone(&buffer),
        });

        app.logging().layer(
            WiretapLayer::new(shared).with_filter(filter_fn(move |metadata| layer::wanted(metadata, log_level))),
        );
        app.middleware().prepend(hooks::RecordRequest);
        app.errors()
            .report_all(hooks::record_error)
            .respond(hooks::record_response);
        app.events().listen(hooks::job_processed).listen(hooks::task_finished);
        app.instance(Flush(buffer));
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        if app.config().section::<WiretapConfig>().enabled {
            laravel::db::listen(hooks::record_query);
        }
        Ok(())
    }
}

/// Sends what is still waiting when the application stops, such as the jobs of a worker that
/// exits once the queue is empty.
struct Flush(Arc<Buffer>);

impl Drop for Flush {
    fn drop(&mut self) {
        self.0.flush(Duration::from_secs(2));
    }
}

/// Passes the trace on to the services the application calls, in a `traceparent` header, so a
/// service that sends to Wiretap too joins the trace. Register the application's client with it:
///
/// ```no_run
/// use laravel::http::client::Client;
///
/// laravel::Application::configure().with_services(|app| {
///     app.instance(wiretap_laravel::http(Client::new()));
/// });
/// ```
///
/// A call that sets its own `traceparent` keeps it.
pub fn http(client: Client) -> Client {
    client.before_sending(hooks::send_traceparent)
}

/// Sends a value to Wiretap, shown in the trace of the request, job or command it belongs to,
/// and returns it. Nothing is printed. The value needs `Debug`.
///
/// ```no_run
/// use wiretap_laravel::wiretap;
///
/// # let order = 7;
/// let total = wiretap!(order * 2);
/// wiretap!(&total, "the total");
/// ```
#[macro_export]
macro_rules! wiretap {
    ($value:expr $(,)?) => {
        $crate::__dump($value, ::core::option::Option::None, ::core::file!(), ::core::line!())
    };
    ($value:expr, $label:expr $(,)?) => {
        $crate::__dump(
            $value,
            ::core::option::Option::Some($label),
            ::core::file!(),
            ::core::line!(),
        )
    };
}
