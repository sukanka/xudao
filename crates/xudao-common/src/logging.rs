use std::io::IsTerminal;

use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

use crate::log_bus::log_bus;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct LoggingError(String);

pub fn init_logging(default_filter: &str) -> Result<(), LoggingError> {
    let filter = match std::env::var("RUST_LOG") {
        Ok(value) => EnvFilter::try_new(value)
            .map_err(|error| LoggingError(format!("invalid RUST_LOG: {error}")))?,
        Err(_) => EnvFilter::new(default_filter),
    };

    tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_target(false)
                .with_ansi(std::io::stdout().is_terminal()),
        )
        .with(log_bus().clone())
        .with(filter)
        .try_init()
        .map_err(|error| LoggingError(format!("failed to install tracing subscriber: {error}")))
}
