#![forbid(unsafe_code)]

pub mod log_bus;
pub mod logging;

pub use log_bus::{LogBus, LogEvent, log_bus};
pub use logging::{LoggingError, init_logging};
