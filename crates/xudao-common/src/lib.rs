#![forbid(unsafe_code)]

pub mod domain;
pub mod fast_path;
pub mod http_transport;
pub mod inbound;
pub mod log_bus;
pub mod logging;
#[cfg(unix)]
pub mod net;
pub mod subscription;
pub mod vless;

pub use fast_path::{
    FastPathAction, FastPathFamily, FastPathPlan, FastPathPrefix, FastPathRule, FastPathTcp,
    MAX_RULES_DEFAULT, MAX_RULES_HARD,
};
pub use log_bus::{LogBus, LogEvent, log_bus};
pub use logging::{LoggingError, init_logging};
