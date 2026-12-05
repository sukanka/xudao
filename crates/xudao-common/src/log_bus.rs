use std::sync::OnceLock;

use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

const LOG_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEvent {
    pub level: String,
    pub message: String,
}

/// Bounded in-process log broadcaster used by the control API.
#[derive(Clone)]
pub struct LogBus {
    sender: broadcast::Sender<LogEvent>,
}

impl LogBus {
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(LOG_CHANNEL_CAPACITY);
        Self { sender }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEvent> {
        self.sender.subscribe()
    }

    pub fn publish(&self, level: &str, message: impl Into<String>) {
        let _ = self.sender.send(LogEvent {
            level: level.to_string(),
            message: message.into(),
        });
    }
}

impl Default for LogBus {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> Layer<S> for LogBus
where
    S: Subscriber,
{
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let level = match *event.metadata().level() {
            Level::ERROR => "error",
            Level::WARN => "warning",
            Level::INFO => "info",
            Level::DEBUG => "debug",
            Level::TRACE => "trace",
        };
        self.publish(level, visitor.finish());
    }
}

#[derive(Default)]
struct MessageVisitor {
    message: String,
    fields: Vec<String>,
}

impl MessageVisitor {
    fn finish(self) -> String {
        let mut output = self.message;
        for field in self.fields {
            if !output.is_empty() {
                output.push(' ');
            }
            output.push_str(&field);
        }
        output
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}

static LOG_BUS: OnceLock<LogBus> = OnceLock::new();

pub fn log_bus() -> &'static LogBus {
    LOG_BUS.get_or_init(LogBus::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[test]
    fn broadcasts_tracing_events() {
        let bus = LogBus::new();
        let mut receiver = bus.subscribe();
        let subscriber = tracing_subscriber::registry().with(bus.clone());

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(answer = 42, "hello");
        });

        let event = receiver.try_recv().expect("log event");
        assert_eq!(event.level, "info");
        assert!(event.message.contains("hello"), "{}", event.message);
        assert!(event.message.contains("answer=42"), "{}", event.message);
    }
}
