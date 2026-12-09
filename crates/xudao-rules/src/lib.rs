#![forbid(unsafe_code)]

mod fast_path;
mod rule;

pub use fast_path::{
    FastPathCompileOutcome, FastPathPlanError, FastPathStopReason, compile_fast_path,
};
pub use rule::{
    DomainMatcher, Engine, Flow, IpMatcher, MetadataRequirements, Network, Rule, RuleParseError,
    RuleSetBehavior, RuleSetMatcher,
};
