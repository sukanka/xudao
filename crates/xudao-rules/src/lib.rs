#![forbid(unsafe_code)]

mod fast_path;
mod rule;

pub use fast_path::{
    FastPathCompileOutcome, FastPathPlanError, FastPathStopReason, compile_fast_path,
    compile_fast_path_with_endpoints, compile_fast_path_with_exclusions,
    compile_fast_path_with_proxy_udp4,
};
#[cfg(target_os = "linux")]
pub use rule::domain::DomainDecision;
pub use rule::{
    DomainMatcher, DomainRegexError, DomainWildcardError, Engine, Flow, IngressFacts, IntRanges,
    IpMatcher, MetadataRequirements, Network, OrderedMatch, ProviderPatternError, RouteStep, Rule,
    RuleParseError, RuleSetBehavior, RuleSetMatcher, WildcardMatcher,
};
