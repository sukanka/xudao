#![forbid(unsafe_code)]

mod rule;

pub use rule::{
    DomainMatcher, Engine, Flow, IpMatcher, Network, Rule, RuleParseError, RuleSetBehavior,
    RuleSetMatcher,
};
