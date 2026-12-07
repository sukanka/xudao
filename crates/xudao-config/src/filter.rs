use fancy_regex::Regex as FancyRegex;
use regex::Regex;

use crate::error::ConfigError;

/// Bound filter size so that a malicious configuration cannot force the regex
/// engines to allocate or run for an unreasonable amount of time.
const MAX_FILTER_BYTES: usize = 4096;
const LINEAR_SIZE_LIMIT: usize = 1 << 20;
const FANCY_BACKTRACK_LIMIT: usize = 1_000_000;

/// A proxy-name filter from `filter`/`exclude-filter`.
///
/// The linear-time `regex` engine handles the common case. mihomo accepts
/// look-around and backreferences through its PCRE-compatible matcher, so
/// patterns the linear engine rejects are retried with a bounded backtracking
/// engine.
pub(crate) enum CompiledFilter {
    Linear(Regex),
    Fancy(FancyRegex),
}

impl CompiledFilter {
    pub(crate) fn new(pattern: &str, context: &str) -> Result<Self, ConfigError> {
        if pattern.len() > MAX_FILTER_BYTES {
            return Err(ConfigError::Invalid(format!(
                "{context} filter is longer than {MAX_FILTER_BYTES} bytes"
            )));
        }

        match regex::RegexBuilder::new(pattern)
            .size_limit(LINEAR_SIZE_LIMIT)
            .build()
        {
            Ok(regex) => Ok(Self::Linear(regex)),
            Err(linear_error) => {
                let mut builder = fancy_regex::RegexBuilder::new(pattern);
                builder.backtrack_limit(FANCY_BACKTRACK_LIMIT);
                builder.build().map(Self::Fancy).map_err(|fancy_error| {
                    ConfigError::Invalid(format!(
                        "{context} filter `{pattern}` is invalid: {fancy_error} (linear engine: {linear_error})"
                    ))
                })
            }
        }
    }

    pub(crate) fn is_match(&self, name: &str, context: &str) -> Result<bool, ConfigError> {
        match self {
            Self::Linear(regex) => Ok(regex.is_match(name)),
            Self::Fancy(regex) => regex.is_match(name).map_err(|error| {
                ConfigError::Invalid(format!(
                    "{context} filter failed to evaluate `{name}`: {error}"
                ))
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_linear_engine_for_plain_patterns() {
        let filter = CompiledFilter::new("(?i)香港|hong[ -]?kong", "test").expect("filter");
        assert!(filter.is_match("香港01", "test").expect("match"));
        assert!(filter.is_match("Hong Kong 02", "test").expect("match"));
        assert!(!filter.is_match("日本", "test").expect("match"));
    }

    #[test]
    fn supports_negative_lookahead() {
        let filter = CompiledFilter::new(r"^(?!\[quota\])", "test").expect("filter");
        assert!(filter.is_match("[proxy] node", "test").expect("match"));
        assert!(!filter.is_match("[quota] remaining", "test").expect("match"));
    }

    #[test]
    fn rejects_invalid_patterns() {
        assert!(CompiledFilter::new("(unclosed", "test").is_err());
    }

    #[test]
    fn rejects_oversized_patterns() {
        let pattern = "a".repeat(MAX_FILTER_BYTES + 1);
        assert!(CompiledFilter::new(&pattern, "test").is_err());
    }
}
