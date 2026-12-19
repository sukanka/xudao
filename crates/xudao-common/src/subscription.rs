//! Subscription usage metadata carried by HTTP proxy provider responses.

use std::fmt;

/// Numeric usage from the final `Subscription-Userinfo` response header.
///
/// `upload`, `download`, and `total` are byte counts. `expire` is a Unix
/// timestamp in seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubscriptionInfo {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

/// A downloaded provider body and any metadata from its final response.
#[derive(Clone)]
pub struct ProviderDownload {
    pub body: Vec<u8>,
    pub subscription_info: Option<SubscriptionInfo>,
}

impl From<Vec<u8>> for ProviderDownload {
    fn from(body: Vec<u8>) -> Self {
        Self {
            body,
            subscription_info: None,
        }
    }
}

impl fmt::Debug for ProviderDownload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderDownload")
            .field("body_len", &self.body.len())
            .field("subscription_info", &self.subscription_info)
            .finish()
    }
}

/// Parse a `Subscription-Userinfo` header value.
///
/// Keys are case-insensitive and pairs are separated by semicolons. Values are
/// parsed exactly as `u64` when possible; finite, non-negative decimal or
/// scientific values are otherwise truncated toward zero. Unknown keys and
/// malformed, negative, non-finite, or overflowing values are ignored while
/// valid fields are kept. Returns `None` when no recognized field parsed to a
/// valid number, so an explicit zero is preserved.
pub fn parse_subscription_userinfo(header: &str) -> Option<SubscriptionInfo> {
    let mut info = SubscriptionInfo::default();
    let mut recognized = false;
    for pair in header.split(';') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let field = if key.eq_ignore_ascii_case("upload") {
            &mut info.upload
        } else if key.eq_ignore_ascii_case("download") {
            &mut info.download
        } else if key.eq_ignore_ascii_case("total") {
            &mut info.total
        } else if key.eq_ignore_ascii_case("expire") {
            &mut info.expire
        } else {
            continue;
        };
        let Some(value) = parse_number(value.trim()) else {
            continue;
        };
        *field = value;
        recognized = true;
    }
    recognized.then_some(info)
}

/// Parse a numeric field, preferring an exact `u64` so values above 2^53 keep
/// full precision, then falling back to decimal or scientific notation.
fn parse_number(value: &str) -> Option<u64> {
    if let Ok(exact) = value.parse::<u64>() {
        return Some(exact);
    }
    let parsed = value.parse::<f64>().ok()?;
    // 2^64: `u64::MAX as f64` rounds up to this value, so anything at or above
    // it cannot be truncated into a `u64` and is treated as overflow.
    const U64_LIMIT: f64 = 18_446_744_073_709_551_616.0;
    if !parsed.is_finite() || parsed < 0.0 || parsed >= U64_LIMIT {
        return None;
    }
    Some(parsed.trunc() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_numeric_fields_case_insensitively_with_whitespace() {
        let info =
            parse_subscription_userinfo(" Upload = 10 ; download=20; TOTAL = 30 ; expire = 40 ")
                .expect("metadata");
        assert_eq!(
            info,
            SubscriptionInfo {
                upload: 10,
                download: 20,
                total: 30,
                expire: 40,
            }
        );
    }

    #[test]
    fn keeps_valid_fields_and_ignores_bad_or_unknown_pairs() {
        let info = parse_subscription_userinfo(
            "upload=1; unknown=2; download=bad; total=3; expire; extra=4=5",
        )
        .expect("metadata");
        assert_eq!(
            info,
            SubscriptionInfo {
                upload: 1,
                download: 0,
                total: 3,
                expire: 0,
            }
        );
    }

    #[test]
    fn returns_none_without_a_recognized_valid_number() {
        for header in [
            "",
            "upload=bad; download=; total",
            "unknown=1; expire=none",
            "upload=-1",
        ] {
            assert_eq!(parse_subscription_userinfo(header), None, "{header:?}");
        }
    }

    #[test]
    fn parses_decimal_and_scientific_notation_with_truncation() {
        let info = parse_subscription_userinfo(
            "upload=1.9; download=2.9e1; total=9007199254740993; expire=1.7e9",
        )
        .expect("metadata");
        assert_eq!(
            info,
            SubscriptionInfo {
                upload: 1,
                download: 29,
                total: 9_007_199_254_740_993,
                expire: 1_700_000_000,
            }
        );
    }

    #[test]
    fn rejects_negative_non_finite_and_overflowing_floats() {
        for header in [
            "upload=-1.5",
            "download=NaN",
            "total=inf",
            "expire=Infinity",
            "upload=-inf",
            "total=1e20",
            "total=18446744073709551616",
            "download=1.2.3",
        ] {
            assert_eq!(parse_subscription_userinfo(header), None, "{header:?}");
        }
    }

    #[test]
    fn preserves_explicit_zero() {
        let info = parse_subscription_userinfo("upload=0; download=0; total=0; expire=0")
            .expect("metadata");
        assert_eq!(info, SubscriptionInfo::default());
    }

    #[test]
    fn provider_download_debug_does_not_leak_the_body() {
        let download = ProviderDownload {
            body: b"secret-body".to_vec(),
            subscription_info: Some(SubscriptionInfo {
                upload: 1,
                ..SubscriptionInfo::default()
            }),
        };
        let debug = format!("{download:?}");
        assert!(!debug.contains("secret-body"));
        assert!(debug.contains("body_len"));
        assert!(debug.contains("upload"));
    }

    #[test]
    fn provider_download_from_body_has_no_metadata() {
        let download = ProviderDownload::from(b"body".to_vec());
        assert_eq!(download.body, b"body");
        assert_eq!(download.subscription_info, None);
    }
}
