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
/// Keys are case-insensitive and pairs are separated by semicolons. Unknown
/// keys and malformed or out-of-range values are ignored while valid fields are
/// kept. Returns `None` when no recognized field parsed to a valid number, so
/// an explicit zero is preserved.
pub fn parse_subscription_userinfo(header: &str) -> Option<SubscriptionInfo> {
    let mut info = SubscriptionInfo::default();
    let mut recognized = false;
    for pair in header.split(';') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let Ok(value) = value.trim().parse::<u64>() else {
            continue;
        };
        let field = if key.trim().eq_ignore_ascii_case("upload") {
            &mut info.upload
        } else if key.trim().eq_ignore_ascii_case("download") {
            &mut info.download
        } else if key.trim().eq_ignore_ascii_case("total") {
            &mut info.total
        } else if key.trim().eq_ignore_ascii_case("expire") {
            &mut info.expire
        } else {
            continue;
        };
        *field = value;
        recognized = true;
    }
    recognized.then_some(info)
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
