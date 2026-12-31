/// Convert literal IDN labels without interpreting wildcard or suffix syntax.
pub fn normalize_labels(domain: &str) -> String {
    if domain.is_ascii() {
        return domain.to_ascii_lowercase();
    }
    let mut result = String::with_capacity(domain.len());
    for (index, label) in domain.split('.').enumerate() {
        if index != 0 {
            result.push('.');
        }
        if !label.is_ascii()
            && let Ok(encoded) = idna::domain_to_ascii_strict(label)
            && !encoded.contains('.')
        {
            result.push_str(&encoded);
        } else {
            result.push_str(label);
        }
    }
    result.make_ascii_lowercase();
    result
}

/// Match a normalized DNS pattern against a normalized hostname.
/// A leading dot requires at least one additional label. A leading `+.`
/// includes the suffix itself. Each whole-label star consumes one label.
pub fn matches_pattern(pattern: &str, domain: &str) -> bool {
    let (suffix, inclusive) = if let Some(suffix) = pattern.strip_prefix("+.") {
        (suffix, true)
    } else {
        (pattern.strip_prefix('.').unwrap_or(pattern), false)
    };
    let mut labels = domain.rsplit('.');
    for part in suffix.rsplit('.') {
        let Some(label) = labels.next() else {
            return false;
        };
        if label.is_empty() || (part != "*" && label != part) {
            return false;
        }
    }
    if inclusive {
        return true;
    }
    if pattern.starts_with('.') {
        labels.next().is_some()
    } else {
        labels.next().is_none()
    }
}
