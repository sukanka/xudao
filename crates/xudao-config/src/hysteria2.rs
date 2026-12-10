use std::ops::RangeInclusive;

use serde::Deserialize;

use crate::error::ConfigError;
use crate::model::PortRange;

const DEFAULT_INTERVAL_SECS: u64 = 30;
const MIN_INTERVAL_SECS: u64 = 5;
// rsteria2 samples the interval in milliseconds using a u64.
const MAX_INTERVAL_SECS: u64 = u64::MAX / 1000;

/// A present non-string is invalid. Mihomo treats only the empty string as an omitted pin.
pub(crate) fn parse_fingerprint(
    text: Option<&str>,
    has_name_override: bool,
) -> Result<Option<[u8; 32]>, ConfigError> {
    const INVALID: &str =
        "hysteria2 fingerprint must be a hexadecimal SHA-256 digest [hy2-fingerprint]";
    let invalid = || ConfigError::Invalid(INVALID.into());
    let text = text.ok_or_else(invalid)?;
    if text.is_empty() {
        return Ok(None);
    }
    let normalized = text.replace(':', "");
    let mut digest = [0; 32];
    hex::decode_to_slice(normalized.trim(), &mut digest).map_err(|_| invalid())?;
    if has_name_override {
        return Err(ConfigError::Unsupported(
            "hysteria2 fingerprint with name-cert-verify [hy2-fingerprint-name]".into(),
        ));
    }
    Ok(Some(digest))
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum Hysteria2Scalar {
    Unsigned(u64),
    Text(String),
}

impl Hysteria2Scalar {
    fn into_text(self) -> String {
        match self {
            Self::Unsigned(value) => value.to_string(),
            Self::Text(value) => value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hysteria2PortHopping {
    ports: Vec<PortRange>,
    interval_secs: RangeInclusive<u64>,
}

impl Hysteria2PortHopping {
    pub(crate) fn parse(
        ports: Option<Hysteria2Scalar>,
        mport: Option<Hysteria2Scalar>,
        interval: Option<Hysteria2Scalar>,
    ) -> Result<Option<Self>, ConfigError> {
        let ports = ports.map(|value| parse_ports(value, "ports")).transpose()?;
        let mport = mport.map(|value| parse_ports(value, "mport")).transpose()?;
        if ports
            .as_ref()
            .zip(mport.as_ref())
            .is_some_and(|(a, b)| a != b)
        {
            return Err(ConfigError::Invalid(
                "hysteria2 ports and mport must specify the same ports".to_string(),
            ));
        }
        let interval_secs = interval
            .map(parse_interval)
            .transpose()?
            .unwrap_or(DEFAULT_INTERVAL_SECS..=DEFAULT_INTERVAL_SECS);
        Ok(ports.or(mport).map(|ports| Self {
            ports,
            interval_secs,
        }))
    }

    pub(crate) fn first_port(&self) -> Option<u16> {
        self.ports.first().map(|range| range.start)
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ports.iter().any(|range| range.contains(port))
    }

    pub fn port_spec(&self) -> String {
        self.ports
            .iter()
            .map(|range| {
                if range.start == range.end {
                    range.start.to_string()
                } else {
                    format!("{}-{}", range.start, range.end)
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn interval_secs(&self) -> RangeInclusive<u64> {
        self.interval_secs.clone()
    }
}

fn parse_ports(value: Hysteria2Scalar, field: &str) -> Result<Vec<PortRange>, ConfigError> {
    let mut ranges = value
        .into_text()
        .split(',')
        .map(|part| {
            PortRange::parse(part).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "hysteria2 {field} must contain ports or ascending port ranges within 1-65535"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    ranges.sort_unstable_by_key(|range| range.start);
    let mut merged: Vec<PortRange> = Vec::new();
    for range in ranges {
        if let Some(last) = merged
            .last_mut()
            .filter(|last| range.start <= last.end.saturating_add(1))
        {
            last.end = last.end.max(range.end);
        } else {
            merged.push(range);
        }
    }
    Ok(merged)
}

fn parse_interval(value: Hysteria2Scalar) -> Result<RangeInclusive<u64>, ConfigError> {
    let invalid = || {
        ConfigError::Invalid(format!(
            "hysteria2 hop interval must be zero or an ascending interval of at least {MIN_INTERVAL_SECS}s and at most {MAX_INTERVAL_SECS}s"
        ))
    };
    let value = value.into_text();
    let (min, max) = match value.split_once('-') {
        Some((min, max)) => (
            interval_seconds(min).ok_or_else(invalid)?,
            interval_seconds(max).ok_or_else(invalid)?,
        ),
        None => {
            let seconds = interval_seconds(&value).ok_or_else(invalid)?;
            if seconds == 0 {
                return Ok(DEFAULT_INTERVAL_SECS..=DEFAULT_INTERVAL_SECS);
            }
            (seconds, seconds)
        }
    };
    if min < MIN_INTERVAL_SECS || min > max || max > MAX_INTERVAL_SECS {
        return Err(invalid());
    }
    Ok(min..=max)
}

fn interval_seconds(value: &str) -> Option<u64> {
    let value = value.trim();
    let (number, multiplier) = if let Some(number) = value.strip_suffix('s') {
        (number, 1)
    } else if let Some(number) = value.strip_suffix('m') {
        (number, 60)
    } else if let Some(number) = value.strip_suffix('h') {
        (number, 3600)
    } else {
        (value, 1)
    };
    number.trim().parse::<u64>().ok()?.checked_mul(multiplier)
}
