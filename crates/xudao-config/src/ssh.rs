use std::fmt;
use std::fs::OpenOptions;
use std::path::Path;
use std::sync::Arc;

use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey, ssh_key::Kdf};
use serde::Deserialize;

use crate::ConfigError;
use crate::embedded::bounded_bytes;
use crate::fetch::resolve_path;

const MAX_KEY_BYTES: u64 = 64 * 1024;
const MAX_PINS: usize = 16;
const MAX_CREDENTIAL_BYTES: usize = 4096;
const MAX_BCRYPT_ROUNDS: u32 = 64;

#[derive(Clone, PartialEq, Eq)]
pub struct SshOutbound {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key: Option<Arc<PrivateKey>>,
    pub host_keys: Arc<[PublicKey]>,
    pub host_key_algorithms: Vec<Algorithm>,
}

impl fmt::Debug for SshOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshOutbound")
            .field("server", &self.server)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct SshInput {
    server: String,
    port: u16,
    username: String,
    password: Option<String>,
    #[serde(alias = "private_key")]
    private_key: Option<String>,
    #[serde(alias = "private_key_passphrase")]
    private_key_passphrase: Option<String>,
    #[serde(default, alias = "host_key")]
    host_key: Vec<String>,
    #[serde(default, alias = "host_key_algorithms")]
    host_key_algorithms: Vec<String>,
    #[serde(default)]
    udp: bool,
}

impl SshInput {
    pub(crate) fn convert(
        self,
        name: &str,
        key_file_base: Option<&Path>,
        warn: impl FnOnce(String),
    ) -> Result<SshOutbound, ConfigError> {
        let invalid = |message| invalid_ssh(name, message);
        if self.server.trim().is_empty() || self.port == 0 {
            return Err(invalid("server must be nonempty and port must be nonzero"));
        }
        if self.username.trim().is_empty() || self.username.len() > MAX_CREDENTIAL_BYTES {
            return Err(invalid("username must be nonempty and at most 4096 bytes"));
        }
        if self
            .password
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > MAX_CREDENTIAL_BYTES)
        {
            return Err(invalid("password must be nonempty and at most 4096 bytes"));
        }
        if self.password.is_none() && self.private_key.is_none() {
            return Err(invalid("password or private-key is required"));
        }
        if self.private_key_passphrase.is_some() && self.private_key.is_none() {
            return Err(invalid("private-key-passphrase requires private-key"));
        }
        if self
            .private_key_passphrase
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > MAX_CREDENTIAL_BYTES)
        {
            return Err(invalid(
                "private-key-passphrase must be nonempty and at most 4096 bytes",
            ));
        }

        if self.host_key.is_empty() || self.host_key.len() > MAX_PINS {
            return Err(invalid(
                "host-key must contain one to 16 OpenSSH public keys",
            ));
        }
        let host_keys = self
            .host_key
            .iter()
            .map(|value| {
                if value.len() as u64 > MAX_KEY_BYTES || value.trim().lines().count() != 1 {
                    return Err(invalid(
                        "host-key entries must be single OpenSSH public key lines",
                    ));
                }
                let key = PublicKey::from_openssh(value.trim())
                    .map_err(|_| invalid("host-key contains an invalid OpenSSH public key"))?;
                if !supported_key(&key.algorithm()) {
                    return Err(invalid("host-key contains an unsupported key type"));
                }
                Ok(key)
            })
            .collect::<Result<Arc<[_]>, _>>()?;

        let host_key_algorithms =
            host_algorithms(&self.host_key_algorithms, &host_keys).map_err(invalid)?;
        let private_key = self
            .private_key
            .map(|value| {
                parse_private_key(value, self.private_key_passphrase.as_deref(), key_file_base)
                    .map(Arc::new)
                    .map_err(invalid)
            })
            .transpose()?;
        if self.udp {
            warn(format!(
                "SSH outbound `{name}` sets udp: true. SSH rejects UDP flows [ssh-udp]"
            ));
        }
        Ok(SshOutbound {
            server: self.server,
            port: self.port,
            username: self.username,
            password: self.password,
            private_key,
            host_keys,
            host_key_algorithms,
        })
    }
}

pub(crate) fn invalid_ssh(name: &str, message: &str) -> ConfigError {
    ConfigError::Invalid(format!("SSH outbound `{name}`: {message} [ssh-config]"))
}

fn supported_key(algorithm: &Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::Ed25519 | Algorithm::Ecdsa { .. } | Algorithm::Rsa { .. }
    )
}

fn host_algorithms(names: &[String], pins: &[PublicKey]) -> Result<Vec<Algorithm>, &'static str> {
    const RSA_SHA2: [Algorithm; 2] = [
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        },
    ];
    let mut algorithms = Vec::new();
    if names.is_empty() {
        for pin in pins {
            match pin.algorithm() {
                Algorithm::Rsa { .. } => algorithms.extend(RSA_SHA2),
                algorithm => algorithms.push(algorithm),
            }
        }
    } else {
        if names.len() > MAX_PINS {
            return Err("host-key-algorithms may contain at most 16 entries");
        }
        for name in names {
            match name.as_str() {
                "rsa" => algorithms.extend(RSA_SHA2),
                "ssh-ed25519"
                | "ecdsa-sha2-nistp256"
                | "ecdsa-sha2-nistp384"
                | "ecdsa-sha2-nistp521"
                | "rsa-sha2-256"
                | "rsa-sha2-512" => {
                    algorithms
                        .push(Algorithm::new(name).map_err(
                            |_| "host-key-algorithms contains an unsupported algorithm",
                        )?);
                }
                _ => return Err("host-key-algorithms contains an unsupported algorithm"),
            }
        }
    }

    let matches = |pin: &PublicKey, algorithm: &Algorithm| match (pin.algorithm(), algorithm) {
        (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
        (kind, algorithm) => kind == *algorithm,
    };
    if pins
        .iter()
        .any(|pin| !algorithms.iter().any(|algorithm| matches(pin, algorithm)))
    {
        return Err("host-key-algorithms excludes a pinned host key");
    }
    let mut allowed = Vec::new();
    for algorithm in algorithms {
        if pins.iter().any(|pin| matches(pin, &algorithm)) && !allowed.contains(&algorithm) {
            allowed.push(algorithm);
        }
    }
    Ok(allowed)
}

fn parse_private_key(
    value: String,
    passphrase: Option<&str>,
    file_base: Option<&Path>,
) -> Result<PrivateKey, &'static str> {
    let text = if value.trim_start().starts_with("-----BEGIN ") {
        value
    } else {
        let base = file_base.ok_or("private-key must be inline in this configuration source")?;
        let path = resolve_path(Some(base), Path::new(value.trim()));
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options
            .open(&path)
            .map_err(|_| "failed to open private-key file")?;
        if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
            return Err("private-key file must be a regular file");
        }
        let bytes = bounded_bytes(file, &path, MAX_KEY_BYTES)
            .map_err(|_| "failed to read private-key file within the 64 KiB limit")?;
        String::from_utf8(bytes).map_err(|_| "private-key file must be UTF-8")?
    };
    if text.len() as u64 > MAX_KEY_BYTES {
        return Err("private-key exceeds the 64 KiB limit");
    }
    let mut key = PrivateKey::from_openssh(text.trim())
        .map_err(|_| "private-key must be in OpenSSH format")?;
    if let Some(passphrase) = passphrase {
        if !matches!(
            key.kdf(),
            Kdf::Bcrypt {
                rounds: 1..=MAX_BCRYPT_ROUNDS,
                ..
            }
        ) {
            return Err(
                "private-key-passphrase requires an encrypted OpenSSH key with at most 64 bcrypt rounds",
            );
        }
        key = key
            .decrypt(passphrase)
            .map_err(|_| "private-key decryption failed")?;
    }
    if key.is_encrypted() {
        return Err("encrypted private-key requires private-key-passphrase");
    }
    if !supported_key(&key.algorithm()) {
        return Err("private-key uses an unsupported key type");
    }
    Ok(key)
}
