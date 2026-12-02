// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Production configuration for the IL² sidecar -- the third
//! hardening layer (runtime operational parameters), cross-checked
//! against the second (target platform bindings).
//!
//! Namespaces (strict, no synonyms):
//!   IL2_TARGET_PLATFORM   -- x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu
//!   IL2_CONTAINER_RUNTIME -- docker | none
//!   IL2_CUSTODY_PROVIDER  -- pkcs11 | aws_kms | vault_transit |
//!                            dev_software_keystore_insecure
//!   IL2_HSM_MODULE_PATH, IL2_HSM_SLOT_LABEL, IL2_HSM_PIN_ENV_VAR
//!   IL2_KMS_KEY_ARN
//!   IL2_VAULT_ADDR, IL2_VAULT_TRANSIT_KEY
//!   IL2_TSA_MODE          -- rfc3161_commercial | rfc3161_institutional |
//!                            local_system_clock_unverified
//!   IL2_TSA_PRIMARY_URI, IL2_TSA_SECONDARY_URI, IL2_TSA_TIMEOUT_MS,
//!   IL2_TSA_STRICT_VERIFICATION
//!
//! Rules enforced here, in order:
//!   1. Custody provider and TSA mode are REQUIRED: there is no
//!      silent default for where keys live or where time comes from.
//!   2. Each provider/mode requires its own fields, validated for
//!      shape (absolute .so path, ARN shape, http(s) URI, sane
//!      timeout). A missing or malformed field is a startup error.
//!   3. IL2_TARGET_PLATFORM, if set, must EQUAL the compiled-in
//!      build target (build.rs). The target is a build fact, not a
//!      runtime claim: an operator cannot re-label the binary's
//!      platform to dodge rule 4.
//!   4. THE PRODUCTION INTERLOCK. On a production server target
//!      (x86_64-unknown-linux-gnu or aarch64-unknown-linux-gnu),
//!      dev stand-ins are refused outright:
//!        - IL2_CUSTODY_PROVIDER=dev_software_keystore_insecure
//!          -> ProductionRequiresRealCustody
//!        - IL2_TSA_MODE=local_system_clock_unverified
//!          -> ProductionRequiresRealTime
//!      The skeleton names x86_64 only; aarch64 is enforced too
//!      because it is the skeleton's other production deployment
//!      target (ARM edge / Graviton). If that extension is wrong,
//!      say so and it becomes x86_64-only.
//!   5. The HSM PIN is never read, logged, or stored by this
//!      module: IL2_HSM_PIN_ENV_VAR names the variable that holds
//!      it; the PKCS#11 driver reads it at signing time.
//!
//! Anything this module accepts is still only a parsed config: it
//! does not open the HSM, contact KMS, or reach a TSA. Those
//! connections happen in the driver layer, which does not exist yet.

use std::collections::HashMap;
use std::fmt;

// ---------------------------------------------------------------------
// Target platform
// ---------------------------------------------------------------------

/// The deployment target. Only the two named server triples are
/// production targets; anything else (a dev triple, an unknown
/// string) is `Other` and never production.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetPlatform {
    X86_64,
    Aarch64,
    Other(String),
}

impl TargetPlatform {
    pub fn parse(s: &str) -> Self {
        match s {
            "x86_64-unknown-linux-gnu" => TargetPlatform::X86_64,
            "aarch64-unknown-linux-gnu" => TargetPlatform::Aarch64,
            other => TargetPlatform::Other(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            TargetPlatform::X86_64 => "x86_64-unknown-linux-gnu",
            TargetPlatform::Aarch64 => "aarch64-unknown-linux-gnu",
            TargetPlatform::Other(s) => s.as_str(),
        }
    }

    /// Production server target: the binary is built to run on
    /// enterprise servers or edge hardware, not a dev machine.
    pub fn is_production_server(&self) -> bool {
        matches!(self, TargetPlatform::X86_64 | TargetPlatform::Aarch64)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerRuntime {
    Docker,
    None,
}

impl ContainerRuntime {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "docker" => Some(ContainerRuntime::Docker),
            "none" => Some(ContainerRuntime::None),
            _ => Option::None,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            ContainerRuntime::Docker => "docker",
            ContainerRuntime::None => "none",
        }
    }
}

// ---------------------------------------------------------------------
// Key custody
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodyProvider {
    Pkcs11 {
        module_path: String,
        slot_label: String,
        /// NAME of the env var holding the PIN. The value is never
        /// read by this module.
        pin_env_var: String,
    },
    AwsKms {
        key_arn: String,
    },
    VaultTransit {
        address: String,
        key_name: String,
    },
    /// Explicitly forbidden on production server targets (rule 4).
    DevSoftwareKeystoreInsecure,
}

impl CustodyProvider {
    pub fn name(&self) -> &'static str {
        match self {
            CustodyProvider::Pkcs11 { .. } => "pkcs11",
            CustodyProvider::AwsKms { .. } => "aws_kms",
            CustodyProvider::VaultTransit { .. } => "vault_transit",
            CustodyProvider::DevSoftwareKeystoreInsecure => {
                "dev_software_keystore_insecure"
            }
        }
    }

    pub fn is_dev_standin(&self) -> bool {
        matches!(self, CustodyProvider::DevSoftwareKeystoreInsecure)
    }
}

// ---------------------------------------------------------------------
// Timestamping authority
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsaKind {
    Commercial,
    Institutional,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsaMode {
    Rfc3161 {
        kind: TsaKind,
        primary_uri: String,
        secondary_uri: Option<String>,
        timeout_ms: u64,
        strict_verification: bool,
    },
    /// Explicitly forbidden on production server targets (rule 4).
    /// A clock reading is not a timestamp: it proves nothing about
    /// when a root existed, and a node controls its own clock.
    LocalSystemClockUnverified,
}

impl TsaMode {
    pub fn name(&self) -> &'static str {
        match self {
            TsaMode::Rfc3161 {
                kind: TsaKind::Commercial,
                ..
            } => "rfc3161_commercial",
            TsaMode::Rfc3161 {
                kind: TsaKind::Institutional,
                ..
            } => "rfc3161_institutional",
            TsaMode::LocalSystemClockUnverified => "local_system_clock_unverified",
        }
    }

    pub fn is_dev_standin(&self) -> bool {
        matches!(self, TsaMode::LocalSystemClockUnverified)
    }
}

// ---------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    MissingVar(&'static str),
    InvalidValue {
        var: &'static str,
        reason: String,
    },
    UnknownCustodyProvider(String),
    UnknownTsaMode(String),
    UnknownContainerRuntime(String),
    /// IL2_TARGET_PLATFORM disagrees with the compiled-in target.
    TargetMismatch {
        declared: String,
        built_for: String,
    },
    /// Dev keystore on a production server target. Production
    /// requires real custody.
    ProductionRequiresRealCustody,
    /// Local unverified clock on a production server target.
    /// Production requires a real TSA.
    ProductionRequiresRealTime,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::MissingVar(var) => {
                write!(f, "missing required variable: {}", var)
            }
            ConfigError::InvalidValue { var, reason } => {
                write!(f, "invalid {}: {}", var, reason)
            }
            ConfigError::UnknownCustodyProvider(p) => write!(
                f,
                "unknown IL2_CUSTODY_PROVIDER '{}' (expected pkcs11 | \
                 aws_kms | vault_transit | dev_software_keystore_insecure)",
                p
            ),
            ConfigError::UnknownTsaMode(m) => write!(
                f,
                "unknown IL2_TSA_MODE '{}' (expected rfc3161_commercial | \
                 rfc3161_institutional | local_system_clock_unverified)",
                m
            ),
            ConfigError::UnknownContainerRuntime(r) => write!(
                f,
                "unknown IL2_CONTAINER_RUNTIME '{}' (expected docker | none)",
                r
            ),
            ConfigError::TargetMismatch {
                declared,
                built_for,
            } => write!(
                f,
                "IL2_TARGET_PLATFORM '{}' does not match the binary's \
                 build target '{}'; the target is a build fact, not a \
                 runtime claim",
                declared, built_for
            ),
            ConfigError::ProductionRequiresRealCustody => write!(
                f,
                "refusing to start: IL2_CUSTODY_PROVIDER=\
                 dev_software_keystore_insecure on a production server \
                 target. Production requires real custody (pkcs11 | \
                 aws_kms | vault_transit)"
            ),
            ConfigError::ProductionRequiresRealTime => write!(
                f,
                "refusing to start: IL2_TSA_MODE=\
                 local_system_clock_unverified on a production server \
                 target. Production requires a real RFC 3161 TSA \
                 (rfc3161_commercial | rfc3161_institutional)"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

// ---------------------------------------------------------------------
// The config
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarConfig {
    pub target_platform: TargetPlatform,
    pub container_runtime: ContainerRuntime,
    pub custody: CustodyProvider,
    pub tsa: TsaMode,
}

fn get<'a>(vars: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    vars.get(key).map(|s| s.as_str())
}

fn required(
    vars: &HashMap<String, String>,
    key: &'static str,
) -> Result<String, ConfigError> {
    match get(vars, key) {
        Some(v) if !v.trim().is_empty() => Ok(v.trim().to_string()),
        _ => Err(ConfigError::MissingVar(key)),
    }
}

fn is_http_uri(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

impl SidecarConfig {
    /// Parse from an explicit variable map and an explicit build
    /// target. Tests pass both; `from_env` passes the real
    /// environment and the compiled-in target.
    pub fn from_map(
        vars: &HashMap<String, String>,
        build_target: &str,
    ) -> Result<Self, ConfigError> {
        // Rule 3: the declared target must match the build target.
        let target_platform = match get(vars, "IL2_TARGET_PLATFORM") {
            Some(declared) if declared != build_target => {
                return Err(ConfigError::TargetMismatch {
                    declared: declared.to_string(),
                    built_for: build_target.to_string(),
                })
            }
            Some(declared) => TargetPlatform::parse(declared),
            Option::None => TargetPlatform::parse(build_target),
        };

        let container_runtime = match get(vars, "IL2_CONTAINER_RUNTIME") {
            Option::None => ContainerRuntime::None,
            Some(raw) => ContainerRuntime::parse(raw).ok_or_else(|| {
                ConfigError::UnknownContainerRuntime(raw.to_string())
            })?,
        };

        // Rule 1: custody provider is required -- no silent default.
        let custody = match required(vars, "IL2_CUSTODY_PROVIDER")?.as_str() {
            "pkcs11" => {
                let module_path = required(vars, "IL2_HSM_MODULE_PATH")?;
                if !module_path.starts_with('/') || !module_path.ends_with(".so") {
                    return Err(ConfigError::InvalidValue {
                        var: "IL2_HSM_MODULE_PATH",
                        reason: "must be an absolute path to a .so module".to_string(),
                    });
                }
                CustodyProvider::Pkcs11 {
                    module_path,
                    slot_label: required(vars, "IL2_HSM_SLOT_LABEL")?,
                    // The NAME of the PIN variable, never the PIN.
                    pin_env_var: required(vars, "IL2_HSM_PIN_ENV_VAR")?,
                }
            }
            "aws_kms" => {
                let key_arn = required(vars, "IL2_KMS_KEY_ARN")?;
                if !key_arn.starts_with("arn:aws:kms:") || !key_arn.contains(":key/") {
                    return Err(ConfigError::InvalidValue {
                        var: "IL2_KMS_KEY_ARN",
                        reason: "must be an AWS KMS key ARN (arn:aws:kms:<region>:<account>:key/<id>)"
                            .to_string(),
                    });
                }
                CustodyProvider::AwsKms { key_arn }
            }
            "vault_transit" => CustodyProvider::VaultTransit {
                address: {
                    let a = required(vars, "IL2_VAULT_ADDR")?;
                    if !is_http_uri(&a) {
                        return Err(ConfigError::InvalidValue {
                            var: "IL2_VAULT_ADDR",
                            reason: "must be an http(s) URL".to_string(),
                        });
                    }
                    a
                },
                key_name: required(vars, "IL2_VAULT_TRANSIT_KEY")?,
            },
            "dev_software_keystore_insecure" => {
                CustodyProvider::DevSoftwareKeystoreInsecure
            }
            other => {
                return Err(ConfigError::UnknownCustodyProvider(other.to_string()));
            }
        };

        // Rule 1: TSA mode is required -- no silent default.
        let tsa_mode_raw = required(vars, "IL2_TSA_MODE")?;
        let tsa = match tsa_mode_raw.as_str() {
            "rfc3161_commercial" | "rfc3161_institutional" => {
                let kind = if tsa_mode_raw == "rfc3161_commercial" {
                    TsaKind::Commercial
                } else {
                    TsaKind::Institutional
                };
                let primary_uri = required(vars, "IL2_TSA_PRIMARY_URI")?;
                if !is_http_uri(&primary_uri) {
                    return Err(ConfigError::InvalidValue {
                        var: "IL2_TSA_PRIMARY_URI",
                        reason: "must be an http(s) URI".to_string(),
                    });
                }
                let secondary_uri = match get(vars, "IL2_TSA_SECONDARY_URI") {
                    Some(raw) if !raw.trim().is_empty() => {
                        let u = raw.trim().to_string();
                        if !is_http_uri(&u) {
                            return Err(ConfigError::InvalidValue {
                                var: "IL2_TSA_SECONDARY_URI",
                                reason: "must be an http(s) URI".to_string(),
                            });
                        }
                        Some(u)
                    }
                    _ => Option::None,
                };
                let timeout_ms = match get(vars, "IL2_TSA_TIMEOUT_MS") {
                    Option::None => 2000,
                    Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                        ConfigError::InvalidValue {
                            var: "IL2_TSA_TIMEOUT_MS",
                            reason: "must be an integer number of milliseconds".to_string(),
                        }
                    }).and_then(|v| {
                        if v == 0 || v > 60_000 {
                            Err(ConfigError::InvalidValue {
                                var: "IL2_TSA_TIMEOUT_MS",
                                reason: "must be in 1..=60000 ms".to_string(),
                            })
                        } else {
                            Ok(v)
                        }
                    })?,
                };
                let strict_verification = match get(vars, "IL2_TSA_STRICT_VERIFICATION") {
                    Option::None => true,
                    Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(ConfigError::InvalidValue {
                                var: "IL2_TSA_STRICT_VERIFICATION",
                                reason: "must be true or false".to_string(),
                            })
                        }
                    },
                };
                TsaMode::Rfc3161 {
                    kind,
                    primary_uri,
                    secondary_uri,
                    timeout_ms,
                    strict_verification,
                }
            }
            "local_system_clock_unverified" => {
                // A URI alongside the local clock is contradictory
                // config: refuse it rather than silently ignoring it.
                if let Some(u) = get(vars, "IL2_TSA_PRIMARY_URI") {
                    if !u.trim().is_empty() {
                        return Err(ConfigError::InvalidValue {
                            var: "IL2_TSA_PRIMARY_URI",
                            reason: "set while IL2_TSA_MODE is \
                                     local_system_clock_unverified"
                                .to_string(),
                        });
                    }
                }
                TsaMode::LocalSystemClockUnverified
            }
            other => {
                return Err(ConfigError::UnknownTsaMode(other.to_string()));
            }
        };

        let cfg = SidecarConfig {
            target_platform,
            container_runtime,
            custody,
            tsa,
        };

        // Rule 4: THE PRODUCTION INTERLOCK. Dev stand-ins on a
        // production server target refuse to start, hard.
        if cfg.target_platform.is_production_server() {
            if cfg.custody.is_dev_standin() {
                return Err(ConfigError::ProductionRequiresRealCustody);
            }
            if cfg.tsa.is_dev_standin() {
                return Err(ConfigError::ProductionRequiresRealTime);
            }
        }

        Ok(cfg)
    }

    /// Parse from the real process environment, with the compiled-in
    /// build target (build.rs). This is the startup path: main()
    /// calls it and exits non-zero on Err.
    pub fn from_env() -> Result<Self, ConfigError> {
        let vars: HashMap<String, String> = std::env::vars()
            .filter(|(k, _)| k.starts_with("IL2_"))
            .collect();
        Self::from_map(&vars, env!("IL2_BUILD_TARGET"))
    }

    /// One-line summary for startup logs. Contains no secrets: the
    /// HSM PIN variable is named, never valued (it is never read).
    pub fn summary(&self) -> String {
        let custody = match &self.custody {
            CustodyProvider::Pkcs11 {
                module_path,
                slot_label,
                pin_env_var,
            } => format!(
                "pkcs11 module={} slot={} pin_env_var={}",
                module_path, slot_label, pin_env_var
            ),
            CustodyProvider::AwsKms { key_arn } => {
                format!("aws_kms key_arn={}", key_arn)
            }
            CustodyProvider::VaultTransit { address, key_name } => {
                format!("vault_transit address={} key={}", address, key_name)
            }
            CustodyProvider::DevSoftwareKeystoreInsecure => {
                "dev_software_keystore_insecure".to_string()
            }
        };
        let tsa = match &self.tsa {
            TsaMode::Rfc3161 {
                kind,
                primary_uri,
                secondary_uri,
                timeout_ms,
                strict_verification,
            } => {
                let kind = match kind {
                    TsaKind::Commercial => "rfc3161_commercial",
                    TsaKind::Institutional => "rfc3161_institutional",
                };
                format!(
                    "{} primary={} secondary={} timeout_ms={} strict={}",
                    kind,
                    primary_uri,
                    secondary_uri.as_deref().unwrap_or("-"),
                    timeout_ms,
                    strict_verification
                )
            }
            TsaMode::LocalSystemClockUnverified => {
                "local_system_clock_unverified".to_string()
            }
        };
        format!(
            "il2_sidecar target={} container={} custody=[{}] tsa=[{}]",
            self.target_platform.as_str(),
            self.container_runtime.as_str(),
            custody,
            tsa
        )
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const X86: &str = "x86_64-unknown-linux-gnu";
    const ARM: &str = "aarch64-unknown-linux-gnu";

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn prod_pkcs11() -> HashMap<String, String> {
        vars(&[
            ("IL2_CUSTODY_PROVIDER", "pkcs11"),
            ("IL2_HSM_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so"),
            ("IL2_HSM_SLOT_LABEL", "il2_production_slot_01"),
            ("IL2_HSM_PIN_ENV_VAR", "IL2_HSM_USER_PIN"),
            ("IL2_TSA_MODE", "rfc3161_commercial"),
            ("IL2_TSA_PRIMARY_URI", "https://timestamp.digicert.com"),
            ("IL2_TSA_SECONDARY_URI", "https://freetsa.org/tsr"),
            ("IL2_TSA_TIMEOUT_MS", "2000"),
            ("IL2_TSA_STRICT_VERIFICATION", "true"),
        ])
    }

    fn dev() -> HashMap<String, String> {
        vars(&[
            ("IL2_CUSTODY_PROVIDER", "dev_software_keystore_insecure"),
            ("IL2_TSA_MODE", "local_system_clock_unverified"),
        ])
    }

    #[test]
    fn prod_config_loads_and_summarises_without_secrets() {
        let cfg = SidecarConfig::from_map(&prod_pkcs11(), X86).unwrap();
        assert_eq!(cfg.target_platform, TargetPlatform::X86_64);
        assert_eq!(cfg.container_runtime, ContainerRuntime::None);
        assert_eq!(cfg.custody.name(), "pkcs11");
        assert_eq!(cfg.tsa.name(), "rfc3161_commercial");
        let s = cfg.summary();
        assert!(s.contains("il2_production_slot_01"));
        assert!(s.contains("IL2_HSM_USER_PIN")); // the var NAME only
        assert!(s.contains("timestamp.digicert.com"));
        assert!(s.contains("timeout_ms=2000"));
    }

    #[test]
    fn container_runtime_and_defaults() {
        let mut v = prod_pkcs11();
        v.insert(
            "IL2_CONTAINER_RUNTIME".to_string(),
            "docker".to_string(),
        );
        let cfg = SidecarConfig::from_map(&v, X86).unwrap();
        assert_eq!(cfg.container_runtime, ContainerRuntime::Docker);
        // Timeout and strict default when unset.
        let mut v2 = prod_pkcs11();
        v2.remove("IL2_TSA_TIMEOUT_MS");
        v2.remove("IL2_TSA_STRICT_VERIFICATION");
        let cfg2 = SidecarConfig::from_map(&v2, X86).unwrap();
        match cfg2.tsa {
            TsaMode::Rfc3161 {
                timeout_ms,
                strict_verification,
                ..
            } => {
                assert_eq!(timeout_ms, 2000);
                assert!(strict_verification);
            }
            _ => panic!("expected RFC 3161 mode"),
        }
    }

    #[test]
    fn custody_and_tsa_are_required_no_silent_default() {
        let mut v = prod_pkcs11();
        v.remove("IL2_CUSTODY_PROVIDER");
        assert_eq!(
            SidecarConfig::from_map(&v, X86),
            Err(ConfigError::MissingVar("IL2_CUSTODY_PROVIDER"))
        );
        let mut v2 = prod_pkcs11();
        v2.remove("IL2_TSA_MODE");
        assert_eq!(
            SidecarConfig::from_map(&v2, X86),
            Err(ConfigError::MissingVar("IL2_TSA_MODE"))
        );
    }

    #[test]
    fn unknown_provider_and_mode_are_errors() {
        let mut v = prod_pkcs11();
        v.insert("IL2_CUSTODY_PROVIDER".to_string(), "magic".to_string());
        assert!(matches!(
            SidecarConfig::from_map(&v, X86),
            Err(ConfigError::UnknownCustodyProvider(_))
        ));
        let mut v2 = prod_pkcs11();
        v2.insert("IL2_TSA_MODE".to_string(), "sundial".to_string());
        assert!(matches!(
            SidecarConfig::from_map(&v2, X86),
            Err(ConfigError::UnknownTsaMode(_))
        ));
    }

    #[test]
    fn per_provider_fields_are_validated() {
        // PKCS#11 needs an absolute .so path, a slot, and a PIN var.
        let mut v = prod_pkcs11();
        v.insert(
            "IL2_HSM_MODULE_PATH".to_string(),
            "libsofthsm2.so".to_string(),
        );
        assert!(matches!(
            SidecarConfig::from_map(&v, X86),
            Err(ConfigError::InvalidValue { var, .. })
                if var == "IL2_HSM_MODULE_PATH"
        ));
        let mut v2 = prod_pkcs11();
        v2.remove("IL2_HSM_SLOT_LABEL");
        assert_eq!(
            SidecarConfig::from_map(&v2, X86),
            Err(ConfigError::MissingVar("IL2_HSM_SLOT_LABEL"))
        );
        // KMS needs a real ARN shape.
        let mut v3 = vars(&[
            ("IL2_CUSTODY_PROVIDER", "aws_kms"),
            ("IL2_KMS_KEY_ARN", "not-an-arn"),
            ("IL2_TSA_MODE", "rfc3161_commercial"),
            ("IL2_TSA_PRIMARY_URI", "https://timestamp.digicert.com"),
        ]);
        assert!(matches!(
            SidecarConfig::from_map(&v3, X86),
            Err(ConfigError::InvalidValue { var, .. })
                if var == "IL2_KMS_KEY_ARN"
        ));
        v3.insert(
            "IL2_KMS_KEY_ARN".to_string(),
            "arn:aws:kms:us-east-1:123456789012:key/il2-governance-root".to_string(),
        );
        assert!(SidecarConfig::from_map(&v3, X86).is_ok());
        // TSA URIs must be http(s); timeout must be sane.
        let mut v4 = prod_pkcs11();
        v4.insert(
            "IL2_TSA_PRIMARY_URI".to_string(),
            "ftp://example.com".to_string(),
        );
        assert!(matches!(
            SidecarConfig::from_map(&v4, X86),
            Err(ConfigError::InvalidValue { var, .. })
                if var == "IL2_TSA_PRIMARY_URI"
        ));
        let mut v5 = prod_pkcs11();
        v5.insert("IL2_TSA_TIMEOUT_MS".to_string(), "0".to_string());
        assert!(matches!(
            SidecarConfig::from_map(&v5, X86),
            Err(ConfigError::InvalidValue { var, .. })
                if var == "IL2_TSA_TIMEOUT_MS"
        ));
    }

    #[test]
    fn dev_standins_allowed_off_production_targets() {
        // A non-server triple (dev machine) may run the stand-ins:
        // that is what local development is for.
        let cfg = SidecarConfig::from_map(&dev(), "x86_64-apple-darwin").unwrap();
        assert!(cfg.custody.is_dev_standin());
        assert!(cfg.tsa.is_dev_standin());
    }

    #[test]
    fn dev_standins_refused_on_x86_64_production_target() {
        // Custody first: the dev keystore alone trips the interlock.
        let mut v = dev();
        v.insert("IL2_TSA_MODE".to_string(), "rfc3161_commercial".to_string());
        v.insert(
            "IL2_TSA_PRIMARY_URI".to_string(),
            "https://timestamp.digicert.com".to_string(),
        );
        assert_eq!(
            SidecarConfig::from_map(&v, X86),
            Err(ConfigError::ProductionRequiresRealCustody)
        );
        // Real custody + local clock trips the time half.
        let mut v2 = prod_pkcs11();
        v2.insert(
            "IL2_TSA_MODE".to_string(),
            "local_system_clock_unverified".to_string(),
        );
        v2.remove("IL2_TSA_PRIMARY_URI");
        v2.remove("IL2_TSA_SECONDARY_URI");
        v2.remove("IL2_TSA_TIMEOUT_MS");
        v2.remove("IL2_TSA_STRICT_VERIFICATION");
        assert_eq!(
            SidecarConfig::from_map(&v2, X86),
            Err(ConfigError::ProductionRequiresRealTime)
        );
        // Both stand-ins together: custody is reported first.
        assert_eq!(
            SidecarConfig::from_map(&dev(), X86),
            Err(ConfigError::ProductionRequiresRealCustody)
        );
    }

    #[test]
    fn dev_standins_refused_on_aarch64_production_target() {
        // The skeleton names x86_64; aarch64 is enforced too because
        // it is the skeleton's other production deployment target.
        assert_eq!(
            SidecarConfig::from_map(&dev(), ARM),
            Err(ConfigError::ProductionRequiresRealCustody)
        );
    }

    #[test]
    fn declared_target_must_match_the_build_target() {
        // The target is a build fact: re-labelling it at runtime
        // cannot dodge the interlock.
        let mut v = dev();
        v.insert("IL2_TARGET_PLATFORM".to_string(), "x86_64-apple-darwin".to_string());
        assert_eq!(
            SidecarConfig::from_map(&v, X86),
            Err(ConfigError::TargetMismatch {
                declared: "x86_64-apple-darwin".to_string(),
                built_for: X86.to_string(),
            })
        );
        // Declaring the true target is fine.
        let mut v2 = dev();
        v2.insert("IL2_TARGET_PLATFORM".to_string(), X86.to_string());
        assert_eq!(
            SidecarConfig::from_map(&v2, X86),
            Err(ConfigError::ProductionRequiresRealCustody)
        );
    }

    #[test]
    fn local_clock_with_a_uri_is_contradictory_config() {
        let mut v = dev();
        v.insert(
            "IL2_TSA_PRIMARY_URI".to_string(),
            "https://timestamp.digicert.com".to_string(),
        );
        // Custody is dev, so fix custody first to isolate the TSA check.
        v.insert("IL2_CUSTODY_PROVIDER".to_string(), "aws_kms".to_string());
        v.insert(
            "IL2_KMS_KEY_ARN".to_string(),
            "arn:aws:kms:us-east-1:123456789012:key/il2-governance-root".to_string(),
        );
        assert!(matches!(
            SidecarConfig::from_map(&v, "x86_64-apple-darwin"),
            Err(ConfigError::InvalidValue { var, .. })
                if var == "IL2_TSA_PRIMARY_URI"
        ));
    }
}
