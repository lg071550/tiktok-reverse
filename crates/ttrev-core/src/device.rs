//! Android device identity and hardware descriptor used during request signing.

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};

use crate::{
    build_spec::BuildSpec,
    error::{CoreError, CoreResult},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEntry {
    pub algorithm: u32,
    pub output_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceProfile {
    pub device_id: String,
    pub install_id: String,
    pub app_id: Option<String>,
    pub license_id: Option<u64>,
    pub sdk_version: Option<String>,
    pub sdk_version_code: Option<u64>,
    pub app_version: Option<String>,
    pub version_code: Option<String>,
    pub model: String,
    pub codename: String,
    pub brand: String,
    pub manufacturer: String,
    pub build_id: String,
    pub android_release: String,
    pub security_patch: String,
    pub build_fingerprint: String,
    pub channel: String,
    pub resolution: String,
    pub dpi: u64,
    pub abi: String,
    pub allow_unregistered: bool,
    pub device_token: Option<String>,
    pub challenge_seed: Option<String>,
    pub challenge_version: Option<u32>,
    pub seed_flag: Option<u64>,
    pub session_blob_hex: Option<String>,
    pub latency_ms: u64,
    pub env_salt: u32,
    pub meta_flags: Option<[u64; 3]>,
    pub extra_tasks: Option<Vec<TaskEntry>>,
    pub salt_a: Option<String>,
    pub salt_b: Option<String>,
    pub salt_c: Option<String>,
}

impl Default for DeviceProfile {
    fn default() -> Self {
        Self {
            device_id: String::new(),
            install_id: String::new(),
            app_id: None,
            license_id: None,
            sdk_version: None,
            sdk_version_code: None,
            app_version: None,
            version_code: None,
            model: "Pixel 8".into(),
            codename: "shiba".into(),
            brand: "google".into(),
            manufacturer: "google".into(),
            build_id: "AP2A.240805.005".into(),
            android_release: "14".into(),
            security_patch: "2024-08-05".into(),
            build_fingerprint: "google/shiba/shiba:14/AP2A.240805.005/12025142:user/release-keys"
                .into(),
            channel: "googleplay".into(),
            resolution: "1080x2400".into(),
            dpi: 420,
            abi: "arm64-v8a".into(),
            allow_unregistered: false,
            device_token: None,
            challenge_seed: None,
            challenge_version: None,
            seed_flag: None,
            session_blob_hex: None,
            latency_ms: 2,
            env_salt: 0x4002_0341,
            meta_flags: None,
            extra_tasks: None,
            salt_a: None,
            salt_b: None,
            salt_c: None,
        }
    }
}

impl DeviceProfile {
    pub fn validate(&self) -> CoreResult<()> {
        if !self.allow_unregistered && (self.device_id.is_empty() || self.install_id.is_empty()) {
            return Err(CoreError::InvalidInput(
                "device_id and install_id are required unless allow_unregistered is true".into(),
            ));
        }
        if let Some(seed) = &self.challenge_seed {
            general_purpose::STANDARD.decode(seed)?;
            let ver = self.effective_challenge_version();
            if !(1..=6).contains(&ver) {
                return Err(CoreError::UnsupportedTaskVersion(ver));
            }
        }
        if let Some(blob) = &self.session_blob_hex {
            hex::decode(blob)?;
        }
        if let Some(tasks) = &self.extra_tasks {
            for item in tasks {
                hex::decode(&item.output_hex)?;
            }
        }
        let _ = parse_u64_opt(&self.salt_a)?;
        let _ = parse_u64_opt(&self.salt_b)?;
        let _ = parse_u64_opt(&self.salt_c)?;
        Ok(())
    }

    pub fn effective_app_id<'a>(&'a self, build: &'a BuildSpec) -> &'a str {
        self.app_id.as_deref().unwrap_or(&build.app_id)
    }

    pub fn effective_license_id(&self, build: &BuildSpec) -> u64 {
        self.license_id.unwrap_or(build.license_id)
    }

    pub fn effective_app_version<'a>(&'a self, build: &'a BuildSpec) -> &'a str {
        self.app_version.as_deref().unwrap_or(&build.app_version)
    }

    pub fn effective_sdk_version<'a>(&'a self, build: &'a BuildSpec) -> &'a str {
        self.sdk_version.as_deref().unwrap_or(&build.sdk_version)
    }

    pub fn effective_sdk_version_code(&self, build: &BuildSpec) -> u64 {
        self.sdk_version_code.unwrap_or(build.sdk_version_code)
    }

    pub fn effective_meta_flags(&self, build: &BuildSpec) -> [u64; 3] {
        self.meta_flags.unwrap_or(build.schema.device_meta_defaults)
    }

    pub fn effective_challenge_version(&self) -> u32 {
        self.challenge_version.unwrap_or(6)
    }

    pub fn effective_seed_flag(&self) -> u64 {
        self.seed_flag
            .unwrap_or(if self.challenge_seed.is_some() { 3 } else { 1 })
    }
}

pub fn parse_u64_opt(val: &Option<String>) -> CoreResult<Option<u64>> {
    match val {
        None => Ok(None),
        Some(raw) => {
            let s = raw.trim();
            let parsed = match s.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16),
                None => s.parse::<u64>(),
            };
            parsed
                .map(Some)
                .map_err(|e| CoreError::InvalidInput(format!("invalid integer {s:?}: {e}")))
        }
    }
}
