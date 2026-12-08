//! Declarative build specifications (`builds/*.toml` or external TOML/JSON).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

pub const DEFAULT_BUILD_ID: &str = "android-48.1.3";

const BUILTIN_48_1_3: &str = include_str!("../../../builds/android-48.1.3.toml");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CustomTag {
    Varint { tag: u32, value: u64 },
    BytesHex { tag: u32, hex: String },
    Utf8 { tag: u32, value: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeSchema {
    pub magic: u64,
    pub version: u64,
    pub emit_device_id_tag: bool,
    #[serde(default = "default_mid_mask")]
    pub nonce_mid_mask: u8,
    #[serde(default = "default_tail_mask")]
    pub nonce_tail_mask: u8,
    pub device_meta_defaults: [u64; 3],
    #[serde(default)]
    pub custom_tags: Vec<CustomTag>,
}

fn default_mid_mask() -> u8 {
    0x6E
}

fn default_tail_mask() -> u8 {
    0x84
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BuildConfigFile {
    id: String,
    app_id: String,
    package: String,
    app_version: String,
    version_code: String,
    sdk_version: String,
    sdk_version_code: u64,
    license_id: u64,
    ttnet_version: String,
    quic_version: String,
    sign_key_hex: String,
    aes_key_hex: String,
    aes_iv_hex: String,
    envelope_prefix_hex: String,
    envelope_suffix_hex: String,
    gorgon_prefix_hex: String,
    gorgon_mask_hex: String,
    schema: EnvelopeSchema,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildSpec {
    pub id: String,
    pub app_id: String,
    pub package: String,
    pub app_version: String,
    pub version_code: String,
    pub sdk_version: String,
    pub sdk_version_code: u64,
    pub license_id: u64,
    pub ttnet_version: String,
    pub quic_version: String,
    pub sign_key: [u8; 32],
    pub aes_key: [u8; 16],
    pub aes_iv: [u8; 16],
    pub envelope_prefix: [u8; 9],
    pub envelope_suffix: [u8; 13],
    pub gorgon_prefix: [u8; 6],
    pub gorgon_mask: [u8; 20],
    pub schema: EnvelopeSchema,
}

fn parse_fixed_hex<const N: usize>(field: &str, raw: &str) -> CoreResult<[u8; N]> {
    let bytes = hex::decode(raw).map_err(|e| CoreError::BuildParse(format!("{field}: {e}")))?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        CoreError::BuildParse(format!("{field}: expected {N} bytes, got {}", v.len()))
    })
}

impl BuildSpec {
    fn compile(cfg: BuildConfigFile) -> CoreResult<Self> {
        for tag in &cfg.schema.custom_tags {
            if let CustomTag::BytesHex { tag: num, hex } = tag {
                hex::decode(hex)
                    .map_err(|e| CoreError::BuildParse(format!("custom tag {num}: {e}")))?;
            }
        }
        Ok(Self {
            id: cfg.id,
            app_id: cfg.app_id,
            package: cfg.package,
            app_version: cfg.app_version,
            version_code: cfg.version_code,
            sdk_version: cfg.sdk_version,
            sdk_version_code: cfg.sdk_version_code,
            license_id: cfg.license_id,
            ttnet_version: cfg.ttnet_version,
            quic_version: cfg.quic_version,
            sign_key: parse_fixed_hex("sign_key_hex", &cfg.sign_key_hex)?,
            aes_key: parse_fixed_hex("aes_key_hex", &cfg.aes_key_hex)?,
            aes_iv: parse_fixed_hex("aes_iv_hex", &cfg.aes_iv_hex)?,
            envelope_prefix: parse_fixed_hex("envelope_prefix_hex", &cfg.envelope_prefix_hex)?,
            envelope_suffix: parse_fixed_hex("envelope_suffix_hex", &cfg.envelope_suffix_hex)?,
            gorgon_prefix: parse_fixed_hex("gorgon_prefix_hex", &cfg.gorgon_prefix_hex)?,
            gorgon_mask: parse_fixed_hex("gorgon_mask_hex", &cfg.gorgon_mask_hex)?,
            schema: cfg.schema,
        })
    }

    pub fn from_toml(src: &str) -> CoreResult<Self> {
        let cfg: BuildConfigFile =
            toml::from_str(src).map_err(|e| CoreError::BuildParse(e.to_string()))?;
        Self::compile(cfg)
    }

    pub fn from_json(src: &str) -> CoreResult<Self> {
        let cfg: BuildConfigFile =
            serde_json::from_str(src).map_err(|e| CoreError::BuildParse(e.to_string()))?;
        Self::compile(cfg)
    }

    pub fn from_path(path: &Path) -> CoreResult<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| CoreError::BuildParse(format!("read {}: {e}", path.display())))?;
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            Self::from_json(&content)
        } else {
            Self::from_toml(&content)
        }
    }

    pub fn builtin(id: &str) -> CoreResult<Self> {
        match id {
            "android-48.1.3" | "48.1.3" | "latest" => Self::from_toml(BUILTIN_48_1_3),
            other => Err(CoreError::UnknownBuild(other.to_string())),
        }
    }

    pub fn resolve(spec: Option<&str>) -> CoreResult<Self> {
        let target = spec.unwrap_or(DEFAULT_BUILD_ID);
        let path = Path::new(target);
        if path.is_file() {
            Self::from_path(path)
        } else {
            Self::builtin(target)
        }
    }

    pub fn builtin_ids() -> &'static [&'static str] {
        &[DEFAULT_BUILD_ID]
    }

    pub fn metadata_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "app_id": self.app_id,
            "package": self.package,
            "app_version": self.app_version,
            "version_code": self.version_code,
            "sdk_version": self.sdk_version,
            "sdk_version_code": self.sdk_version_code,
            "license_id": self.license_id,
            "ttnet_version": self.ttnet_version,
            "quic_version": self.quic_version,
            "envelope_prefix_hex": hex::encode(self.envelope_prefix),
            "envelope_suffix_hex": hex::encode(self.envelope_suffix),
        })
    }
}

impl Default for BuildSpec {
    fn default() -> Self {
        Self::builtin(DEFAULT_BUILD_ID).expect("builtin build spec must parse")
    }
}
