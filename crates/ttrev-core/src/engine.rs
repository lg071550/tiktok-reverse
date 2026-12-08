//! High-level request signing engine producing X-Argus, X-Gorgon, X-Ladon, and stub headers.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    build_spec::BuildSpec,
    cipher::{md5_lower, md5_raw},
    device::DeviceProfile,
    envelope::{mask_from_salt, nonce::random_valid_nonce, payload::encode_payload, seal_envelope},
    error::{CoreError, CoreResult},
    headers::{compute_gorgon, compute_ladon},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SignParams {
    pub timestamp: Option<u64>,
    pub nonce: Option<u32>,
    pub salt: Option<[u8; 4]>,
    pub ladon_salt: Option<[u8; 4]>,
    pub prefix: Option<[u8; 9]>,
    pub suffix: Option<[u8; 13]>,
    pub mask: Option<[u8; 4]>,
    pub check_url_device: bool,
}

impl Default for SignParams {
    fn default() -> Self {
        Self {
            timestamp: None,
            nonce: None,
            salt: None,
            ladon_salt: None,
            prefix: None,
            suffix: None,
            mask: None,
            check_url_device: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedEnvelope {
    pub headers: BTreeMap<String, String>,
    pub method: String,
    pub url: String,
    pub body_b64: String,
    pub build_id: String,
}

#[derive(Clone, Debug)]
pub struct RequestSigner {
    build: BuildSpec,
    device: DeviceProfile,
}

impl RequestSigner {
    pub fn new(device: DeviceProfile, build: BuildSpec) -> CoreResult<Self> {
        device.validate()?;
        Ok(Self { build, device })
    }

    pub fn from_build_id(device: DeviceProfile, build_id: &str) -> CoreResult<Self> {
        Self::new(device, BuildSpec::builtin(build_id)?)
    }

    pub fn build_spec(&self) -> &BuildSpec {
        &self.build
    }

    pub fn device(&self) -> &DeviceProfile {
        &self.device
    }

    pub fn replace_device(&mut self, device: DeviceProfile) -> CoreResult<()> {
        device.validate()?;
        self.device = device;
        Ok(())
    }

    pub fn sign(
        &self,
        url: &str,
        method: &str,
        extra_headers: &BTreeMap<String, String>,
        body: &[u8],
        params: &SignParams,
    ) -> CoreResult<SignedEnvelope> {
        let parsed = Url::parse(url)?;
        if params.check_url_device {
            self.verify_url_device(&parsed)?;
        }

        let query = parsed.query().unwrap_or("");
        let common_hdr = extra_headers
            .iter()
            .find_map(|(k, v)| {
                k.eq_ignore_ascii_case("x-common-params-v2")
                    .then_some(v.as_str())
            })
            .unwrap_or("");
        let merged_query = format!("{query}{common_hdr}");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ts = params.timestamp.unwrap_or(now.as_secs());
        let ticket_ms = params
            .timestamp
            .map_or_else(|| now.as_millis(), |s| u128::from(s) * 1000);

        let nonce = params.nonce.unwrap_or_else(|| {
            random_valid_nonce(
                self.build.schema.nonce_mid_mask,
                self.build.schema.nonce_tail_mask,
            )
        });
        let salt = params.salt.unwrap_or_else(rand::random::<[u8; 4]>);
        let mask = params.mask.unwrap_or_else(|| mask_from_salt(&salt));
        let prefix = params.prefix.unwrap_or(self.build.envelope_prefix);
        let suffix = params.suffix.unwrap_or(self.build.envelope_suffix);
        let ladon_salt = params.ladon_salt.unwrap_or_else(rand::random::<[u8; 4]>);

        let body_stub = md5_raw(body);
        let payload = encode_payload(
            &self.build,
            &self.device,
            &merged_query,
            &body_stub,
            ts,
            nonce,
        )?;
        let argus = seal_envelope(&self.build, &payload, &prefix, &mask, &salt, &suffix)?;
        let gorgon = compute_gorgon(&self.build, query, ts, Some(&body_stub));
        let aid = self
            .device
            .effective_app_id(&self.build)
            .parse::<u64>()
            .map_err(|e| CoreError::InvalidInput(format!("app_id must be numeric: {e}")))?;
        let ladon = compute_ladon(
            ts,
            self.device.effective_license_id(&self.build),
            aid,
            ladon_salt,
        );
        let stub_upper = md5_lower(body).to_uppercase();

        let headers = BTreeMap::from([
            ("X-Argus".into(), argus),
            ("X-Gorgon".into(), gorgon),
            ("X-Khronos".into(), ts.to_string()),
            ("X-Ss-Req-Ticket".into(), ticket_ms.to_string()),
            ("X-Ladon".into(), ladon),
            ("X-Ss-Stub".into(), stub_upper),
        ]);

        Ok(SignedEnvelope {
            headers,
            method: method.to_uppercase(),
            url: url.to_string(),
            body_b64: if body.is_empty() {
                String::new()
            } else {
                general_purpose::STANDARD.encode(body)
            },
            build_id: self.build.id.clone(),
        })
    }

    fn verify_url_device(&self, parsed: &Url) -> CoreResult<()> {
        for (k, v) in parsed.query_pairs() {
            if k == "device_id"
                && !self.device.device_id.is_empty()
                && !v.is_empty()
                && v != self.device.device_id
            {
                return Err(CoreError::DeviceMismatch(format!(
                    "URL device_id={v} != profile device_id={}",
                    self.device.device_id
                )));
            }
            if k == "iid"
                && !self.device.install_id.is_empty()
                && !v.is_empty()
                && v != self.device.install_id
            {
                return Err(CoreError::DeviceMismatch(format!(
                    "URL iid={v} != profile install_id={}",
                    self.device.install_id
                )));
            }
        }
        Ok(())
    }
}
