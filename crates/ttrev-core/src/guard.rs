//! P-256 ECDSA TicketGuard keypair, server ticket parser, and client proof generator.

use base64::{engine::general_purpose, Engine as _};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    DerSignature, SigningKey, VerifyingKey,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardKeypair {
    pub private_hex: String,
    pub public_b64: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardTicket {
    pub ticket: String,
    pub ts_sign: String,
}

fn export_keypair(sk: &SigningKey) -> GuardKeypair {
    let pt = sk.verifying_key().to_encoded_point(false);
    GuardKeypair {
        private_hex: hex::encode(sk.to_bytes()),
        public_b64: general_purpose::STANDARD.encode(pt.as_bytes()),
    }
}

fn parse_signing_key(private_hex: &str) -> CoreResult<SigningKey> {
    let raw = hex::decode(private_hex)?;
    let arr: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
        CoreError::InvalidInput(format!("P-256 key must be 32 bytes, got {}", v.len()))
    })?;
    SigningKey::from_bytes((&arr).into())
        .map_err(|e| CoreError::Cipher(format!("invalid P-256 key: {e}")))
}

pub fn new_guard_keypair() -> GuardKeypair {
    export_keypair(&SigningKey::random(&mut OsRng))
}

pub fn guard_keypair_from_hex(private_hex: &str) -> CoreResult<GuardKeypair> {
    Ok(export_keypair(&parse_signing_key(private_hex)?))
}

pub fn sign_guard_message(private_hex: &str, message: &[u8]) -> CoreResult<String> {
    let sig: DerSignature = parse_signing_key(private_hex)?.sign(message);
    Ok(general_purpose::STANDARD.encode(sig.as_bytes()))
}

pub fn verify_guard_message(public_b64: &str, message: &[u8], sig_b64: &str) -> CoreResult<bool> {
    let pub_raw = general_purpose::STANDARD.decode(public_b64)?;
    let vk = VerifyingKey::from_sec1_bytes(&pub_raw)
        .map_err(|e| CoreError::Cipher(format!("invalid P-256 public key: {e}")))?;
    let sig_raw = general_purpose::STANDARD.decode(sig_b64)?;
    let sig = DerSignature::from_bytes(&sig_raw)
        .map_err(|e| CoreError::Cipher(format!("invalid DER signature: {e}")))?;
    Ok(vk.verify(message, &sig).is_ok())
}

pub fn make_guard_header(
    private_hex: &str,
    ticket: &str,
    ts_sign: &str,
    path: &str,
    timestamp: u64,
) -> CoreResult<String> {
    let msg = format!("ticket={ticket}&path={path}&timestamp={timestamp}");
    let req_sign = sign_guard_message(private_hex, msg.as_bytes())?;
    let obj = serde_json::json!({
        "req_content": "ticket,path,timestamp",
        "timestamp": timestamp,
        "ts_sign": ts_sign,
        "req_sign": req_sign,
    });
    Ok(general_purpose::STANDARD.encode(serde_json::to_vec(&obj)?))
}

pub fn parse_guard_server_header(header_b64: &str) -> CoreResult<Option<GuardTicket>> {
    let raw = general_purpose::STANDARD.decode(header_b64)?;
    let doc: serde_json::Value = serde_json::from_slice(&raw)?;
    let Some(first) = doc
        .get("tickets")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
    else {
        return Ok(None);
    };
    let Some(ticket) = first
        .get("ticket")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let raw_ts = first.get("ts_sign").and_then(|v| v.as_str()).unwrap_or("");
    let ts_sign = if raw_ts.starts_with('{') {
        serde_json::from_str::<serde_json::Value>(raw_ts)
            .ok()
            .and_then(|obj| {
                obj.get("ts_sign_ree")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| raw_ts.to_string())
    } else {
        raw_ts.to_string()
    };
    Ok(Some(GuardTicket {
        ticket: ticket.to_string(),
        ts_sign,
    }))
}
