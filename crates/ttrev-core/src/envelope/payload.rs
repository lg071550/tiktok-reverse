//! Build-spec driven protobuf payload encoder for X-Argus.

use serde::Serialize;

use crate::{
    build_spec::{BuildSpec, CustomTag},
    cipher::sm3,
    device::{parse_u64_opt, DeviceProfile},
    envelope::tasks::compute_task,
    error::CoreResult,
    wire::WireEncoder,
};

#[derive(Serialize)]
struct DeviceDescriptor<'a> {
    device_id: &'a str,
    install_id: &'a str,
    channel: &'a str,
    app_version: &'a str,
    os: &'static str,
    os_version: &'a str,
    device_type: &'a str,
    device_brand: &'a str,
    resolution: &'a str,
    dpi: u64,
    rom: &'a str,
    host_abi: &'a str,
}

fn serialize_device_descriptor(dev: &DeviceProfile, build: &BuildSpec) -> CoreResult<String> {
    if let Some(tok) = &dev.device_token {
        return Ok(tok.clone());
    }
    let desc = DeviceDescriptor {
        device_id: &dev.device_id,
        install_id: &dev.install_id,
        channel: &dev.channel,
        app_version: dev.effective_app_version(build),
        os: "Android",
        os_version: &dev.android_release,
        device_type: &dev.model,
        device_brand: &dev.brand,
        resolution: &dev.resolution,
        dpi: dev.dpi,
        rom: &dev.build_id,
        host_abi: &dev.abi,
    };
    Ok(serde_json::to_string(&desc)?)
}

pub fn encode_payload(
    build: &BuildSpec,
    dev: &DeviceProfile,
    query_blob: &str,
    body_stub: &[u8],
    timestamp: u64,
    nonce: u32,
) -> CoreResult<Vec<u8>> {
    let schema = &build.schema;
    let mut enc = WireEncoder::new();

    enc.put_varint(1, schema.magic << 1);
    enc.put_varint(2, schema.version);
    enc.put_varint(3, u64::from(nonce) << 1);
    enc.put_bytes(4, dev.effective_app_id(build).as_bytes());
    if schema.emit_device_id_tag && !dev.device_id.is_empty() {
        enc.put_bytes(5, dev.device_id.as_bytes());
    }
    enc.put_bytes(6, dev.effective_license_id(build).to_string().as_bytes());
    enc.put_bytes(7, dev.effective_app_version(build).as_bytes());
    enc.put_bytes(8, dev.effective_sdk_version(build).as_bytes());
    enc.put_varint(9, dev.effective_sdk_version_code(build) << 1);
    enc.put_bytes(10, &[0u8; 8]);
    enc.put_varint(12, timestamp << 1);
    enc.put_bytes(13, &sm3::digest(body_stub)[..6]);
    enc.put_bytes(14, &sm3::digest(query_blob.as_bytes())[..6]);

    let mut action = WireEncoder::new();
    action.put_varint(1, 6);
    action.put_varint(5, 2);
    action.put_varint(6, 112);
    action.put_varint(7, timestamp << 1);
    enc.put_message(15, action);

    enc.put_bytes(16, serialize_device_descriptor(dev, build)?.as_bytes());
    enc.put_varint(17, timestamp << 1);
    enc.put_bytes(20, b"none");
    enc.put_varint(21, 624);

    let [m0, m1, m2] = dev.effective_meta_flags(build);
    let mut hw = WireEncoder::new();
    hw.put_bytes(1, dev.model.as_bytes());
    hw.put_varint(2, m0);
    hw.put_bytes(3, dev.channel.as_bytes());
    hw.put_varint(4, m1);
    hw.put_varint(5, m2);
    enc.put_message(23, hw);

    enc.put_varint(25, dev.effective_seed_flag() << 1);
    if let Some(seed) = &dev.challenge_seed {
        enc.put_bytes(24, seed.as_bytes());
        let mut entry = WireEncoder::new();
        let ver = dev.effective_challenge_version();
        entry.put_varint(1, u64::from(ver) << 1);
        let digest = compute_task(ver, query_blob.as_bytes(), body_stub, nonce)?;
        entry.put_bytes(2, &digest);
        enc.put_message(26, entry);
        enc.put_varint(28, 10);
    }
    if let Some(tasks) = &dev.extra_tasks {
        for item in tasks {
            let mut entry = WireEncoder::new();
            entry.put_varint(1, u64::from(item.algorithm) << 1);
            entry.put_bytes(2, &hex::decode(&item.output_hex)?);
            enc.put_message(26, entry);
        }
    }

    enc.put_varint(29, 2);
    enc.put_varint(30, 8);
    enc.put_varint(
        31,
        u64::from(dev.env_salt ^ nonce ^ (timestamp as u32)) << 1,
    );
    if let Some(blob) = &dev.session_blob_hex {
        enc.put_bytes(32, &hex::decode(blob)?);
    }
    enc.put_varint(33, dev.latency_ms << 1);

    let sa = parse_u64_opt(&dev.salt_a)?
        .unwrap_or_else(|| (rand::random::<u64>() & 0x1fff_ffff_ffff_ffff) << 1);
    enc.put_varint(34, sa);

    let sb = parse_u64_opt(&dev.salt_b)?.unwrap_or_else(|| {
        let low = (rand::random::<u32>() & 0x7f0f_87ff) | 0x0080_0000;
        ((((timestamp / 60) & 0x3f) << 58) | (2u64 << 46) | u64::from(low)) << 1
    });
    enc.put_varint(35, sb);

    let sc = parse_u64_opt(&dev.salt_c)?.unwrap_or_else(|| {
        let hi = (rand::random::<u64>() & 0x7fff_ffff) << 32;
        let lo = u64::from(rand::random::<u32>());
        (hi | lo) << 1
    });
    enc.put_varint(36, sc);

    for custom in &schema.custom_tags {
        match custom {
            CustomTag::Varint { tag, value } => enc.put_varint(*tag, *value),
            CustomTag::BytesHex { tag, hex } => enc.put_bytes(*tag, &hex::decode(hex)?),
            CustomTag::Utf8 { tag, value } => enc.put_bytes(*tag, value.as_bytes()),
        }
    }

    Ok(enc.finish())
}
