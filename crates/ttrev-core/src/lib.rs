//! `ttrev-core` — native signing, envelope crypto, device log framing, and TicketGuard.

pub mod build_spec;
pub mod cipher;
pub mod device;
pub mod engine;
pub mod envelope;
pub mod error;
pub mod guard;
pub mod headers;
pub mod log_crypto;
pub mod wire;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use build_spec::{BuildSpec, CustomTag, EnvelopeSchema, DEFAULT_BUILD_ID};
pub use cipher::{
    sm3::digest as sm3_digest,
    xor_hex::{deobfuscate_field, obfuscate_field},
};
pub use device::{DeviceProfile, TaskEntry};
pub use engine::{RequestSigner, SignParams, SignedEnvelope};
pub use envelope::{
    analyze_envelope, fold_checksum, mask_from_salt,
    nonce::{
        check_nonce_ticket, make_nonce_ticket, random_valid_nonce, DEFAULT_MID_MASK,
        DEFAULT_TAIL_MASK,
    },
    open_envelope, seal_envelope,
    tasks::{compute_task, extract_tasks, ExtractedTasks},
    EnvelopeReport, OpenedEnvelope,
};
pub use error::{CoreError, CoreResult};
pub use guard::{
    guard_keypair_from_hex, make_guard_header, new_guard_keypair, parse_guard_server_header,
    sign_guard_message, verify_guard_message, GuardKeypair, GuardTicket,
};
pub use headers::{compute_gorgon, compute_ladon, decode_ladon};
pub use log_crypto::{
    open_log, open_log_gzip, seal_log, seal_log_gzip, seal_log_gzip_with_seed, seal_log_with_seed,
};
pub use wire::{decode_wire_tags, DecodedTag, WireDecoder, WireEncoder, WireValue};
