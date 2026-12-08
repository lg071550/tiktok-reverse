//! PyO3 native extension `ttrev._native` wrapping `ttrev-core`.

use std::collections::BTreeMap;

use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use ttrev_core::{
    analyze_envelope, check_nonce_ticket, cipher::md5_raw, compute_gorgon, compute_ladon,
    compute_task, decode_ladon, deobfuscate_field, extract_tasks, guard_keypair_from_hex,
    make_guard_header, make_nonce_ticket, mask_from_salt, new_guard_keypair, obfuscate_field,
    open_envelope, open_log, open_log_gzip, parse_guard_server_header, seal_envelope, seal_log,
    seal_log_gzip, seal_log_gzip_with_seed, seal_log_with_seed, sign_guard_message, sm3_digest,
    verify_guard_message, BuildSpec, CoreError, DeviceProfile, RequestSigner, SignParams,
    DEFAULT_BUILD_ID, DEFAULT_MID_MASK, DEFAULT_TAIL_MASK, VERSION,
};

create_exception!(_native, CipherError, PyException);
create_exception!(_native, BadPaddingError, CipherError);
create_exception!(_native, DeviceMismatchError, PyValueError);

fn map_err(err: CoreError) -> PyErr {
    match err {
        CoreError::BadPadding => BadPaddingError::new_err(err.to_string()),
        CoreError::Cipher(_) => CipherError::new_err(err.to_string()),
        CoreError::DeviceMismatch(_) => DeviceMismatchError::new_err(err.to_string()),
        other => PyValueError::new_err(other.to_string()),
    }
}

fn parse_fixed_hex<const N: usize>(label: &str, opt: Option<&str>) -> PyResult<Option<[u8; N]>> {
    match opt {
        None => Ok(None),
        Some(text) => {
            let raw = hex::decode(text)
                .map_err(|e| PyValueError::new_err(format!("{label} invalid hex: {e}")))?;
            let arr: [u8; N] = raw.try_into().map_err(|v: Vec<u8>| {
                PyValueError::new_err(format!("{label} must be {N} bytes, got {}", v.len()))
            })?;
            Ok(Some(arr))
        }
    }
}

#[pyclass(name = "SignerEngine")]
struct PySignerEngine {
    inner: RequestSigner,
}

#[pymethods]
impl PySignerEngine {
    #[new]
    #[pyo3(signature = (device_json, build=None))]
    fn new(device_json: &str, build: Option<&str>) -> PyResult<Self> {
        let device: DeviceProfile = serde_json::from_str(device_json)
            .map_err(|e| PyValueError::new_err(format!("invalid device JSON: {e}")))?;
        let spec = BuildSpec::resolve(build).map_err(map_err)?;
        let inner = RequestSigner::new(device, spec).map_err(map_err)?;
        Ok(Self { inner })
    }

    #[getter]
    fn build_id(&self) -> String {
        self.inner.build_spec().id.clone()
    }

    fn set_device(&mut self, device_json: &str) -> PyResult<()> {
        let device: DeviceProfile = serde_json::from_str(device_json)
            .map_err(|e| PyValueError::new_err(format!("invalid device JSON: {e}")))?;
        self.inner.replace_device(device).map_err(map_err)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        url,
        method="GET",
        headers=None,
        body=None,
        timestamp=None,
        nonce=None,
        salt_hex=None,
        ladon_salt_hex=None,
        prefix_hex=None,
        suffix_hex=None,
        mask_hex=None,
        check_url_device=true,
    ))]
    fn sign_json(
        &self,
        url: &str,
        method: &str,
        headers: Option<BTreeMap<String, String>>,
        body: Option<&[u8]>,
        timestamp: Option<u64>,
        nonce: Option<u32>,
        salt_hex: Option<&str>,
        ladon_salt_hex: Option<&str>,
        prefix_hex: Option<&str>,
        suffix_hex: Option<&str>,
        mask_hex: Option<&str>,
        check_url_device: bool,
    ) -> PyResult<String> {
        let params = SignParams {
            timestamp,
            nonce,
            salt: parse_fixed_hex("salt_hex", salt_hex)?,
            ladon_salt: parse_fixed_hex("ladon_salt_hex", ladon_salt_hex)?,
            prefix: parse_fixed_hex("prefix_hex", prefix_hex)?,
            suffix: parse_fixed_hex("suffix_hex", suffix_hex)?,
            mask: parse_fixed_hex("mask_hex", mask_hex)?,
            check_url_device,
        };
        let hdrs = headers.unwrap_or_default();
        let out = self
            .inner
            .sign(url, method, &hdrs, body.unwrap_or(b""), &params)
            .map_err(map_err)?;
        serde_json::to_string(&out)
            .map_err(|e| PyValueError::new_err(format!("serialize error: {e}")))
    }
}

#[pyfunction]
fn list_builds_json() -> PyResult<String> {
    let list: Vec<_> = BuildSpec::builtin_ids()
        .iter()
        .map(|id| BuildSpec::builtin(id).expect("builtin").metadata_json())
        .collect();
    serde_json::to_string(&list).map_err(|e| PyValueError::new_err(format!("serialize error: {e}")))
}

#[pyfunction]
#[pyo3(signature = (build=None))]
fn get_build_json(build: Option<&str>) -> PyResult<String> {
    let spec = BuildSpec::resolve(build).map_err(map_err)?;
    serde_json::to_string(&spec.metadata_json())
        .map_err(|e| PyValueError::new_err(format!("serialize error: {e}")))
}

#[pyfunction]
fn sm3_bytes<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &sm3_digest(data))
}

#[pyfunction]
#[pyo3(signature = (query, timestamp, stub=None, build=None))]
fn make_gorgon(
    query: &str,
    timestamp: u64,
    stub: Option<&[u8]>,
    build: Option<&str>,
) -> PyResult<String> {
    let spec = BuildSpec::resolve(build).map_err(map_err)?;
    Ok(compute_gorgon(&spec, query, timestamp, stub))
}

#[pyfunction]
fn make_ladon(timestamp: u64, license_id: u64, app_id: u64, salt: &[u8]) -> PyResult<String> {
    let arr: [u8; 4] = salt
        .try_into()
        .map_err(|_| PyValueError::new_err("salt must be 4 bytes"))?;
    Ok(compute_ladon(timestamp, license_id, app_id, arr))
}

#[pyfunction]
fn open_ladon<'py>(py: Python<'py>, token_b64: &str, app_id: u64) -> PyResult<Bound<'py, PyBytes>> {
    let plain = decode_ladon(token_b64, app_id).map_err(map_err)?;
    Ok(PyBytes::new(py, &plain))
}

#[pyfunction]
fn task_digest<'py>(
    py: Python<'py>,
    version: u32,
    query: &[u8],
    stub: &[u8],
    nonce: u32,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = compute_task(version, query, stub, nonce).map_err(map_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (payload, build=None, prefix=None, mask=None, salt=None, suffix=None))]
fn seal_argus(
    payload: &[u8],
    build: Option<&str>,
    prefix: Option<&[u8]>,
    mask: Option<&[u8]>,
    salt: Option<&[u8]>,
    suffix: Option<&[u8]>,
) -> PyResult<String> {
    let spec = BuildSpec::resolve(build).map_err(map_err)?;
    let s: [u8; 4] = match salt {
        Some(b) => b
            .try_into()
            .map_err(|_| PyValueError::new_err("salt must be 4 bytes"))?,
        None => rand::random::<[u8; 4]>(),
    };
    let m: [u8; 4] = match mask {
        Some(b) => b
            .try_into()
            .map_err(|_| PyValueError::new_err("mask must be 4 bytes"))?,
        None => mask_from_salt(&s),
    };
    let p: [u8; 9] = match prefix {
        Some(b) => b
            .try_into()
            .map_err(|_| PyValueError::new_err("prefix must be 9 bytes"))?,
        None => spec.envelope_prefix,
    };
    let sf: [u8; 13] = match suffix {
        Some(b) => b
            .try_into()
            .map_err(|_| PyValueError::new_err("suffix must be 13 bytes"))?,
        None => spec.envelope_suffix,
    };
    seal_envelope(&spec, payload, &p, &m, &s, &sf).map_err(map_err)
}

#[pyfunction]
#[pyo3(signature = (token_b64, build=None))]
fn open_argus<'py>(
    py: Python<'py>,
    token_b64: &str,
    build: Option<&str>,
) -> PyResult<Bound<'py, PyBytes>> {
    let spec = BuildSpec::resolve(build).map_err(map_err)?;
    let opened = open_envelope(&spec, token_b64).map_err(map_err)?;
    Ok(PyBytes::new(py, &opened.payload))
}

#[pyfunction]
#[pyo3(signature = (token_b64, build=None))]
fn analyze_argus_json(token_b64: &str, build: Option<&str>) -> PyResult<String> {
    let spec = BuildSpec::resolve(build).map_err(map_err)?;
    let rep = analyze_envelope(&spec, token_b64).map_err(map_err)?;
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(format!("serialize error: {e}")))
}

#[pyfunction]
#[pyo3(signature = (token_b64, url, body=None, build=None))]
fn extract_tasks_json(
    token_b64: &str,
    url: &str,
    body: Option<&[u8]>,
    build: Option<&str>,
) -> PyResult<String> {
    let spec = BuildSpec::resolve(build).map_err(map_err)?;
    let parsed = url::Url::parse(url).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let query = parsed.query().unwrap_or("");
    let res =
        extract_tasks(&spec, token_b64, query, &md5_raw(body.unwrap_or(b""))).map_err(map_err)?;
    serde_json::to_string(&res).map_err(|e| PyValueError::new_err(format!("serialize error: {e}")))
}

#[pyfunction]
#[pyo3(signature = (ticket, mid_mask=DEFAULT_MID_MASK, tail_mask=DEFAULT_TAIL_MASK))]
fn verify_nonce(ticket: u32, mid_mask: u8, tail_mask: u8) -> bool {
    check_nonce_ticket(ticket, mid_mask, tail_mask)
}

#[pyfunction]
#[pyo3(signature = (lead=None, delta=None, tail_bit=0, mid_mask=DEFAULT_MID_MASK, tail_mask=DEFAULT_TAIL_MASK))]
fn generate_nonce(
    lead: Option<u8>,
    delta: Option<u8>,
    tail_bit: u8,
    mid_mask: u8,
    tail_mask: u8,
) -> PyResult<u32> {
    make_nonce_ticket(lead, delta, tail_bit, mid_mask, tail_mask).map_err(map_err)
}

#[pyfunction]
#[pyo3(signature = (data, seed=None))]
fn encrypt_log<'py>(
    py: Python<'py>,
    data: &[u8],
    seed: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = match seed {
        Some(s) => {
            let arr: [u8; 32] = s
                .try_into()
                .map_err(|_| PyValueError::new_err("seed must be 32 bytes"))?;
            seal_log_with_seed(data, &arr)
        }
        None => seal_log(data),
    }
    .map_err(map_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
fn decrypt_log<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let out = open_log(data).map_err(map_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (data, seed=None))]
fn encrypt_log_gzip<'py>(
    py: Python<'py>,
    data: &[u8],
    seed: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = match seed {
        Some(s) => {
            let arr: [u8; 32] = s
                .try_into()
                .map_err(|_| PyValueError::new_err("seed must be 32 bytes"))?;
            seal_log_gzip_with_seed(data, &arr)
        }
        None => seal_log_gzip(data),
    }
    .map_err(map_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
fn decrypt_log_gzip<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let out = open_log_gzip(data).map_err(map_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
fn xor_encode(value: &str) -> String {
    obfuscate_field(value)
}

#[pyfunction]
fn xor_decode(encoded: &str) -> PyResult<String> {
    deobfuscate_field(encoded).map_err(map_err)
}

#[pyfunction]
#[pyo3(signature = (private_hex=None))]
fn guard_keygen(private_hex: Option<&str>) -> PyResult<(String, String)> {
    let kp = match private_hex {
        Some(h) => guard_keypair_from_hex(h).map_err(map_err)?,
        None => new_guard_keypair(),
    };
    Ok((kp.private_hex, kp.public_b64))
}

#[pyfunction]
fn guard_sign(private_hex: &str, message: &[u8]) -> PyResult<String> {
    sign_guard_message(private_hex, message).map_err(map_err)
}

#[pyfunction]
fn guard_verify(public_b64: &str, message: &[u8], sig_b64: &str) -> PyResult<bool> {
    verify_guard_message(public_b64, message, sig_b64).map_err(map_err)
}

#[pyfunction]
fn guard_client_header(
    private_hex: &str,
    ticket: &str,
    ts_sign: &str,
    path: &str,
    timestamp: u64,
) -> PyResult<String> {
    make_guard_header(private_hex, ticket, ts_sign, path, timestamp).map_err(map_err)
}

#[pyfunction]
fn guard_parse_server(header_b64: &str) -> PyResult<Option<(String, String)>> {
    let parsed = parse_guard_server_header(header_b64).map_err(map_err)?;
    Ok(parsed.map(|t| (t.ticket, t.ts_sign)))
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("VERSION", VERSION)?;
    m.add("DEFAULT_BUILD_ID", DEFAULT_BUILD_ID)?;
    m.add("CipherError", m.py().get_type::<CipherError>())?;
    m.add("BadPaddingError", m.py().get_type::<BadPaddingError>())?;
    m.add(
        "DeviceMismatchError",
        m.py().get_type::<DeviceMismatchError>(),
    )?;

    m.add_class::<PySignerEngine>()?;
    m.add_function(wrap_pyfunction!(list_builds_json, m)?)?;
    m.add_function(wrap_pyfunction!(get_build_json, m)?)?;
    m.add_function(wrap_pyfunction!(sm3_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(make_gorgon, m)?)?;
    m.add_function(wrap_pyfunction!(make_ladon, m)?)?;
    m.add_function(wrap_pyfunction!(open_ladon, m)?)?;
    m.add_function(wrap_pyfunction!(task_digest, m)?)?;
    m.add_function(wrap_pyfunction!(seal_argus, m)?)?;
    m.add_function(wrap_pyfunction!(open_argus, m)?)?;
    m.add_function(wrap_pyfunction!(analyze_argus_json, m)?)?;
    m.add_function(wrap_pyfunction!(extract_tasks_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_nonce, m)?)?;
    m.add_function(wrap_pyfunction!(generate_nonce, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_log, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_log, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_log_gzip, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_log_gzip, m)?)?;
    m.add_function(wrap_pyfunction!(xor_encode, m)?)?;
    m.add_function(wrap_pyfunction!(xor_decode, m)?)?;
    m.add_function(wrap_pyfunction!(guard_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(guard_sign, m)?)?;
    m.add_function(wrap_pyfunction!(guard_verify, m)?)?;
    m.add_function(wrap_pyfunction!(guard_client_header, m)?)?;
    m.add_function(wrap_pyfunction!(guard_parse_server, m)?)?;
    Ok(())
}
