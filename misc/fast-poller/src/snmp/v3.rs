//! Pure-Rust SNMPv3 USM (RFC 3412 / RFC 3414 / RFC 3826 / RFC 7860) engine:
//! - Engine discovery & boots/time caching per device (eliminates 1 MiB key derivation per poll)
//! - HMAC authentication: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 (constant-time verify)
//! - Privacy encryption: CBC-DES, CFB128-AES-128/192/256 (Blumenthal & Reeder/Cisco `-C`)

use crate::models::{SnmpV3AuthAlgo, SnmpV3AuthLevel, SnmpV3Credentials, SnmpV3PrivAlgo};
use crate::snmp::ber::{
    decode_pdu, decode_signed_int, encode_integer, encode_pdu, wrap_tlv, BerError, Cursor, SnmpPdu,
    PDU_GET_REQUEST, PDU_REPORT, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE,
};
use aes::{Aes128, Aes192, Aes256};
use anyhow::{anyhow, Result};
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use cfb_mode::cipher::AsyncStreamCipher;
use dashmap::DashMap;
use des::Des;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;
use subtle::ConstantTimeEq;

pub const SNMP_VERSION_3: i64 = 3;
pub const USM_SECURITY_MODEL: i64 = 3;
pub const MSG_FLAG_AUTH: u8 = 0x01;
pub const MSG_FLAG_PRIV: u8 = 0x02;
pub const MSG_FLAG_REPORTABLE: u8 = 0x04;
const MSG_MAX_SIZE: i64 = 65507;
const PASSWORD_KEY_EXPAND_BYTES: usize = 1_048_576;

pub const USM_STATS_UNKNOWN_ENGINE_IDS: &[u64] = &[1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0];
pub const USM_STATS_NOT_IN_TIME_WINDOWS: &[u64] = &[1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0];

#[derive(Debug, Clone)]
pub struct V3EngineParams {
    pub engine_id: Vec<u8>,
    pub engine_boots: i32,
    pub engine_time: i32,
}

#[derive(Debug, Clone)]
pub struct CachedV3Engine {
    pub engine_id: Vec<u8>,
    pub engine_boots: i32,
    pub engine_time: i32,
    pub synced_at: Instant,
    pub auth_kul: Vec<u8>,
    pub priv_kul: Vec<u8>,
    /// Fingerprint of credentials so credential changes invalidate cached Kul automatically.
    pub cred_fingerprint: u64,
}

impl CachedV3Engine {
    pub fn current_engine_time(&self) -> i32 {
        let elapsed = self.synced_at.elapsed().as_secs() as i32;
        self.engine_time.saturating_add(elapsed)
    }
}

pub struct V3EngineCache {
    entries: DashMap<u32, CachedV3Engine>,
    salt_counter: AtomicU64,
}

impl V3EngineCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
            salt_counter: AtomicU64::new(0x1020_3040_5060_7080),
        }
    }

    pub fn next_salt(&self) -> u64 {
        self.salt_counter.fetch_add(1, Ordering::Relaxed)
    }

    pub fn get(&self, device_id: u32, creds: &SnmpV3Credentials) -> Option<CachedV3Engine> {
        let fp = credentials_fingerprint(creds);
        let entry = self.entries.get(&device_id)?;
        if entry.cred_fingerprint == fp {
            Some(entry.clone())
        } else {
            None
        }
    }

    pub fn upsert(
        &self,
        device_id: u32,
        engine_id: Vec<u8>,
        engine_boots: i32,
        engine_time: i32,
        creds: &SnmpV3Credentials,
    ) -> CachedV3Engine {
        let fp = credentials_fingerprint(creds);
        if let Some(mut existing) = self.entries.get_mut(&device_id) {
            if existing.engine_id == engine_id && existing.cred_fingerprint == fp {
                existing.engine_boots = engine_boots;
                existing.engine_time = engine_time;
                existing.synced_at = Instant::now();
                return existing.clone();
            }
        }

        let auth_kul = if creds.auth_level.requires_auth() && !engine_id.is_empty() {
            localize_key(creds.auth_algo, creds.auth_pass.as_bytes(), &engine_id)
        } else {
            Vec::new()
        };
        let priv_kul = if creds.auth_level.requires_priv() && !engine_id.is_empty() {
            derive_priv_key(
                creds.auth_algo,
                creds.priv_algo,
                creds.priv_pass.as_bytes(),
                &engine_id,
            )
        } else {
            Vec::new()
        };

        let state = CachedV3Engine {
            engine_id,
            engine_boots,
            engine_time,
            synced_at: Instant::now(),
            auth_kul,
            priv_kul,
            cred_fingerprint: fp,
        };
        self.entries.insert(device_id, state.clone());
        state
    }
}

impl Default for V3EngineCache {
    fn default() -> Self {
        Self::new()
    }
}

fn credentials_fingerprint(c: &SnmpV3Credentials) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    c.username.hash(&mut h);
    (c.auth_level as u8).hash(&mut h);
    (c.auth_algo as u8).hash(&mut h);
    c.auth_pass.hash(&mut h);
    (c.priv_algo as u8).hash(&mut h);
    c.priv_pass.hash(&mut h);
    c.context_name.hash(&mut h);
    h.finish()
}

pub fn mac_len(algo: SnmpV3AuthAlgo) -> usize {
    match algo {
        SnmpV3AuthAlgo::Md5 | SnmpV3AuthAlgo::Sha1 => 12,
        SnmpV3AuthAlgo::Sha224 => 16,
        SnmpV3AuthAlgo::Sha256 => 24,
        SnmpV3AuthAlgo::Sha384 => 32,
        SnmpV3AuthAlgo::Sha512 => 48,
    }
}

fn hash_bytes(algo: SnmpV3AuthAlgo, data: &[u8]) -> Vec<u8> {
    match algo {
        SnmpV3AuthAlgo::Md5 => Md5::digest(data).to_vec(),
        SnmpV3AuthAlgo::Sha1 => Sha1::digest(data).to_vec(),
        SnmpV3AuthAlgo::Sha224 => Sha224::digest(data).to_vec(),
        SnmpV3AuthAlgo::Sha256 => Sha256::digest(data).to_vec(),
        SnmpV3AuthAlgo::Sha384 => Sha384::digest(data).to_vec(),
        SnmpV3AuthAlgo::Sha512 => Sha512::digest(data).to_vec(),
    }
}

fn password_to_key_with_digest<D: Digest>(password: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return D::digest([]).to_vec();
    }
    let mut hasher = D::new();
    let mut buf = [0u8; 64];
    let mut pass_idx = 0usize;
    let mut remaining = PASSWORD_KEY_EXPAND_BYTES;
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        for b in &mut buf[..chunk] {
            *b = password[pass_idx];
            pass_idx += 1;
            if pass_idx == password.len() {
                pass_idx = 0;
            }
        }
        hasher.update(&buf[..chunk]);
        remaining -= chunk;
    }
    hasher.finalize().to_vec()
}

/// Process-wide cache for RFC 3414 / RFC 7860 password-to-key (`Ku`) derivations.
/// Computing `Ku` hashes 1 MiB per password; fleets sharing SNMPv3 credentials across
/// hundreds or thousands of devices avoid repeating that work on cold engine discovery.
type KuCache = DashMap<(u8, Vec<u8>), Vec<u8>>;

fn ku_cache() -> &'static KuCache {
    static CACHE: OnceLock<KuCache> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

const KU_CACHE_MAX_ENTRIES: usize = 1024;

/// RFC 3414 §A.2 / RFC 7860 §A.2 password-to-key (`Ku`), cached across devices sharing passwords.
pub fn password_to_key(algo: SnmpV3AuthAlgo, password: &[u8]) -> Vec<u8> {
    let key = (algo as u8, password.to_vec());
    let cache = ku_cache();
    if let Some(cached) = cache.get(&key) {
        return cached.clone();
    }

    let ku = match algo {
        SnmpV3AuthAlgo::Md5 => password_to_key_with_digest::<Md5>(password),
        SnmpV3AuthAlgo::Sha1 => password_to_key_with_digest::<Sha1>(password),
        SnmpV3AuthAlgo::Sha224 => password_to_key_with_digest::<Sha224>(password),
        SnmpV3AuthAlgo::Sha256 => password_to_key_with_digest::<Sha256>(password),
        SnmpV3AuthAlgo::Sha384 => password_to_key_with_digest::<Sha384>(password),
        SnmpV3AuthAlgo::Sha512 => password_to_key_with_digest::<Sha512>(password),
    };

    if cache.len() < KU_CACHE_MAX_ENTRIES {
        cache.insert(key, ku.clone());
    }
    ku
}

fn localize_ku(algo: SnmpV3AuthAlgo, ku: &[u8], engine_id: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ku.len() * 2 + engine_id.len());
    buf.extend_from_slice(ku);
    buf.extend_from_slice(engine_id);
    buf.extend_from_slice(ku);
    hash_bytes(algo, &buf)
}

/// Derive RFC 3414 / RFC 7860 localized key `Kul = H(Ku || engineID || Ku)`.
pub fn localize_key(algo: SnmpV3AuthAlgo, password: &[u8], engine_id: &[u8]) -> Vec<u8> {
    let ku = password_to_key(algo, password);
    localize_ku(algo, &ku, engine_id)
}

/// Derive localized privacy key with key extension for AES-192 / AES-256 (Blumenthal & Reeder `-C`).
pub fn derive_priv_key(
    auth_algo: SnmpV3AuthAlgo,
    priv_algo: SnmpV3PrivAlgo,
    password: &[u8],
    engine_id: &[u8],
) -> Vec<u8> {
    let needed = match priv_algo {
        SnmpV3PrivAlgo::Des | SnmpV3PrivAlgo::Aes128 => 16,
        SnmpV3PrivAlgo::Aes192 | SnmpV3PrivAlgo::Aes192C => 24,
        SnmpV3PrivAlgo::Aes256 | SnmpV3PrivAlgo::Aes256C => 32,
    };

    let mut key = localize_key(auth_algo, password, engine_id);
    if key.len() >= needed {
        key.truncate(needed);
        return key;
    }

    match priv_algo {
        SnmpV3PrivAlgo::Aes192C | SnmpV3PrivAlgo::Aes256C => {
            // Reeder / Cisco key extension: localize(password_to_key(prev_key))
            let mut prev = key.clone();
            while key.len() < needed {
                let next_ku = password_to_key(auth_algo, &prev);
                let next_kul = localize_ku(auth_algo, &next_ku, engine_id);
                key.extend_from_slice(&next_kul);
                prev = next_kul;
            }
        }
        _ => {
            // Blumenthal key extension: K = K || H(K)
            while key.len() < needed {
                let ext = hash_bytes(auth_algo, &key);
                key.extend_from_slice(&ext);
            }
        }
    }
    key.truncate(needed);
    key
}

pub fn compute_hmac(algo: SnmpV3AuthAlgo, auth_kul: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let trunc = mac_len(algo);
    let full: Vec<u8> = match algo {
        SnmpV3AuthAlgo::Md5 => {
            let mut m = Hmac::<Md5>::new_from_slice(auth_kul)
                .map_err(|e| anyhow!("HMAC-MD5 key error: {e}"))?;
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
        SnmpV3AuthAlgo::Sha1 => {
            let mut m = Hmac::<Sha1>::new_from_slice(auth_kul)
                .map_err(|e| anyhow!("HMAC-SHA1 key error: {e}"))?;
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
        SnmpV3AuthAlgo::Sha224 => {
            let mut m = Hmac::<Sha224>::new_from_slice(auth_kul)
                .map_err(|e| anyhow!("HMAC-SHA224 key error: {e}"))?;
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
        SnmpV3AuthAlgo::Sha256 => {
            let mut m = Hmac::<Sha256>::new_from_slice(auth_kul)
                .map_err(|e| anyhow!("HMAC-SHA256 key error: {e}"))?;
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
        SnmpV3AuthAlgo::Sha384 => {
            let mut m = Hmac::<Sha384>::new_from_slice(auth_kul)
                .map_err(|e| anyhow!("HMAC-SHA384 key error: {e}"))?;
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
        SnmpV3AuthAlgo::Sha512 => {
            let mut m = Hmac::<Sha512>::new_from_slice(auth_kul)
                .map_err(|e| anyhow!("HMAC-SHA512 key error: {e}"))?;
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
    };
    Ok(full[..trunc].to_vec())
}

fn build_aes_iv(engine_boots: i32, engine_time: i32, priv_params: &[u8]) -> Result<[u8; 16]> {
    if priv_params.len() != 8 {
        return Err(anyhow!(
            "AES priv_params must be 8 bytes, got {}",
            priv_params.len()
        ));
    }
    let mut iv = [0u8; 16];
    iv[0..4].copy_from_slice(&(engine_boots as u32).to_be_bytes());
    iv[4..8].copy_from_slice(&(engine_time as u32).to_be_bytes());
    iv[8..16].copy_from_slice(priv_params);
    Ok(iv)
}

fn encrypt_scoped_pdu(
    priv_algo: SnmpV3PrivAlgo,
    priv_kul: &[u8],
    engine_boots: i32,
    engine_time: i32,
    salt: u64,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    match priv_algo {
        SnmpV3PrivAlgo::Des => {
            if priv_kul.len() < 16 {
                return Err(anyhow!("DES priv key too short"));
            }
            let mut priv_params = [0u8; 8];
            priv_params[0..4].copy_from_slice(&(engine_boots as u32).to_be_bytes());
            priv_params[4..8].copy_from_slice(&(salt as u32).to_be_bytes());

            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = priv_kul[8 + i] ^ priv_params[i];
            }
            let enc = cbc::Encryptor::<Des>::new_from_slices(&priv_kul[0..8], &iv)
                .map_err(|e| anyhow!("DES init error: {e}"))?;
            let pad_len = plaintext.len() + (8 - (plaintext.len() % 8));
            let mut buf = vec![0u8; pad_len];
            buf[..plaintext.len()].copy_from_slice(plaintext);
            let ct = enc
                .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
                .map_err(|e| anyhow!("DES encrypt failed: {e}"))?
                .to_vec();
            Ok((priv_params.to_vec(), ct))
        }
        SnmpV3PrivAlgo::Aes128 => {
            if priv_kul.len() < 16 {
                return Err(anyhow!("AES-128 priv key too short"));
            }
            let priv_params = salt.to_be_bytes();
            let iv = build_aes_iv(engine_boots, engine_time, &priv_params)?;
            let mut buf = plaintext.to_vec();
            cfb_mode::Encryptor::<Aes128>::new_from_slices(&priv_kul[0..16], &iv)
                .map_err(|e| anyhow!("AES-128 init error: {e}"))?
                .encrypt(&mut buf);
            Ok((priv_params.to_vec(), buf))
        }
        SnmpV3PrivAlgo::Aes192 | SnmpV3PrivAlgo::Aes192C => {
            if priv_kul.len() < 24 {
                return Err(anyhow!("AES-192 priv key too short"));
            }
            let priv_params = salt.to_be_bytes();
            let iv = build_aes_iv(engine_boots, engine_time, &priv_params)?;
            let mut buf = plaintext.to_vec();
            cfb_mode::Encryptor::<Aes192>::new_from_slices(&priv_kul[0..24], &iv)
                .map_err(|e| anyhow!("AES-192 init error: {e}"))?
                .encrypt(&mut buf);
            Ok((priv_params.to_vec(), buf))
        }
        SnmpV3PrivAlgo::Aes256 | SnmpV3PrivAlgo::Aes256C => {
            if priv_kul.len() < 32 {
                return Err(anyhow!("AES-256 priv key too short"));
            }
            let priv_params = salt.to_be_bytes();
            let iv = build_aes_iv(engine_boots, engine_time, &priv_params)?;
            let mut buf = plaintext.to_vec();
            cfb_mode::Encryptor::<Aes256>::new_from_slices(&priv_kul[0..32], &iv)
                .map_err(|e| anyhow!("AES-256 init error: {e}"))?
                .encrypt(&mut buf);
            Ok((priv_params.to_vec(), buf))
        }
    }
}

fn decrypt_scoped_pdu(
    priv_algo: SnmpV3PrivAlgo,
    priv_kul: &[u8],
    engine_boots: i32,
    engine_time: i32,
    priv_params: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    match priv_algo {
        SnmpV3PrivAlgo::Des => {
            if priv_kul.len() < 16 || priv_params.len() != 8 {
                return Err(anyhow!("invalid DES key or priv_params"));
            }
            if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
                return Err(anyhow!("invalid DES ciphertext length"));
            }
            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = priv_kul[8 + i] ^ priv_params[i];
            }
            // Use NoPadding so zero-padded, PKCS#7-padded, and random-padded RFC 3414 agents all decode cleanly
            let dec = cbc::Decryptor::<Des>::new_from_slices(&priv_kul[0..8], &iv)
                .map_err(|e| anyhow!("DES decrypt init error: {e}"))?;
            let mut buf = ciphertext.to_vec();
            let pt = dec
                .decrypt_padded_mut::<NoPadding>(&mut buf)
                .map_err(|e| anyhow!("DES decrypt failed: {e}"))?;
            Ok(pt.to_vec())
        }
        SnmpV3PrivAlgo::Aes128 => {
            if priv_kul.len() < 16 {
                return Err(anyhow!("AES-128 priv key too short"));
            }
            let iv = build_aes_iv(engine_boots, engine_time, priv_params)?;
            let mut buf = ciphertext.to_vec();
            cfb_mode::Decryptor::<Aes128>::new_from_slices(&priv_kul[0..16], &iv)
                .map_err(|e| anyhow!("AES-128 decrypt init error: {e}"))?
                .decrypt(&mut buf);
            Ok(buf)
        }
        SnmpV3PrivAlgo::Aes192 | SnmpV3PrivAlgo::Aes192C => {
            if priv_kul.len() < 24 {
                return Err(anyhow!("AES-192 priv key too short"));
            }
            let iv = build_aes_iv(engine_boots, engine_time, priv_params)?;
            let mut buf = ciphertext.to_vec();
            cfb_mode::Decryptor::<Aes192>::new_from_slices(&priv_kul[0..24], &iv)
                .map_err(|e| anyhow!("AES-192 decrypt init error: {e}"))?
                .decrypt(&mut buf);
            Ok(buf)
        }
        SnmpV3PrivAlgo::Aes256 | SnmpV3PrivAlgo::Aes256C => {
            if priv_kul.len() < 32 {
                return Err(anyhow!("AES-256 priv key too short"));
            }
            let iv = build_aes_iv(engine_boots, engine_time, priv_params)?;
            let mut buf = ciphertext.to_vec();
            cfb_mode::Decryptor::<Aes256>::new_from_slices(&priv_kul[0..32], &iv)
                .map_err(|e| anyhow!("AES-256 decrypt init error: {e}"))?
                .decrypt(&mut buf);
            Ok(buf)
        }
    }
}

fn encode_scoped_pdu(
    context_engine_id: &[u8],
    context_name: &[u8],
    pdu: &SnmpPdu,
) -> Result<Vec<u8>, BerError> {
    let mut body = Vec::with_capacity(context_engine_id.len() + context_name.len() + 64);
    wrap_tlv(TAG_OCTET_STRING, context_engine_id, &mut body);
    wrap_tlv(TAG_OCTET_STRING, context_name, &mut body);
    encode_pdu(pdu, &mut body)?;
    let mut out = Vec::with_capacity(body.len() + 4);
    wrap_tlv(TAG_SEQUENCE, &body, &mut out);
    Ok(out)
}

fn decode_scoped_pdu(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>, SnmpPdu), BerError> {
    let mut outer = Cursor::new(bytes);
    let scoped_body = outer.expect_tlv(TAG_SEQUENCE)?;
    let mut c = Cursor::new(scoped_body);
    let ctx_engine_id = c.expect_tlv(TAG_OCTET_STRING)?.to_vec();
    let ctx_name = c.expect_tlv(TAG_OCTET_STRING)?.to_vec();
    let (pdu_type, pdu_bytes) = c.read_tlv()?;
    let pdu = decode_pdu(pdu_type, pdu_bytes)?;
    Ok((ctx_engine_id, ctx_name, pdu))
}

#[derive(Debug, Clone)]
pub struct DecodedV3Message {
    pub msg_id: i32,
    pub msg_flags: u8,
    pub engine_id: Vec<u8>,
    pub engine_boots: i32,
    pub engine_time: i32,
    pub username: String,
    pub context_engine_id: Vec<u8>,
    pub context_name: String,
    pub pdu: SnmpPdu,
}

/// Build an RFC 3414 unauthenticated SNMPv3 discovery GetRequest (empty engineID/user/varbinds).
pub fn build_v3_discovery(msg_id: i32, request_id: i32) -> Result<Vec<u8>> {
    let pdu = SnmpPdu {
        pdu_type: PDU_GET_REQUEST,
        request_id,
        error_status_or_non_repeaters: 0,
        error_index_or_max_repetitions: 0,
        varbinds: Vec::new(),
    };
    let dummy_creds = SnmpV3Credentials {
        username: String::new(),
        auth_level: SnmpV3AuthLevel::NoAuthNoPriv,
        auth_algo: SnmpV3AuthAlgo::Md5,
        auth_pass: String::new(),
        priv_algo: SnmpV3PrivAlgo::Aes128,
        priv_pass: String::new(),
        context_name: String::new(),
    };
    encode_v3_message(
        msg_id,
        true,
        &V3EngineParams {
            engine_id: Vec::new(),
            engine_boots: 0,
            engine_time: 0,
        },
        &dummy_creds,
        &[],
        &[],
        0,
        &pdu,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn encode_v3_message(
    msg_id: i32,
    reportable: bool,
    engine: &V3EngineParams,
    creds: &SnmpV3Credentials,
    auth_kul: &[u8],
    priv_kul: &[u8],
    salt: u64,
    pdu: &SnmpPdu,
) -> Result<Vec<u8>> {
    let mut flags = 0u8;
    if creds.auth_level.requires_auth() {
        flags |= MSG_FLAG_AUTH;
    }
    if creds.auth_level.requires_priv() {
        flags |= MSG_FLAG_PRIV;
    }
    if reportable {
        flags |= MSG_FLAG_REPORTABLE;
    }

    // 1. ScopedPDU (plaintext or encrypted OCTET STRING)
    let scoped_plain = encode_scoped_pdu(&engine.engine_id, creds.context_name.as_bytes(), pdu)?;
    let (priv_params, msg_data_tlv) = if creds.auth_level.requires_priv() {
        let (pp, ct) = encrypt_scoped_pdu(
            creds.priv_algo,
            priv_kul,
            engine.engine_boots,
            engine.engine_time,
            salt,
            &scoped_plain,
        )?;
        let mut tlv = Vec::with_capacity(ct.len() + 4);
        wrap_tlv(TAG_OCTET_STRING, &ct, &mut tlv);
        (pp, tlv)
    } else {
        (Vec::new(), scoped_plain)
    };

    // 2. msgGlobalData SEQUENCE
    let mut global_body = Vec::with_capacity(24);
    encode_integer(msg_id as i64, &mut global_body);
    encode_integer(MSG_MAX_SIZE, &mut global_body);
    wrap_tlv(TAG_OCTET_STRING, &[flags], &mut global_body);
    encode_integer(USM_SECURITY_MODEL, &mut global_body);
    let mut global_tlv = Vec::with_capacity(global_body.len() + 4);
    wrap_tlv(TAG_SEQUENCE, &global_body, &mut global_tlv);

    // 3. UsmSecurityParameters SEQUENCE (wrapped in OCTET STRING)
    let auth_len = if creds.auth_level.requires_auth() {
        mac_len(creds.auth_algo)
    } else {
        0
    };
    let mut usm_body = Vec::with_capacity(96);
    wrap_tlv(TAG_OCTET_STRING, &engine.engine_id, &mut usm_body);
    encode_integer(engine.engine_boots as i64, &mut usm_body);
    encode_integer(engine.engine_time as i64, &mut usm_body);
    wrap_tlv(TAG_OCTET_STRING, creds.username.as_bytes(), &mut usm_body);
    // Tag (1 byte) + single-byte length (auth_len <= 48 < 128) precede the placeholder bytes
    let mac_offset_in_usm_body = usm_body.len() + 2;
    let placeholder = vec![0u8; auth_len];
    wrap_tlv(TAG_OCTET_STRING, &placeholder, &mut usm_body);
    wrap_tlv(TAG_OCTET_STRING, &priv_params, &mut usm_body);

    let mut usm_seq = Vec::with_capacity(usm_body.len() + 4);
    wrap_tlv(TAG_SEQUENCE, &usm_body, &mut usm_seq);
    let usm_seq_hdr_len = usm_seq.len() - usm_body.len();

    let mut sec_params_tlv = Vec::with_capacity(usm_seq.len() + 4);
    wrap_tlv(TAG_OCTET_STRING, &usm_seq, &mut sec_params_tlv);
    let sec_params_hdr_len = sec_params_tlv.len() - usm_seq.len();

    // 4. Outer SNMPv3Message SEQUENCE
    let mut msg_body =
        Vec::with_capacity(global_tlv.len() + sec_params_tlv.len() + msg_data_tlv.len() + 8);
    encode_integer(SNMP_VERSION_3, &mut msg_body);
    msg_body.extend_from_slice(&global_tlv);
    let mac_offset_in_msg_body =
        msg_body.len() + sec_params_hdr_len + usm_seq_hdr_len + mac_offset_in_usm_body;
    msg_body.extend_from_slice(&sec_params_tlv);
    msg_body.extend_from_slice(&msg_data_tlv);

    let mut packet = Vec::with_capacity(msg_body.len() + 4);
    wrap_tlv(TAG_SEQUENCE, &msg_body, &mut packet);
    let top_hdr_len = packet.len() - msg_body.len();

    // 5. Authenticate entire encoded packet and splice MAC in place
    if auth_len > 0 {
        let mac_start = top_hdr_len + mac_offset_in_msg_body;
        let mac_end = mac_start + auth_len;
        debug_assert!(packet[mac_start..mac_end].iter().all(|&b| b == 0));
        let mac = compute_hmac(creds.auth_algo, auth_kul, &packet)?;
        packet[mac_start..mac_end].copy_from_slice(&mac);
    }

    Ok(packet)
}

/// Decode and optionally verify/decrypt an SNMPv3 message.
/// When `creds` is `Some` and the message carries the auth flag, constant-time HMAC verification
/// is enforced; unauthenticated `Report` PDUs (like engine discovery) are decoded cleanly too.
pub fn decode_v3_message(
    packet: &[u8],
    creds: Option<&SnmpV3Credentials>,
    auth_kul: &[u8],
    priv_kul: &[u8],
) -> Result<DecodedV3Message> {
    let mut top = Cursor::new(packet);
    let (msg_body_off, msg_body) = top.expect_tlv_with_offset(TAG_SEQUENCE)?;
    let mut mc = Cursor::new(msg_body);

    let version = decode_signed_int(mc.expect_tlv(TAG_INTEGER)?)?;
    if version != SNMP_VERSION_3 {
        return Err(anyhow!("expected SNMPv3 version 3, got {version}"));
    }

    // msgGlobalData
    let global_bytes = mc.expect_tlv(TAG_SEQUENCE)?;
    let mut gc = Cursor::new(global_bytes);
    let msg_id = decode_signed_int(gc.expect_tlv(TAG_INTEGER)?)? as i32;
    let _max_size = decode_signed_int(gc.expect_tlv(TAG_INTEGER)?)?;
    let flags_bytes = gc.expect_tlv(TAG_OCTET_STRING)?;
    let msg_flags = *flags_bytes
        .first()
        .ok_or_else(|| anyhow!("empty msgFlags"))?;
    let sec_model = decode_signed_int(gc.expect_tlv(TAG_INTEGER)?)?;
    if sec_model != USM_SECURITY_MODEL {
        return Err(anyhow!("unsupported SNMPv3 security model {sec_model}"));
    }

    // msgSecurityParameters (OCTET STRING wrapping UsmSecurityParameters SEQUENCE)
    let (sec_oct_off, sec_oct) = mc.expect_tlv_with_offset(TAG_OCTET_STRING)?;
    let mut sc = Cursor::new(sec_oct);
    let (usm_seq_off, usm_seq) = sc.expect_tlv_with_offset(TAG_SEQUENCE)?;
    let mut uc = Cursor::new(usm_seq);

    let engine_id = uc.expect_tlv(TAG_OCTET_STRING)?.to_vec();
    let engine_boots = decode_signed_int(uc.expect_tlv(TAG_INTEGER)?)? as i32;
    let engine_time = decode_signed_int(uc.expect_tlv(TAG_INTEGER)?)? as i32;
    let username = String::from_utf8_lossy(uc.expect_tlv(TAG_OCTET_STRING)?).into_owned();
    let (auth_oct_off, received_mac) = uc.expect_tlv_with_offset(TAG_OCTET_STRING)?;
    let priv_params = uc.expect_tlv(TAG_OCTET_STRING)?;

    let has_auth = (msg_flags & MSG_FLAG_AUTH) != 0;
    let has_priv = (msg_flags & MSG_FLAG_PRIV) != 0;

    if has_auth {
        let Some(c) = creds else {
            return Err(anyhow!(
                "received authenticated SNMPv3 packet without credentials"
            ));
        };
        let expected_len = mac_len(c.auth_algo);
        if received_mac.len() != expected_len {
            return Err(anyhow!(
                "SNMPv3 MAC length mismatch: expected {expected_len}, got {}",
                received_mac.len()
            ));
        }
        let mac_abs_start = msg_body_off + sec_oct_off + usm_seq_off + auth_oct_off;
        let mac_abs_end = mac_abs_start + received_mac.len();
        let mut zeroed = packet.to_vec();
        zeroed[mac_abs_start..mac_abs_end].fill(0);
        let expected_mac = compute_hmac(c.auth_algo, auth_kul, &zeroed)?;
        if !bool::from(expected_mac.as_slice().ct_eq(received_mac)) {
            return Err(anyhow!("SNMPv3 HMAC verification failed"));
        }
    }

    let (data_tag, data_bytes) = mc.read_tlv()?;
    let scoped_plain = if has_priv {
        let Some(c) = creds else {
            return Err(anyhow!(
                "received encrypted SNMPv3 packet without credentials"
            ));
        };
        if data_tag != TAG_OCTET_STRING {
            return Err(anyhow!(
                "expected encrypted ScopedPDU OCTET STRING, got tag 0x{data_tag:02x}"
            ));
        }
        decrypt_scoped_pdu(
            c.priv_algo,
            priv_kul,
            engine_boots,
            engine_time,
            priv_params,
            data_bytes,
        )?
    } else {
        if data_tag != TAG_SEQUENCE {
            return Err(anyhow!(
                "expected plaintext ScopedPDU SEQUENCE, got tag 0x{data_tag:02x}"
            ));
        }
        let mut rebuilt = Vec::with_capacity(data_bytes.len() + 4);
        wrap_tlv(TAG_SEQUENCE, data_bytes, &mut rebuilt);
        rebuilt
    };

    let (context_engine_id, context_name_bytes, pdu) = decode_scoped_pdu(&scoped_plain)?;

    // Enforce configured security level on all non-Report PDUs to prevent downgrade spoofing.
    // RFC 3414 Report PDUs (e.g. engine discovery / unknownEngineIDs) may legitimately be unauthenticated.
    if let Some(c) = creds {
        if pdu.pdu_type != PDU_REPORT {
            if c.auth_level.requires_auth() && !has_auth {
                return Err(anyhow!(
                    "SNMPv3 security downgrade rejected: response missing authentication"
                ));
            }
            if c.auth_level.requires_priv() && !has_priv {
                return Err(anyhow!(
                    "SNMPv3 security downgrade rejected: response missing privacy encryption"
                ));
            }
        }
    }

    Ok(DecodedV3Message {
        msg_id,
        msg_flags,
        engine_id,
        engine_boots,
        engine_time,
        username,
        context_engine_id,
        context_name: String::from_utf8_lossy(&context_name_bytes).into_owned(),
        pdu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snmp::ber::{SnmpValue, VarBind, PDU_GET_BULK_REQUEST, PDU_GET_RESPONSE};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn rfc3414_md5_and_sha1_localization_vectors() {
        // RFC 3414 Appendix A.3.1 (MD5) & A.3.2 (SHA-1) official test vectors
        let engine_id = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        ];
        let ku_md5 = password_to_key(SnmpV3AuthAlgo::Md5, b"maplesyrup");
        assert_eq!(hex(&ku_md5), "9faf3283884e92834ebc9847d8edd963");
        let kul_md5 = localize_key(SnmpV3AuthAlgo::Md5, b"maplesyrup", &engine_id);
        assert_eq!(hex(&kul_md5), "526f5eed9fcce26f8964c2930787d82b");

        let ku_sha1 = password_to_key(SnmpV3AuthAlgo::Sha1, b"maplesyrup");
        assert_eq!(hex(&ku_sha1), "9fb5cc0381497b3793528939ff788d5d79145211");
        let kul_sha1 = localize_key(SnmpV3AuthAlgo::Sha1, b"maplesyrup", &engine_id);
        assert_eq!(hex(&kul_sha1), "6695febc9288e36282235fc7151f128497b38f3f");

        let ku_sha256 = password_to_key(SnmpV3AuthAlgo::Sha256, b"maplesyrup");
        assert_eq!(
            hex(&ku_sha256),
            "ab51014d1e077f6017df2b12bee5f5aa72993177e9bb569c4dff5a4ca0b4afac"
        );
        let kul_sha256 = localize_key(SnmpV3AuthAlgo::Sha256, b"maplesyrup", &engine_id);
        assert_eq!(
            hex(&kul_sha256),
            "8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b"
        );
    }

    #[test]
    fn v3_roundtrip_all_security_levels_and_ciphers() {
        let engine = V3EngineParams {
            engine_id: vec![0x80, 0x00, 0x1f, 0x88, 0x80, 0xaa, 0xbb, 0xcc, 0xdd],
            engine_boots: 7,
            engine_time: 123_456,
        };
        let pdu = SnmpPdu {
            pdu_type: PDU_GET_RESPONSE,
            request_id: 777,
            error_status_or_non_repeaters: 0,
            error_index_or_max_repetitions: 0,
            varbinds: vec![
                VarBind {
                    oid: vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1],
                    value: SnmpValue::Integer(42),
                },
                VarBind {
                    oid: vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 10],
                    value: SnmpValue::Counter64(987_654_321_012),
                },
            ],
        };

        let cases = [
            (
                SnmpV3AuthLevel::NoAuthNoPriv,
                SnmpV3AuthAlgo::Md5,
                SnmpV3PrivAlgo::Aes128,
            ),
            (
                SnmpV3AuthLevel::AuthNoPriv,
                SnmpV3AuthAlgo::Md5,
                SnmpV3PrivAlgo::Aes128,
            ),
            (
                SnmpV3AuthLevel::AuthNoPriv,
                SnmpV3AuthAlgo::Sha1,
                SnmpV3PrivAlgo::Aes128,
            ),
            (
                SnmpV3AuthLevel::AuthNoPriv,
                SnmpV3AuthAlgo::Sha256,
                SnmpV3PrivAlgo::Aes128,
            ),
            (
                SnmpV3AuthLevel::AuthPriv,
                SnmpV3AuthAlgo::Md5,
                SnmpV3PrivAlgo::Des,
            ),
            (
                SnmpV3AuthLevel::AuthPriv,
                SnmpV3AuthAlgo::Sha1,
                SnmpV3PrivAlgo::Aes128,
            ),
            (
                SnmpV3AuthLevel::AuthPriv,
                SnmpV3AuthAlgo::Sha256,
                SnmpV3PrivAlgo::Aes128,
            ),
            (
                SnmpV3AuthLevel::AuthPriv,
                SnmpV3AuthAlgo::Sha256,
                SnmpV3PrivAlgo::Aes192,
            ),
            (
                SnmpV3AuthLevel::AuthPriv,
                SnmpV3AuthAlgo::Sha1,
                SnmpV3PrivAlgo::Aes256,
            ),
            (
                SnmpV3AuthLevel::AuthPriv,
                SnmpV3AuthAlgo::Sha256,
                SnmpV3PrivAlgo::Aes256C,
            ),
            (
                SnmpV3AuthLevel::AuthPriv,
                SnmpV3AuthAlgo::Sha512,
                SnmpV3PrivAlgo::Aes256,
            ),
        ];

        for (level, auth_algo, priv_algo) in cases {
            let creds = SnmpV3Credentials {
                username: "netops_ro".to_string(),
                auth_level: level,
                auth_algo,
                auth_pass: "SuperSecretAuthPass123!".to_string(),
                priv_algo,
                priv_pass: "SuperSecretPrivPass456!".to_string(),
                context_name: "vrf-core".to_string(),
            };
            let auth_kul = if level.requires_auth() {
                localize_key(auth_algo, creds.auth_pass.as_bytes(), &engine.engine_id)
            } else {
                Vec::new()
            };
            let priv_kul = if level.requires_priv() {
                derive_priv_key(
                    auth_algo,
                    priv_algo,
                    creds.priv_pass.as_bytes(),
                    &engine.engine_id,
                )
            } else {
                Vec::new()
            };

            let pkt = encode_v3_message(
                9001,
                false,
                &engine,
                &creds,
                &auth_kul,
                &priv_kul,
                0x0102_0304_0506_0708,
                &pdu,
            )
            .expect("encode v3");
            let dec =
                decode_v3_message(&pkt, Some(&creds), &auth_kul, &priv_kul).expect("decode v3");
            assert_eq!(dec.msg_id, 9001);
            assert_eq!(dec.engine_id, engine.engine_id);
            assert_eq!(dec.engine_boots, 7);
            assert_eq!(dec.engine_time, 123_456);
            assert_eq!(dec.username, "netops_ro");
            assert_eq!(dec.context_name, "vrf-core");
            assert_eq!(dec.pdu, pdu);

            // Tampering any byte on authenticated packets must fail HMAC verification
            if level.requires_auth() {
                let mut tampered = pkt.clone();
                let last = tampered.len() - 1;
                tampered[last] ^= 0xFF;
                assert!(decode_v3_message(&tampered, Some(&creds), &auth_kul, &priv_kul).is_err());
            }
        }
    }

    #[test]
    fn v3_discovery_packet_decodes_cleanly() {
        let pkt = build_v3_discovery(101, 202).unwrap();
        let dec = decode_v3_message(&pkt, None, &[], &[]).unwrap();
        assert_eq!(dec.msg_id, 101);
        assert_eq!(dec.msg_flags, MSG_FLAG_REPORTABLE);
        assert!(dec.engine_id.is_empty());
        assert_eq!(dec.pdu.pdu_type, PDU_GET_REQUEST);
        assert_eq!(dec.pdu.request_id, 202);
        assert!(dec.pdu.varbinds.is_empty());

        // Sanity check GETBULK PDU inside v3
        let bulk = SnmpPdu {
            pdu_type: PDU_GET_BULK_REQUEST,
            request_id: 303,
            error_status_or_non_repeaters: 0,
            error_index_or_max_repetitions: 15,
            varbinds: vec![VarBind {
                oid: vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6],
                value: SnmpValue::Null,
            }],
        };
        let creds = SnmpV3Credentials {
            username: "pub".into(),
            auth_level: SnmpV3AuthLevel::NoAuthNoPriv,
            auth_algo: SnmpV3AuthAlgo::Md5,
            auth_pass: String::new(),
            priv_algo: SnmpV3PrivAlgo::Aes128,
            priv_pass: String::new(),
            context_name: String::new(),
        };
        let enc = encode_v3_message(
            102,
            true,
            &V3EngineParams {
                engine_id: vec![0x80, 0x00, 0x00, 0x01],
                engine_boots: 1,
                engine_time: 10,
            },
            &creds,
            &[],
            &[],
            0,
            &bulk,
        )
        .unwrap();
        let dec_bulk = decode_v3_message(&enc, Some(&creds), &[], &[]).unwrap();
        assert_eq!(dec_bulk.pdu, bulk);
    }

    #[test]
    fn v3_rejects_downgraded_response_but_allows_unauthenticated_report() {
        let engine = V3EngineParams {
            engine_id: vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x02],
            engine_boots: 2,
            engine_time: 100,
        };
        let auth_priv_creds = SnmpV3Credentials {
            username: "sec_ro".into(),
            auth_level: SnmpV3AuthLevel::AuthPriv,
            auth_algo: SnmpV3AuthAlgo::Sha256,
            auth_pass: "AuthSecret123!".into(),
            priv_algo: SnmpV3PrivAlgo::Aes128,
            priv_pass: "PrivSecret456!".into(),
            context_name: String::new(),
        };
        let no_auth_creds = SnmpV3Credentials {
            username: "sec_ro".into(),
            auth_level: SnmpV3AuthLevel::NoAuthNoPriv,
            auth_algo: SnmpV3AuthAlgo::Sha256,
            auth_pass: String::new(),
            priv_algo: SnmpV3PrivAlgo::Aes128,
            priv_pass: String::new(),
            context_name: String::new(),
        };
        let auth_kul = localize_key(
            auth_priv_creds.auth_algo,
            auth_priv_creds.auth_pass.as_bytes(),
            &engine.engine_id,
        );
        let priv_kul = derive_priv_key(
            auth_priv_creds.auth_algo,
            auth_priv_creds.priv_algo,
            auth_priv_creds.priv_pass.as_bytes(),
            &engine.engine_id,
        );

        // Forged plaintext GetResponse must be rejected when AuthPriv is required
        let spoofed_resp = encode_v3_message(
            500,
            false,
            &engine,
            &no_auth_creds,
            &[],
            &[],
            0,
            &SnmpPdu {
                pdu_type: PDU_GET_RESPONSE,
                request_id: 500,
                error_status_or_non_repeaters: 0,
                error_index_or_max_repetitions: 0,
                varbinds: vec![],
            },
        )
        .unwrap();
        assert!(
            decode_v3_message(&spoofed_resp, Some(&auth_priv_creds), &auth_kul, &priv_kul).is_err()
        );

        // RFC 3414 unauthenticated Report PDU must still be accepted for engine time resync
        let report_pkt = encode_v3_message(
            501,
            false,
            &engine,
            &no_auth_creds,
            &[],
            &[],
            0,
            &SnmpPdu {
                pdu_type: PDU_REPORT,
                request_id: 501,
                error_status_or_non_repeaters: 0,
                error_index_or_max_repetitions: 0,
                varbinds: vec![],
            },
        )
        .unwrap();
        let dec =
            decode_v3_message(&report_pkt, Some(&auth_priv_creds), &auth_kul, &priv_kul).unwrap();
        assert_eq!(dec.pdu.pdu_type, PDU_REPORT);
    }
}
