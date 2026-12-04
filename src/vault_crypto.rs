use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{self, SHA256};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Frozen canonical HKDF-SHA-512 salt separating all `hop` keys from Principia's `principia-*` domains.
pub const ROOT_HKDF_SALT: &[u8] = b"ethvor-root-hkdf-v1";
/// Outer frame magic for `HOPV` v1 sealed envelopes.
pub const HOPV_MAGIC: &[u8; 4] = b"HOPV";
pub const HOPV_VERSION: u8 = 1;
pub const HOPV_HEADER_LEN: usize = 114;
pub const HOPV_TAG_LEN: usize = 16;
pub const HOPV_MAX_PLAINTEXT: usize = 1024 * 1024; // 1 MiB strict bound
pub const HOPV_MAX_FRAME_BYTES: usize = HOPV_HEADER_LEN + HOPV_MAX_PLAINTEXT + HOPV_TAG_LEN;
/// Max base64url (no-pad) string length corresponding to `HOPV_MAX_FRAME_BYTES`.
pub const HOPV_MAX_WIRE_B64_LEN: usize = (HOPV_MAX_FRAME_BYTES * 4).div_ceil(3);
pub const HOPS_STREAM_MAGIC: [u8; 4] = *b"HOPS";
pub const HOPS_STREAM_VERSION: u8 = 1;

/// Reserved group recipient ID for root journal frames (`[0xFF; 16]`).
pub const ROOT_GROUP_RECIPIENT: [u8; 16] = [0xFF; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameClass {
    RootJournal = 1,
    LeafProjection = 2,
    LocalStore = 3,
}

impl FrameClass {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::RootJournal),
            2 => Ok(Self::LeafProjection),
            3 => Ok(Self::LocalStore),
            other => bail!("unknown HOPV frame class {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyFormat {
    /// 43-character unpadded base64url (APFS Encrypted, disk-image, ZFS passphrase, restic/age)
    Base64Url,
    /// 64-character lowercase hex (OpenZFS `keyformat=hex`)
    Hex,
    /// 44-character standard base64 (LUKS2 / generic 32-byte keyfile)
    RawBase64,
}

impl KeyFormat {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "base64url" | "base64-url" | "b64url" | "passphrase" => Ok(Self::Base64Url),
            "hex" | "zfs-hex" => Ok(Self::Hex),
            "raw-base64" | "base64" | "b64" | "luks2" => Ok(Self::RawBase64),
            other => bail!(
                "invalid key format '{other}' (expected 'base64url', 'hex', or 'raw-base64')"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base64Url => "base64url",
            Self::Hex => "hex",
            Self::RawBase64 => "raw-base64",
        }
    }

    pub fn format_key(self, bytes: &[u8; 32]) -> Zeroizing<String> {
        let s = match self {
            Self::Base64Url => B64_URL.encode(bytes),
            Self::Hex => hex_encode(bytes),
            Self::RawBase64 => B64_STD.encode(bytes),
        };
        Zeroizing::new(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HopvHeader {
    pub version: u8,
    pub class: FrameClass,
    pub vault_id: [u8; 16],
    pub sender_id: [u8; 16],
    pub recipient_id: [u8; 16],
    pub key_id: [u8; 16],
    pub policy_epoch: u64,
    pub seal_salt: [u8; 32],
    pub ciphertext_len: u32,
}

impl HopvHeader {
    pub fn encode(&self) -> [u8; HOPV_HEADER_LEN] {
        let mut out = [0u8; HOPV_HEADER_LEN];
        out[0..4].copy_from_slice(HOPV_MAGIC);
        out[4] = self.version;
        out[5] = self.class as u8;
        out[6..22].copy_from_slice(&self.vault_id);
        out[22..38].copy_from_slice(&self.sender_id);
        out[38..54].copy_from_slice(&self.recipient_id);
        out[54..70].copy_from_slice(&self.key_id);
        out[70..78].copy_from_slice(&self.policy_epoch.to_be_bytes());
        out[78..110].copy_from_slice(&self.seal_salt);
        out[110..114].copy_from_slice(&self.ciphertext_len.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < HOPV_HEADER_LEN {
            bail!("truncated HOPV header ({} bytes)", buf.len());
        }
        if &buf[0..4] != HOPV_MAGIC {
            bail!("invalid HOPV magic");
        }
        let version = buf[4];
        if version != HOPV_VERSION {
            bail!("unsupported HOPV version {version}");
        }
        let class = FrameClass::from_u8(buf[5])?;
        let mut vault_id = [0u8; 16];
        let mut sender_id = [0u8; 16];
        let mut recipient_id = [0u8; 16];
        let mut key_id = [0u8; 16];
        let mut seal_salt = [0u8; 32];
        vault_id.copy_from_slice(&buf[6..22]);
        sender_id.copy_from_slice(&buf[22..38]);
        recipient_id.copy_from_slice(&buf[38..54]);
        key_id.copy_from_slice(&buf[54..70]);
        let policy_epoch = u64::from_be_bytes(buf[70..78].try_into().unwrap());
        seal_salt.copy_from_slice(&buf[78..110]);
        let ciphertext_len = u32::from_be_bytes(buf[110..114].try_into().unwrap());
        Ok(Self {
            version,
            class,
            vault_id,
            sender_id,
            recipient_id,
            key_id,
            policy_epoch,
            seal_salt,
            ciphertext_len,
        })
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; N];
    rng.fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failure"))?;
    Ok(buf)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode_fixed<const N: usize>(raw: &str) -> Result<[u8; N]> {
    let s = raw.trim();
    if s.len() != N * 2 {
        bail!("expected {} hex chars, got {}", N * 2, s.len());
    }
    let mut out = [0u8; N];
    for (i, pair) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte 0x{b:02x}"),
    }
}

/// Validates an immutable derivation identifier (`[a-z0-9][a-z0-9-]{0,62}`).
pub fn validate_derivation_ident<'a>(raw: &'a str, label: &str) -> Result<&'a str> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.is_empty()
        || b.len() > 63
        || !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        || !b
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        bail!("invalid {label} '{raw}' (expected [a-z0-9][a-z0-9-]{{0,62}})");
    }
    Ok(s)
}

/// RFC 5869 `HKDF-Extract-SHA-512(salt, ikm) -> 64-byte PRK`.
pub fn hkdf_extract_sha512(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 64]> {
    let key = hmac::Key::new(hmac::HMAC_SHA512, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(tag.as_ref());
    out
}

/// RFC 5869 `HKDF-Expand-SHA-512(prk, info, okm_len)`.
pub fn hkdf_expand_sha512(prk: &[u8; 64], info: &[u8], out: &mut [u8]) -> Result<()> {
    if out.is_empty() || out.len() > 255 * 64 {
        bail!("invalid HKDF-Expand-SHA-512 output length {}", out.len());
    }
    let key = hmac::Key::new(hmac::HMAC_SHA512, prk);
    let mut prev: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut offset = 0usize;
    let mut counter: u8 = 1;
    while offset < out.len() {
        let mut ctx = hmac::Context::with_key(&key);
        if !prev.is_empty() {
            ctx.update(&prev);
        }
        ctx.update(info);
        ctx.update(&[counter]);
        let block = ctx.sign();
        let take = (out.len() - offset).min(64);
        out[offset..offset + take].copy_from_slice(&block.as_ref()[..take]);
        prev.clear();
        prev.extend_from_slice(block.as_ref());
        offset += take;
        if offset < out.len() {
            counter = counter
                .checked_add(1)
                .context("HKDF-Expand counter overflow")?;
        }
    }
    Ok(())
}

/// Frozen canonical extraction: `PRK = HKDF-Extract-SHA-512(salt="ethvor-root-hkdf-v1", IKM=vmk_32)`.
/// Provisioning ONLY this 64-byte `hop PRK` to root workstations isolates the original Principia VMK.
pub fn extract_hop_prk(vmk_32: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    hkdf_extract_sha512(ROOT_HKDF_SALT, vmk_32)
}

/// Frozen canonical user subkey derivation:
/// `info = "ethvor-key:v1:" || scope || ":" || target || ":gen=" || decimal(gen)`
/// Reserves `hop-*` scopes strictly for internal protocol keys.
pub fn derive_user_subkey(
    hop_prk: &[u8; 64],
    scope: &str,
    target: &str,
    generation: u64,
) -> Result<Zeroizing<[u8; 32]>> {
    let scope = validate_derivation_ident(scope, "scope")?;
    let target = validate_derivation_ident(target, "target")?;
    if scope.starts_with("hop-") || scope == "hop" {
        bail!("scope '{scope}' is reserved for internal hop protocol keys");
    }
    if generation == 0 {
        bail!("generation must be >= 1");
    }
    let info = format!("ethvor-key:v1:{scope}:{target}:gen={generation}");
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_expand_sha512(hop_prk, info.as_bytes(), out.as_mut())?;
    Ok(out)
}

fn derive_internal_key(hop_prk: &[u8; 64], info: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_expand_sha512(hop_prk, info.as_bytes(), out.as_mut())?;
    Ok(out)
}

pub fn derive_root_journal_key(
    hop_prk: &[u8; 64],
    vault_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    derive_internal_key(
        hop_prk,
        &format!("hop-internal:v1:root-journal:{}", hex_encode(vault_id)),
    )
}

/// Dedicated per-installation key for local `root.hopv` storage so wire `RootJournal` frames
/// from other roots can never be substituted for local storage.
pub fn derive_local_root_store_key(
    hop_prk: &[u8; 64],
    vault_id: &[u8; 16],
    installation_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    derive_internal_key(
        hop_prk,
        &format!(
            "hop-internal:v1:local-root-store:{}:{}",
            hex_encode(vault_id),
            hex_encode(installation_id)
        ),
    )
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn derive_revision_id_key(
    hop_prk: &[u8; 64],
    vault_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    derive_internal_key(
        hop_prk,
        &format!("hop-internal:v1:revision-id:{}", hex_encode(vault_id)),
    )
}

pub fn derive_registry_mac_key(
    hop_prk: &[u8; 64],
    vault_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    derive_internal_key(
        hop_prk,
        &format!("hop-internal:v1:registry-mac:{}", hex_encode(vault_id)),
    )
}

pub fn derive_checkpoint_mac_key(
    hop_prk: &[u8; 64],
    vault_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    derive_internal_key(
        hop_prk,
        &format!("hop-internal:v1:checkpoint-mac:{}", hex_encode(vault_id)),
    )
}

/// Terminal per-(vault, leaf incarnation, exact item, grant epoch) key so a compromised leaf
/// cannot decrypt sibling leaf frames or any root journal frame.
pub fn derive_leaf_grant_key(
    hop_prk: &[u8; 64],
    vault_id: &[u8; 16],
    leaf_incarnation: &[u8; 16],
    item_id: &str,
    grant_epoch: u64,
) -> Result<Zeroizing<[u8; 32]>> {
    derive_internal_key(
        hop_prk,
        &format!(
            "hop-internal:v1:leaf-grant:{}:{}:{}:e={}",
            hex_encode(vault_id),
            hex_encode(leaf_incarnation),
            item_id,
            grant_epoch
        ),
    )
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let k = hmac::Key::new(hmac::HMAC_SHA512, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 64];
    out.copy_from_slice(tag.as_ref());
    out
}

pub fn verify_hmac_sha512(key: &[u8], data: &[u8], expected_tag: &[u8]) -> Result<()> {
    let k = hmac::Key::new(hmac::HMAC_SHA512, key);
    hmac::verify(&k, data, expected_tag).map_err(|_| anyhow::anyhow!("HMAC-SHA-512 verification failed"))
}

/// Computes the canonical 32-byte (64-hex) HMAC-SHA-512 revision ID over original immutable bytes.
pub fn compute_revision_id(rev_id_key: &[u8; 32], canonical_bytes: &[u8]) -> String {
    let full = hmac_sha512(rev_id_key, canonical_bytes);
    hex_encode(&full[..32])
}

/// Derives a unique one-use 32-byte ChaCha20-Poly1305 key bound to `seal_salt` and the full header.
fn derive_frame_aead_key(base_key: &[u8; 32], header_bytes: &[u8; HOPV_HEADER_LEN], seal_salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let prk = hkdf_extract_sha512(seal_salt, base_key);
    let mut info = Vec::with_capacity(16 + HOPV_HEADER_LEN);
    info.extend_from_slice(b"hop-frame-key-v1");
    info.extend_from_slice(header_bytes);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_expand_sha512(&prk, &info, out.as_mut())?;
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
pub struct SealMeta {
    pub class: FrameClass,
    pub vault_id: [u8; 16],
    pub sender_id: [u8; 16],
    pub recipient_id: [u8; 16],
    pub key_id: [u8; 16],
    pub policy_epoch: u64,
}

/// Seals `plaintext` into a `HOPV` v1 frame using RFC 8439 ChaCha20-Poly1305 with a fresh 32-byte
/// OS-random `seal_salt` and one-use HKDF-SHA-512 derived key (zero nonce-reuse risk across reboots).
pub fn seal_hopv_frame(base_key: &[u8; 32], meta: SealMeta, plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() > HOPV_MAX_PLAINTEXT {
        bail!(
            "HOPV plaintext size {} exceeds 1 MiB limit",
            plaintext.len()
        );
    }
    let seal_salt = random_bytes::<32>()?;
    let header = HopvHeader {
        version: HOPV_VERSION,
        class: meta.class,
        vault_id: meta.vault_id,
        sender_id: meta.sender_id,
        recipient_id: meta.recipient_id,
        key_id: meta.key_id,
        policy_epoch: meta.policy_epoch,
        seal_salt,
        ciphertext_len: u32::try_from(plaintext.len()).context("plaintext length overflow")?,
    };
    let header_bytes = header.encode();
    let frame_key = derive_frame_aead_key(base_key, &header_bytes, &seal_salt)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, frame_key.as_ref())
        .map_err(|_| anyhow::anyhow!("failed constructing ChaCha20-Poly1305 key"))?;
    let aead = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key([0u8; 12]);

    let mut in_out = Zeroizing::new(plaintext.to_vec());
    aead.seal_in_place_append_tag(nonce, Aad::from(&header_bytes[..]), &mut *in_out)
        .map_err(|_| anyhow::anyhow!("HOPV ChaCha20-Poly1305 seal failed"))?;

    let mut frame = Vec::with_capacity(HOPV_HEADER_LEN + in_out.len());
    frame.extend_from_slice(&header_bytes);
    frame.extend_from_slice(&in_out);
    Ok(frame)
}

#[derive(Debug, Clone, Copy)]
pub struct OpenExpectations<'a> {
    pub class: FrameClass,
    pub vault_id: &'a [u8; 16],
    pub expected_recipient: Option<&'a [u8; 16]>,
    pub expected_sender: Option<&'a [u8; 16]>,
    pub expected_key_id: [u8; 16],
    pub min_policy_epoch: u64,
}

/// Verifies header expectations, derives the one-use frame key, authenticates the full header AAD,
/// and decrypts the `HOPV` v1 frame.
pub fn open_hopv_frame(
    base_key: &[u8; 32],
    exp: OpenExpectations<'_>,
    frame: &[u8],
) -> Result<(HopvHeader, Zeroizing<Vec<u8>>)> {
    let header = HopvHeader::decode(frame)?;
    if header.class != exp.class {
        bail!(
            "HOPV frame class mismatch: expected {:?}, got {:?}",
            exp.class,
            header.class
        );
    }
    if &header.vault_id != exp.vault_id {
        bail!("HOPV vault_id mismatch");
    }
    if let Some(exp_recip) = exp.expected_recipient
        && &header.recipient_id != exp_recip
    {
        bail!("HOPV recipient_id mismatch");
    }
    if let Some(exp_sender) = exp.expected_sender
        && &header.sender_id != exp_sender
    {
        bail!("HOPV sender_id mismatch");
    }
    if header.key_id != exp.expected_key_id {
        bail!("HOPV key_id mismatch");
    }
    if header.policy_epoch < exp.min_policy_epoch {
        bail!(
            "HOPV policy_epoch rollback: frame epoch {} < floor {}",
            header.policy_epoch,
            exp.min_policy_epoch
        );
    }
    let ct_len = header.ciphertext_len as usize;
    if ct_len > HOPV_MAX_PLAINTEXT {
        bail!("HOPV ciphertext_len {ct_len} exceeds 1 MiB limit");
    }
    let expected_total = HOPV_HEADER_LEN + ct_len + HOPV_TAG_LEN;
    if frame.len() != expected_total {
        bail!(
            "HOPV frame length mismatch: expected {expected_total}, got {}",
            frame.len()
        );
    }

    let header_bytes: [u8; HOPV_HEADER_LEN] = frame[..HOPV_HEADER_LEN].try_into().unwrap();
    let frame_key = derive_frame_aead_key(base_key, &header_bytes, &header.seal_salt)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, frame_key.as_ref())
        .map_err(|_| anyhow::anyhow!("failed constructing ChaCha20-Poly1305 key"))?;
    let aead = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key([0u8; 12]);

    let mut buf = Zeroizing::new(frame[HOPV_HEADER_LEN..].to_vec());
    let pt_len = aead
        .open_in_place(nonce, Aad::from(&header_bytes[..]), &mut buf)
        .map_err(|_| anyhow::anyhow!("HOPV authentication failed (bad key or tampered frame)"))?
        .len();
    buf.truncate(pt_len);
    Ok((header, buf))
}

/// Encodes a sequence of individually authenticated `HOPV` frames into a single `HOPS` v1 stream
/// so local storage is never bounded by the 1 MiB single-frame ceiling.
pub fn encode_frame_stream(frames: &[Vec<u8>]) -> Result<Vec<u8>> {
    let count = u32::try_from(frames.len()).context("frame stream count overflow")?;
    let total_len: usize = 4 + 1 + 4 + frames.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&HOPS_STREAM_MAGIC);
    out.push(HOPS_STREAM_VERSION);
    out.extend_from_slice(&count.to_be_bytes());
    for f in frames {
        let len = u32::try_from(f.len()).context("frame length overflow")?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f);
    }
    Ok(out)
}

/// Decodes a `HOPS` v1 frame stream with strict count and per-frame length bounds.
pub fn decode_frame_stream(raw: &[u8], max_frames: usize) -> Result<Vec<&[u8]>> {
    if raw.len() < 9 {
        bail!("truncated HOPS frame stream");
    }
    if raw[0..4] != HOPS_STREAM_MAGIC {
        bail!("invalid HOPS stream magic");
    }
    if raw[4] != HOPS_STREAM_VERSION {
        bail!("unsupported HOPS stream version {}", raw[4]);
    }
    let count = u32::from_be_bytes(raw[5..9].try_into().unwrap()) as usize;
    if count == 0 || count > max_frames {
        bail!("HOPS frame count {count} out of bounds (1..={max_frames})");
    }
    let mut frames = Vec::with_capacity(count);
    let mut pos = 9usize;
    for _ in 0..count {
        if pos + 4 > raw.len() {
            bail!("truncated HOPS frame length");
        }
        let flen = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if flen > HOPV_MAX_FRAME_BYTES || pos + flen > raw.len() {
            bail!("HOPS frame length {flen} invalid or truncated");
        }
        frames.push(&raw[pos..pos + flen]);
        pos += flen;
    }
    if pos != raw.len() {
        bail!("trailing bytes in HOPS frame stream");
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_hkdf_recovery_vector_matches_astra_reference() {
        let mut root = [0u8; 32];
        for (i, b) in root.iter_mut().enumerate() {
            *b = i as u8;
        }
        let prk = extract_hop_prk(&root);
        let derived = derive_user_subkey(&prk, "zfs", "tank-data", 1).unwrap();
        assert_eq!(
            hex_encode(derived.as_ref()),
            "9b66d4bfa9128efa1b5e40e9a16a54342c2efa3456f761187be165024fae8791"
        );
    }

    #[test]
    fn user_derive_rejects_reserved_hop_scopes() {
        let root = [7u8; 32];
        let prk = extract_hop_prk(&root);
        assert!(derive_user_subkey(&prk, "hop-internal", "journal", 1).is_err());
        assert!(derive_user_subkey(&prk, "hop", "anything", 1).is_err());
        assert!(derive_user_subkey(&prk, "zfs", "tank-data", 0).is_err());
    }

    #[test]
    fn hopv_frame_roundtrip_and_tamper_rejection() {
        let base_key = [0x42u8; 32];
        let vault_id = [0x11u8; 16];
        let sender = [0x22u8; 16];
        let mut frame = seal_hopv_frame(
            &base_key,
            SealMeta {
                class: FrameClass::RootJournal,
                vault_id,
                sender_id: sender,
                recipient_id: ROOT_GROUP_RECIPIENT,
                key_id: [0x33u8; 16],
                policy_epoch: 5,
            },
            b"secret-payload",
        )
        .unwrap();

        let (hdr, pt) = open_hopv_frame(
            &base_key,
            OpenExpectations {
                class: FrameClass::RootJournal,
                vault_id: &vault_id,
                expected_recipient: Some(&ROOT_GROUP_RECIPIENT),
                expected_sender: Some(&sender),
                expected_key_id: [0x33u8; 16],
                min_policy_epoch: 5,
            },
            &frame,
        )
        .unwrap();
        assert_eq!(hdr.policy_epoch, 5);
        assert_eq!(pt.as_slice(), b"secret-payload");

        // Wrong policy_epoch floor fails closed
        assert!(open_hopv_frame(
            &base_key,
            OpenExpectations {
                class: FrameClass::RootJournal,
                vault_id: &vault_id,
                expected_recipient: Some(&ROOT_GROUP_RECIPIENT),
                expected_sender: Some(&sender),
                expected_key_id: [0x33u8; 16],
                min_policy_epoch: 6,
            },
            &frame,
        )
        .is_err());

        // Wrong key_id fails closed
        assert!(open_hopv_frame(
            &base_key,
            OpenExpectations {
                class: FrameClass::RootJournal,
                vault_id: &vault_id,
                expected_recipient: Some(&ROOT_GROUP_RECIPIENT),
                expected_sender: Some(&sender),
                expected_key_id: [0u8; 16],
                min_policy_epoch: 0,
            },
            &frame,
        )
        .is_err());

        // Wrong class fails closed
        assert!(open_hopv_frame(
            &base_key,
            OpenExpectations {
                class: FrameClass::LeafProjection,
                vault_id: &vault_id,
                expected_recipient: Some(&ROOT_GROUP_RECIPIENT),
                expected_sender: None,
                expected_key_id: [0x33u8; 16],
                min_policy_epoch: 0,
            },
            &frame,
        )
        .is_err());

        // Header tamper fails AEAD tag check
        frame[71] ^= 0x01;
        assert!(open_hopv_frame(
            &base_key,
            OpenExpectations {
                class: FrameClass::RootJournal,
                vault_id: &vault_id,
                expected_recipient: Some(&ROOT_GROUP_RECIPIENT),
                expected_sender: None,
                expected_key_id: [0x33u8; 16],
                min_policy_epoch: 0,
            },
            &frame,
        )
        .is_err());
    }

    #[test]
    fn hkdf_expand_supports_block_255_max_length() {
        let prk = [0x5au8; 64];
        let mut okm = vec![0u8; 255 * 64];
        hkdf_expand_sha512(&prk, b"max-len-test", &mut okm).unwrap();
        assert_ne!(okm[255 * 64 - 1], 0);
    }
}
