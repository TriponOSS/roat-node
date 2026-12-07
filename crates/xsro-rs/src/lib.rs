//! Rust port of the XSRO v3 envelope protocol (~/Projects/xsro).
//!
//! Wire-compatible with the TypeScript reference: HPKE base mode with the
//! hybrid X25519+ML-KEM-1024 QSF combiner, HKDF-SHA-384, AES-256-GCM,
//! dual Ed25519+ML-DSA-87 signatures, canonical length-prefixed encoding
//! for AAD/signature/info inputs. Only v3 is implemented (the only
//! version the TS reference produces for new messages).
//!
//! Keys are handled as raw seeds: signing/recipient secrets derive fully
//! from 32-byte (X25519/Ed25519) and 64-byte (ML-KEM) seeds, matching the
//! seed forms OpenSSL stores in PKCS#8 PEMs.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, SigningKey as EdSigningKey, Verifier as _};
use hmac::{Hmac, Mac};
use ml_dsa::{MlDsa87, Signature as PqSignature, SigningKey as PqSigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};
use zeroize::Zeroize;

pub const ENVELOPE_VERSION_V3: u32 = 3;
pub const ENVELOPE_SUITE_V3: &str = "HPKE-X25519MLKEM1024-SHA384-AES256GCM+Ed25519+MLDSA87";
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

const MLKEM_EK_BYTES: usize = 1568;
const MLKEM_CT_BYTES: usize = 1568;
const MLDSA_PUB_BYTES: usize = 2592;
const MLDSA_SIG_BYTES: usize = 4627;
const ENC_BYTES: usize = MLKEM_CT_BYTES + 32;

const HPKE_INFO_DOMAIN: &str = "XSRO/v3/hpke-info";
const ENVELOPE_AAD_DOMAIN: &str = "XSRO/v3/envelope/aad";
const ENVELOPE_SIG_DOMAIN: &str = "XSRO/v3/envelope/sig";
const COMBINER_LABEL: &[u8] = b"MLKEM1024-X25519";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidEnvelope,
    InvalidKey,
    MessageTooLarge,
    Replay,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Error::InvalidEnvelope => "envelope authentication failed",
            Error::InvalidKey => "invalid key material",
            Error::MessageTooLarge => "message too large",
            Error::Replay => "replay rejected",
        };
        f.write_str(s)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

// ---------------- base64url (canonical, no pad) ----------------

pub fn b64u_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64u_decode_strict(s: &str) -> Result<Vec<u8>> {
    if s.len() % 4 == 1
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::InvalidEnvelope);
    }
    let v = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error::InvalidEnvelope)?;
    if URL_SAFE_NO_PAD.encode(&v) != s {
        return Err(Error::InvalidEnvelope);
    }
    Ok(v)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("getrandom");
    b
}

// ---------------- SPKI DER (for keyIds, matching OpenSSL) ----------------

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn der_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    der_len(out, content.len());
    out.extend_from_slice(content);
}

fn spki(oid_content: &[u8], pubkey: &[u8]) -> Vec<u8> {
    let mut alg = Vec::new();
    der_tlv(&mut alg, 0x06, oid_content);
    let mut bitstr = vec![0u8];
    bitstr.extend_from_slice(pubkey);
    let mut inner = Vec::new();
    der_tlv(&mut inner, 0x30, &alg);
    der_tlv(&mut inner, 0x03, &bitstr);
    let mut out = Vec::new();
    der_tlv(&mut out, 0x30, &inner);
    out
}

const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_MLKEM1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
const OID_MLDSA87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

fn bundle_key_id(first_spki: Vec<u8>, second_spki: Vec<u8>) -> String {
    let mut h = Sha256::new();
    h.update(&first_spki);
    h.update(&second_spki);
    b64u_encode(&h.finalize())
}

// ---------------- keys ----------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientPublic {
    pub x25519: Vec<u8>,
    pub mlkem_ek: Vec<u8>,
}

impl RecipientPublic {
    pub fn from_raw(x25519: Vec<u8>, mlkem_ek: Vec<u8>) -> Result<Self> {
        if x25519.len() != 32 || mlkem_ek.len() != MLKEM_EK_BYTES {
            return Err(Error::InvalidKey);
        }
        Ok(Self { x25519, mlkem_ek })
    }
    pub fn key_id(&self) -> String {
        bundle_key_id(
            spki(OID_X25519, &self.x25519),
            spki(OID_MLKEM1024, &self.mlkem_ek),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerPublic {
    pub ed25519: Vec<u8>,
    pub mldsa87: Vec<u8>,
}

impl SignerPublic {
    pub fn from_raw(ed25519: Vec<u8>, mldsa87: Vec<u8>) -> Result<Self> {
        if ed25519.len() != 32 || mldsa87.len() != MLDSA_PUB_BYTES {
            return Err(Error::InvalidKey);
        }
        Ok(Self { ed25519, mldsa87 })
    }
    pub fn key_id(&self) -> String {
        bundle_key_id(
            spki(OID_ED25519, &self.ed25519),
            spki(OID_MLDSA87, &self.mldsa87),
        )
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct RecipientSecret {
    pub x25519_seed: Vec<u8>,
    pub mlkem_seed: Vec<u8>,
    /// Expanded ML-KEM decapsulation key, computed once (expansion is slow).
    #[serde(skip)]
    pub dk_cache: std::sync::OnceLock<ml_kem::DecapsulationKey1024>,
    #[serde(skip)]
    pub pub_cache: std::sync::OnceLock<RecipientPublic>,
}

impl RecipientSecret {
    pub fn public(&self) -> RecipientPublic {
        self.pub_cache
            .get_or_init(|| {
                expand_recipient_pub(&self.x25519_seed, &self.mlkem_seed)
                    .map(|(pubkey, _dk)| pubkey)
                    .expect("valid recipient seeds")
            })
            .clone()
    }
    pub fn dk(&self) -> &ml_kem::DecapsulationKey1024 {
        self.dk_cache
            .get_or_init(|| mlkem_expand(&self.mlkem_seed).expect("valid ML-KEM seed").0)
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct SignerSecret {
    pub ed25519_seed: Vec<u8>,
    pub mldsa87_seed: Vec<u8>,
    /// Expanded ML-DSA signing key, computed once (expansion is slow).
    #[serde(skip)]
    pub pq_cache: std::sync::OnceLock<PqSigningKey<MlDsa87>>,
    #[serde(skip)]
    pub pub_cache: std::sync::OnceLock<SignerPublic>,
}

impl SignerSecret {
    pub fn pq_key(&self) -> &PqSigningKey<MlDsa87> {
        self.pq_cache
            .get_or_init(|| pq_signing_key(&self.mldsa87_seed).expect("valid ML-DSA seed"))
    }
    pub fn public(&self) -> SignerPublic {
        self.pub_cache
            .get_or_init(|| {
                let ed_arr: [u8; 32] = self
                    .ed25519_seed
                    .as_slice()
                    .try_into()
                    .expect("ed seed len");
                let ed = EdSigningKey::from_bytes(&ed_arr);
                use ml_dsa::{KeyExport as _, Keypair as _};
                let pq_pub = self.pq_key().verifying_key().to_bytes();
                SignerPublic {
                    ed25519: ed.verifying_key().to_bytes().to_vec(),
                    mldsa87: pq_pub.to_vec(),
                }
            })
            .clone()
    }
}

pub struct RecipientKeyPair {
    pub secret: RecipientSecret,
    pub public: RecipientPublic,
}

pub struct SignerKeyPair {
    pub secret: SignerSecret,
    pub public: SignerPublic,
}

fn mlkem_expand(
    seed64: &[u8],
) -> Result<(ml_kem::DecapsulationKey1024, ml_kem::EncapsulationKey1024)> {
    if seed64.len() != 64 {
        return Err(Error::InvalidKey);
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(seed64);
    let seed: ml_kem::Seed = arr.into();
    let dk = ml_kem::DecapsulationKey1024::from_seed(seed);
    let ek = dk.encapsulation_key().clone();
    Ok((dk, ek))
}

fn expand_recipient_pub(
    x25519_seed: &[u8],
    mlkem_seed: &[u8],
) -> Result<(RecipientPublic, ml_kem::DecapsulationKey1024)> {
    if x25519_seed.len() != 32 {
        return Err(Error::InvalidKey);
    }
    let seed_arr: [u8; 32] = x25519_seed.try_into().map_err(|_| Error::InvalidKey)?;
    let secret = XSecret::from(seed_arr);
    let public = XPublicKey::from(&secret);
    let (dk, ek) = mlkem_expand(mlkem_seed)?;
    use ml_kem::kem::KeyExport;
    Ok((
        RecipientPublic {
            x25519: public.to_bytes().to_vec(),
            mlkem_ek: ek.to_bytes().to_vec(),
        },
        dk,
    ))
}

pub fn recipient_from_seeds(x25519_seed: &[u8], mlkem_seed: &[u8]) -> Result<RecipientKeyPair> {
    let (public, dk) = expand_recipient_pub(x25519_seed, mlkem_seed)?;
    let secret = RecipientSecret {
        x25519_seed: x25519_seed.to_vec(),
        mlkem_seed: mlkem_seed.to_vec(),
        ..Default::default()
    };
    let _ = secret.dk_cache.set(dk);
    let _ = secret.pub_cache.set(public.clone());
    Ok(RecipientKeyPair { secret, public })
}

pub fn generate_recipient() -> RecipientKeyPair {
    let xs = random_bytes::<32>();
    let ms = random_bytes::<64>();
    recipient_from_seeds(&xs, &ms).expect("generated recipient keys valid")
}

fn pq_signing_key(seed32: &[u8]) -> Result<PqSigningKey<MlDsa87>> {
    if seed32.len() != 32 {
        return Err(Error::InvalidKey);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(seed32);
    let seed: ml_dsa::Seed = arr.into();
    Ok(PqSigningKey::<MlDsa87>::from_seed(&seed))
}

pub fn signer_from_seeds(ed_seed: &[u8], mldsa_seed: &[u8]) -> Result<SignerKeyPair> {
    if ed_seed.len() != 32 || mldsa_seed.len() != 32 {
        return Err(Error::InvalidKey);
    }
    let secret = SignerSecret {
        ed25519_seed: ed_seed.to_vec(),
        mldsa87_seed: mldsa_seed.to_vec(),
        ..Default::default()
    };
    // Fill caches once here (this is the one expensive expansion at setup).
    let public = secret.public();
    Ok(SignerKeyPair { secret, public })
}

pub fn generate_signer() -> SignerKeyPair {
    let e = random_bytes::<32>();
    let m = random_bytes::<32>();
    signer_from_seeds(&e, &m).expect("generated signer keys valid")
}

// ---------------- canonical encoding ----------------

enum Field {
    S(String),
    N(u64),
}

fn lp(parts: &mut Vec<u8>, bytes: &[u8]) {
    parts.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    parts.extend_from_slice(bytes);
}

fn encode_canonical(domain: &str, fields: &[Field]) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, domain.as_bytes());
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    for f in fields {
        match f {
            Field::S(s) => {
                out.push(0);
                lp(&mut out, s.as_bytes());
            }
            Field::N(n) => {
                out.push(1);
                lp(&mut out, n.to_string().as_bytes());
            }
        }
    }
    out
}

fn header_fields(
    version: u32,
    suite: &str,
    recipient_key_id: &str,
    sender_key_id: &str,
    message_id: &str,
) -> Vec<Field> {
    vec![
        Field::N(version as u64),
        Field::S(suite.to_string()),
        Field::S(recipient_key_id.to_string()),
        Field::S(sender_key_id.to_string()),
        Field::S(message_id.to_string()),
    ]
}

// ---------------- HPKE (RFC 9180 base, hybrid KEM 0x0043) ----------------

type HmacSha384 = Hmac<Sha384>;

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha384 as Mac>::new_from_slice(salt).expect("hmac key");
    mac.update(ikm);
    mac.finalize().into_bytes().to_vec()
}

fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(prk).expect("hmac key");
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        prev = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&prev);
        counter += 1;
    }
    out.truncate(len);
    out
}

fn suite_id() -> Vec<u8> {
    let mut v = b"HPKE".to_vec();
    v.extend_from_slice(&0x0043u16.to_be_bytes());
    v.extend_from_slice(&0x0002u16.to_be_bytes());
    v.extend_from_slice(&0x0002u16.to_be_bytes());
    v
}

fn labeled_extract(salt: &[u8], label: &str, ikm: &[u8]) -> Vec<u8> {
    let mut labeled = b"HPKE-v1".to_vec();
    labeled.extend_from_slice(&suite_id());
    labeled.extend_from_slice(label.as_bytes());
    labeled.extend_from_slice(ikm);
    hkdf_extract(salt, &labeled)
}

fn labeled_expand(prk: &[u8], label: &str, info: &[u8], len: usize) -> Vec<u8> {
    let mut labeled = Vec::new();
    labeled.extend_from_slice(&(len as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&suite_id());
    labeled.extend_from_slice(label.as_bytes());
    labeled.extend_from_slice(info);
    hkdf_expand(prk, &labeled, len)
}

struct HpkeContext {
    key: Vec<u8>,
    base_nonce: Vec<u8>,
}

fn key_schedule(shared_secret: &[u8], info: &[u8]) -> HpkeContext {
    let psk_id_hash = labeled_extract(&[], "psk_id_hash", &[]);
    let info_hash = labeled_extract(&[], "info_hash", info);
    let mut ctx = vec![0u8];
    ctx.extend_from_slice(&psk_id_hash);
    ctx.extend_from_slice(&info_hash);
    let mut secret = labeled_extract(shared_secret, "secret", &[]);
    let key = labeled_expand(&secret, "key", &ctx, 32);
    let base_nonce = labeled_expand(&secret, "base_nonce", &ctx, 12);
    secret.zeroize();
    HpkeContext { key, base_nonce }
}

fn combine_hybrid(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> Vec<u8> {
    let mut h = Sha3_256::new();
    h.update(ss_pq);
    h.update(ss_t);
    h.update(ct_t);
    h.update(ek_t);
    h.update(COMBINER_LABEL);
    h.finalize().to_vec()
}

fn seal_with(ctx: &HpkeContext, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&ctx.key));
    let nonce = aes_gcm::aead::generic_array::GenericArray::clone_from_slice(&ctx.base_nonce);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("aes-gcm encrypt")
}

fn open_with(ctx: &HpkeContext, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() < 16 {
        return Err(Error::InvalidEnvelope);
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&ctx.key));
    let nonce = aes_gcm::aead::generic_array::GenericArray::clone_from_slice(&ctx.base_nonce);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::InvalidEnvelope)
}

// ---------------- envelope ----------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvelopeV3 {
    pub version: u32,
    pub suite: String,
    #[serde(rename = "recipientKeyId")]
    pub recipient_key_id: String,
    #[serde(rename = "senderKeyId")]
    pub sender_key_id: String,
    #[serde(rename = "messageId")]
    pub message_id: String,
    pub encapsulation: String,
    pub ciphertext: String,
    pub signature: String,
    #[serde(rename = "signaturePq")]
    pub signature_pq: String,
}

pub trait ReplayStore {
    fn claim(&mut self, message_id: &str) -> bool;
}

#[derive(Default)]
pub struct MemoryReplayStore {
    pub seen: std::collections::HashSet<String>,
}
impl MemoryReplayStore {
    pub fn new() -> Self {
        Self {
            seen: Default::default(),
        }
    }
}
impl ReplayStore for MemoryReplayStore {
    fn claim(&mut self, message_id: &str) -> bool {
        self.seen.insert(message_id.to_string())
    }
}

pub fn sign_bytes(secret: &SignerSecret, data: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    use ml_dsa::Signer as _;
    let ed = EdSigningKey::from_bytes(
        secret
            .ed25519_seed
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidKey)?,
    );
    let ed_sig = ed25519_dalek::Signer::sign(&ed, data).to_bytes().to_vec();
    let pq_sig = secret.pq_key().sign(data);
    Ok((ed_sig, pq_sig.encode().to_vec()))
}

pub fn verify_bytes(
    public: &SignerPublic,
    data: &[u8],
    ed_sig: &[u8],
    pq_sig: &[u8],
) -> Result<()> {
    let ed_pub = ed25519_dalek::VerifyingKey::from_bytes(
        public
            .ed25519
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidKey)?,
    )
    .map_err(|_| Error::InvalidKey)?;
    let ed = EdSignature::from_bytes(ed_sig.try_into().map_err(|_| Error::InvalidEnvelope)?);
    ed_pub
        .verify(data, &ed)
        .map_err(|_| Error::InvalidEnvelope)?;
    let pq_enc: ml_dsa::EncodedVerifyingKey<MlDsa87> = public
        .mldsa87
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidKey)?;
    let pq_pub = ml_dsa::VerifyingKey::<MlDsa87>::decode(&pq_enc);
    let pq_sig_enc: ml_dsa::EncodedSignature<MlDsa87> =
        pq_sig.try_into().map_err(|_| Error::InvalidEnvelope)?;
    let pq = PqSignature::<MlDsa87>::decode(&pq_sig_enc).ok_or(Error::InvalidEnvelope)?;
    use ml_dsa::Verifier as _;
    pq_pub
        .verify(data, &pq)
        .map_err(|_| Error::InvalidEnvelope)?;
    Ok(())
}

pub fn encrypt(
    recipient: &RecipientPublic,
    plaintext: &[u8],
    signer: &SignerSecret,
) -> Result<EnvelopeV3> {
    use ml_kem::kem::Encapsulate as _;
    if plaintext.len() > MAX_MESSAGE_BYTES {
        return Err(Error::MessageTooLarge);
    }
    let message_id = b64u_encode(&random_bytes::<16>());
    let recipient_key_id = recipient.key_id();
    let signer_pub = signer.public();
    let sender_key_id = signer_pub.key_id();

    let info = encode_canonical(
        HPKE_INFO_DOMAIN,
        &header_fields(
            ENVELOPE_VERSION_V3,
            ENVELOPE_SUITE_V3,
            &recipient_key_id,
            &sender_key_id,
            &message_id,
        ),
    );

    // hybrid setup sender
    let ek: ml_kem::EncapsulationKey1024 =
        ml_kem::kem::TryKeyInit::new_from_slice(&recipient.mlkem_ek)
            .map_err(|_| Error::InvalidKey)?;
    let (ct_pq, ss_pq) = ek.encapsulate();
    let eph_seed = random_bytes::<32>();
    let eph = XSecret::from(eph_seed);
    let recip_arr: [u8; 32] = recipient
        .x25519
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidKey)?;
    let recip_x = XPublicKey::from(recip_arr);
    let ss_t = eph.diffie_hellman(&recip_x);
    if ss_t.as_bytes().iter().all(|b| *b == 0) {
        return Err(Error::InvalidEnvelope);
    }
    let ct_t = XPublicKey::from(&eph).to_bytes();
    let mut shared = combine_hybrid(&ss_pq, ss_t.as_bytes(), &ct_t, &recipient.x25519);
    let ctx = key_schedule(&shared, &info);
    shared.zeroize();

    let mut enc = ct_pq.to_vec();
    enc.extend_from_slice(&ct_t);

    let mut envelope = EnvelopeV3 {
        version: ENVELOPE_VERSION_V3,
        suite: ENVELOPE_SUITE_V3.to_string(),
        recipient_key_id: recipient_key_id.clone(),
        sender_key_id: sender_key_id.clone(),
        message_id: message_id.clone(),
        encapsulation: b64u_encode(&enc),
        ciphertext: String::new(),
        signature: String::new(),
        signature_pq: String::new(),
    };
    let aad = encode_canonical(
        ENVELOPE_AAD_DOMAIN,
        &[
            Field::N(3),
            Field::S(envelope.suite.clone()),
            Field::S(envelope.recipient_key_id.clone()),
            Field::S(envelope.sender_key_id.clone()),
            Field::S(envelope.message_id.clone()),
            Field::S(envelope.encapsulation.clone()),
        ],
    );
    envelope.ciphertext = b64u_encode(&seal_with(&ctx, &aad, plaintext));
    let sig_input = encode_canonical(
        ENVELOPE_SIG_DOMAIN,
        &[
            Field::N(3),
            Field::S(envelope.suite.clone()),
            Field::S(envelope.recipient_key_id.clone()),
            Field::S(envelope.sender_key_id.clone()),
            Field::S(envelope.message_id.clone()),
            Field::S(envelope.encapsulation.clone()),
            Field::S(envelope.ciphertext.clone()),
        ],
    );
    let (ed_sig, pq_sig) = sign_bytes(signer, &sig_input)?;
    envelope.signature = b64u_encode(&ed_sig);
    envelope.signature_pq = b64u_encode(&pq_sig);
    Ok(envelope)
}

pub fn decrypt(
    envelope: &EnvelopeV3,
    recipient: &RecipientSecret,
    expected_sender: &SignerPublic,
    replay: &mut dyn ReplayStore,
) -> Result<Vec<u8>> {
    use ml_kem::kem::Decapsulate as _;
    if envelope.version != ENVELOPE_VERSION_V3 || envelope.suite != ENVELOPE_SUITE_V3 {
        return Err(Error::InvalidEnvelope);
    }
    if b64u_decode_strict(&envelope.recipient_key_id)?.len() != 32
        || b64u_decode_strict(&envelope.sender_key_id)?.len() != 32
    {
        return Err(Error::InvalidEnvelope);
    }
    let recip_pub = recipient.public();
    if envelope.recipient_key_id != recip_pub.key_id()
        || envelope.sender_key_id != expected_sender.key_id()
    {
        return Err(Error::InvalidEnvelope);
    }
    let sig_input = encode_canonical(
        ENVELOPE_SIG_DOMAIN,
        &[
            Field::N(3),
            Field::S(envelope.suite.clone()),
            Field::S(envelope.recipient_key_id.clone()),
            Field::S(envelope.sender_key_id.clone()),
            Field::S(envelope.message_id.clone()),
            Field::S(envelope.encapsulation.clone()),
            Field::S(envelope.ciphertext.clone()),
        ],
    );
    let ed_sig = b64u_decode_strict(&envelope.signature)?;
    let pq_sig = b64u_decode_strict(&envelope.signature_pq)?;
    if ed_sig.len() != 64 || pq_sig.len() != MLDSA_SIG_BYTES {
        return Err(Error::InvalidEnvelope);
    }
    verify_bytes(expected_sender, &sig_input, &ed_sig, &pq_sig)?;
    // claim after signature verification, before key establishment (matches TS)
    if !replay.claim(&envelope.message_id) {
        return Err(Error::Replay);
    }
    let enc = b64u_decode_strict(&envelope.encapsulation)?;
    if enc.len() != ENC_BYTES {
        return Err(Error::InvalidEnvelope);
    }
    let (ct_pq, ct_t) = enc.split_at(MLKEM_CT_BYTES);
    let dk = recipient.dk();
    let ss_pq = dk.decapsulate(ct_pq.try_into().map_err(|_| Error::InvalidEnvelope)?);
    let xseed_arr: [u8; 32] = recipient
        .x25519_seed
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidKey)?;
    let x_secret = XSecret::from(xseed_arr);
    let ct_arr: [u8; 32] = ct_t.try_into().map_err(|_| Error::InvalidEnvelope)?;
    let eph_pub = XPublicKey::from(ct_arr);
    let ss_t = x_secret.diffie_hellman(&eph_pub);
    if ss_t.as_bytes().iter().all(|b| *b == 0) {
        return Err(Error::InvalidEnvelope);
    }
    let mut shared = combine_hybrid(&ss_pq, ss_t.as_bytes(), ct_t, &recip_pub.x25519);
    let info = encode_canonical(
        HPKE_INFO_DOMAIN,
        &header_fields(
            envelope.version,
            &envelope.suite,
            &envelope.recipient_key_id,
            &envelope.sender_key_id,
            &envelope.message_id,
        ),
    );
    let ctx = key_schedule(&shared, &info);
    shared.zeroize();
    let aad = encode_canonical(
        ENVELOPE_AAD_DOMAIN,
        &[
            Field::N(3),
            Field::S(envelope.suite.clone()),
            Field::S(envelope.recipient_key_id.clone()),
            Field::S(envelope.sender_key_id.clone()),
            Field::S(envelope.message_id.clone()),
            Field::S(envelope.encapsulation.clone()),
        ],
    );
    let ct = b64u_decode_strict(&envelope.ciphertext)?;
    open_with(&ctx, &aad, &ct)
}

#[cfg(test)]
mod tests;
