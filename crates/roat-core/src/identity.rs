use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xsro_rs::{b64u_decode_strict, b64u_encode, RecipientPublic, SignerPublic};

pub type Result<T> = std::result::Result<T, String>;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn hkdf_expand(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<sha2::Sha256>::new(None, ikm);
    hk.expand(info, out).expect("hkdf expand len");
}

// RFC4648 base32 lower nopad
pub fn base32_lower(data: &[u8]) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHA[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHA[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ContactCard {
    pub userid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub recipient_public: RecipientPublic,
    pub signer_public: SignerPublic,
}

pub struct Identity {
    pub entropy: Vec<u8>,
    pub recipient: xsro_rs::RecipientKeyPair,
    pub signer: xsro_rs::SignerKeyPair,
    pub userid: String,
    pub mailbox_token: String,
}

impl Clone for Identity {
    fn clone(&self) -> Self {
        Self::from_entropy(&self.entropy).expect("identity re-derive")
    }
}

pub fn derive_userid(signer_pub: &SignerPublic, recip_pub: &RecipientPublic) -> String {
    let mut h = Sha256::new();
    h.update(b"roat-userid-v1");
    h.update(&signer_pub.ed25519);
    h.update(&signer_pub.mldsa87);
    h.update(&recip_pub.x25519);
    h.update(&recip_pub.mlkem_ek);
    let digest = h.finalize();
    let mut c = Sha256::new();
    c.update(b"roat-userid-checksum-v1");
    c.update(&digest);
    let sum = c.finalize();
    let mut payload = digest.to_vec();
    payload.extend_from_slice(&sum[..2]);
    format!("roat1{}", base32_lower(&payload))
}

pub fn mailbox_token(userid: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"roat-mailbox-v1");
    h.update(userid.as_bytes());
    hex_lower(&h.finalize())
}

pub fn hex_lower(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn derive_seeds(entropy: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut x = vec![0u8; 32];
    let mut mlkem = vec![0u8; 64];
    let mut ed = vec![0u8; 32];
    let mut mldsa = vec![0u8; 32];
    hkdf_expand(entropy, b"roat/x25519-recipient-seed", &mut x);
    hkdf_expand(entropy, b"roat/mlkem-decaps-seed", &mut mlkem);
    hkdf_expand(entropy, b"roat/ed25519-signer-seed", &mut ed);
    hkdf_expand(entropy, b"roat/mldsa87-signer-seed", &mut mldsa);
    Ok((x, mlkem, ed, mldsa))
}

impl Identity {
    pub fn from_entropy(entropy: &[u8]) -> Result<Self> {
        if entropy.len() != 32 {
            return Err("entropy must be 32 bytes (24 words)".into());
        }
        let (xs, ms, es, pqs) = derive_seeds(entropy)?;
        let recipient = xsro_rs::recipient_from_seeds(&xs, &ms).map_err(|e| e.to_string())?;
        let signer = xsro_rs::signer_from_seeds(&es, &pqs).map_err(|e| e.to_string())?;
        let userid = derive_userid(&signer.public, &recipient.public);
        let token = mailbox_token(&userid);
        Ok(Self {
            entropy: entropy.to_vec(),
            recipient,
            signer,
            userid,
            mailbox_token: token,
        })
    }

    /// Generate only a mnemonic phrase (no key derivation). Fast path for
    /// the onboarding wizard: deriving ML-KEM/ML-DSA keys is the slow part
    /// and is only needed once, when the identity is actually created.
    pub fn generate_phrase_only() -> Result<String> {
        let mut entropy = vec![0u8; 32];
        getrandom::fill(&mut entropy).map_err(|e| e.to_string())?;
        let mnemonic = bip39::Mnemonic::from_entropy(&entropy).map_err(|e| e.to_string())?;
        Ok(mnemonic.to_string())
    }

    pub fn generate() -> Result<(Self, String)> {
        let mut entropy = vec![0u8; 32];
        getrandom::fill(&mut entropy).map_err(|e| e.to_string())?;
        let mnemonic = bip39::Mnemonic::from_entropy(&entropy).map_err(|e| e.to_string())?;
        let phrase = mnemonic.to_string();
        Ok((Self::from_entropy(&entropy)?, phrase))
    }

    pub fn from_phrase(phrase: &str) -> Result<Self> {
        let mnemonic = bip39::Mnemonic::parse(phrase.trim())
            .map_err(|e| format!("invalid recovery phrase: {e}"))?;
        let entropy = mnemonic.to_entropy();
        Self::from_entropy(&entropy)
    }

    pub fn validate_phrase(phrase: &str) -> Result<()> {
        bip39::Mnemonic::parse(phrase.trim())
            .map_err(|e| format!("invalid recovery phrase: {e}"))?;
        Ok(())
    }

    pub fn card(&self, name: Option<String>) -> ContactCard {
        ContactCard {
            userid: self.userid.clone(),
            name,
            recipient_public: self.recipient.public.clone(),
            signer_public: self.signer.public.clone(),
        }
    }

    pub fn encode_card(card: &ContactCard) -> String {
        let json = serde_json::to_vec(card).expect("card json");
        b64u_encode(&json)
    }

    pub fn decode_card(encoded: &str) -> Result<ContactCard> {
        let raw = b64u_decode_strict(encoded.trim()).map_err(|e| e.to_string())?;
        let card: ContactCard = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        let expect = derive_userid(&card.signer_public, &card.recipient_public);
        if expect != card.userid {
            return Err("card userid does not match keys".into());
        }
        Ok(card)
    }

    // Ed25519-only signature (mailbox auth) using signer seed.
    pub fn ed_sign(&self, msg: &[u8]) -> Vec<u8> {
        use ed25519_dalek::{Signer as _, SigningKey};
        let seed: [u8; 32] = self.signer.secret.ed25519_seed.as_slice().try_into().unwrap();
        SigningKey::from_bytes(&seed).sign(msg).to_bytes().to_vec()
    }

    pub fn ed_public_b64(&self) -> String {
        b64u_encode(&self.signer.public.ed25519)
    }
}

pub fn ed_verify(pubkey_b64: &str, msg: &[u8], sig_b64: &str) -> Result<()> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let pub_raw = b64u_decode_strict(pubkey_b64).map_err(|e| e.to_string())?;
    let sig_raw = b64u_decode_strict(sig_b64).map_err(|e| e.to_string())?;
    let pk: [u8; 32] = pub_raw.as_slice().try_into().map_err(|_| "bad ed pubkey")?;
    let sig_arr: [u8; 64] = sig_raw.as_slice().try_into().map_err(|_| "bad ed sig")?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "bad ed pubkey")?;
    vk.verify(msg, &Signature::from_bytes(&sig_arr))
        .map_err(|_| "signature verification failed".to_string())
}
