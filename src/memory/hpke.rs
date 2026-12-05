//! Hybrid post-quantum HPKE for sealing memory exports.
//!
//! This implements the `MLKEM768-X25519` KEM (codepoint 0x647a) from
//! `draft-ietf-hpke-pq` and the concrete construction in
//! `draft-irtf-cfrg-concrete-hybrid-kems` (identical to X-Wing), plus the
//! RFC 9180 base-mode key schedule. The KEM combiner is
//! `SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")`, and the randomness
//! used for deterministic encapsulation is split as the first 32 bytes for
//! ML-KEM and the last 32 bytes for the X25519 ephemeral key.
//!
//! The implementation is checked against the IETF test vectors in the tests
//! below. It is not independently audited; see docs/post-quantum.md.

use anyhow::{bail, Context, Result};
use hkdf::Hkdf;
use ml_kem::{array::Array, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use rand::RngCore;
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroize;

/// KEM codepoint for MLKEM768-X25519 (draft-ietf-hpke-pq).
pub const KEM_ID: u16 = 0x647a;
pub const KEM_SK_LEN: usize = 32;
pub const KEM_PK_LEN: usize = 1216;
pub const KEM_CT_LEN: usize = 1120;
pub const KEM_SS_LEN: usize = 32;

const MLKEM_PK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const X_LEN: usize = 32;
const COMBINER_LABEL: &[u8] = b"\\.//^\\";

/// HPKE KDF codepoint for HKDF-SHA256 (RFC 9180).
pub const KDF_HKDF_SHA256: u16 = 0x0001;
/// HPKE AEAD codepoint for AES-256-GCM (RFC 9180).
pub const AEAD_AES_256_GCM: u16 = 0x0002;
/// HPKE AEAD codepoint for ChaCha20Poly1305 (test vectors only).
#[cfg(test)]
pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;

fn hpke_suite_id(kdf: u16, aead: u16) -> Vec<u8> {
    let mut id = b"HPKE".to_vec();
    id.extend_from_slice(&KEM_ID.to_be_bytes());
    id.extend_from_slice(&kdf.to_be_bytes());
    id.extend_from_slice(&aead.to_be_bytes());
    id
}

fn shake256(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.read(&mut out);
    out
}

/// Generates a random hybrid key pair (X-Wing `GenerateKeyPair`): a random
/// 32-byte secret, expanded to the 1216-byte public key.
///
/// Keys derived from input keying material (`DeriveKeyPair` in
/// draft-ietf-hpke-pq) are deliberately not provided: the draft's
/// `LabeledDerive` encoding did not reproduce the published test-vector keys.
pub fn generate_key_pair() -> Result<([u8; KEM_SK_LEN], Vec<u8>)> {
    let mut sk = [0u8; KEM_SK_LEN];
    rand::rngs::OsRng.fill_bytes(&mut sk);
    let (_, _, pk) = expand_secret_key(&sk);
    Ok((sk, pk))
}

/// Expands the 32-byte secret into `(ml_kem_seed, x25519_secret, pk)`.
fn expand_secret_key(
    sk: &[u8; KEM_SK_LEN],
) -> (Array<u8, ml_kem::array::typenum::U64>, [u8; X_LEN], Vec<u8>) {
    let mut expanded = shake256(&[sk], 96);
    let seed = Array::try_from(&expanded[0..64]).expect("64-byte seed");
    let mut sk_x = [0u8; X_LEN];
    sk_x.copy_from_slice(&expanded[64..96]);
    expanded.zeroize();

    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    let pk_m = dk.encapsulation_key().to_bytes();
    let pk_x = XPublicKey::from(&StaticSecret::from(sk_x));
    let mut pk = Vec::with_capacity(KEM_PK_LEN);
    pk.extend_from_slice(pk_m.as_slice());
    pk.extend_from_slice(pk_x.as_bytes());
    (seed, sk_x, pk)
}

fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; KEM_SS_LEN] {
    let mut hasher = Sha3_256::new();
    for part in [ss_m, ss_x, ct_x, pk_x, COMBINER_LABEL] {
        Digest::update(&mut hasher, part);
    }
    let mut out = [0u8; KEM_SS_LEN];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Deterministic encapsulation with 64 bytes of randomness.
/// Public so that the test vectors can drive it; production code uses
/// [`encapsulate`].
pub fn encapsulate_derand(pk: &[u8], eseed: &[u8; 64]) -> Result<(Vec<u8>, [u8; KEM_SS_LEN])> {
    if pk.len() != KEM_PK_LEN {
        bail!("public key must be {KEM_PK_LEN} bytes");
    }
    let pk_m_bytes = &pk[..MLKEM_PK_LEN];
    let pk_x_bytes = &pk[MLKEM_PK_LEN..];

    let key = Array::try_from(pk_m_bytes).context("ML-KEM public key encoding")?;
    let ek = EncapsulationKey::<MlKem768>::new(&key).context("invalid ML-KEM public key")?;
    let mut m = Array::<u8, ml_kem::array::typenum::U32>::default();
    m.as_mut_slice().copy_from_slice(&eseed[..32]);
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&m);

    let mut ek_x = [0u8; X_LEN];
    ek_x.copy_from_slice(&eseed[32..]);
    let ephemeral = StaticSecret::from(ek_x);
    let ct_x = XPublicKey::from(&ephemeral);
    let mut pk_x = [0u8; X_LEN];
    pk_x.copy_from_slice(pk_x_bytes);
    let ss_x = ephemeral.diffie_hellman(&XPublicKey::from(pk_x));
    ek_x.zeroize();

    let ss = combiner(
        ss_m.as_slice(),
        ss_x.as_bytes(),
        ct_x.as_bytes(),
        pk_x_bytes,
    );
    let mut ct = Vec::with_capacity(KEM_CT_LEN);
    ct.extend_from_slice(ct_m.as_slice());
    ct.extend_from_slice(ct_x.as_bytes());
    Ok((ct, ss))
}

/// Encapsulates to a recipient public key using fresh randomness.
pub fn encapsulate(pk: &[u8]) -> Result<(Vec<u8>, [u8; KEM_SS_LEN])> {
    let mut eseed = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut eseed);
    let result = encapsulate_derand(pk, &eseed);
    eseed.zeroize();
    result
}

/// Decapsulates a ciphertext with the 32-byte secret key.
pub fn decapsulate(sk: &[u8; KEM_SK_LEN], ct: &[u8]) -> Result<[u8; KEM_SS_LEN]> {
    if ct.len() != KEM_CT_LEN {
        bail!("ciphertext must be {KEM_CT_LEN} bytes");
    }
    let (seed, sk_x, pk) = expand_secret_key(sk);
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    let ct_m_bytes = &ct[..MLKEM_CT_LEN];
    let ct_x = &ct[MLKEM_CT_LEN..];

    let ct_m = Array::try_from(ct_m_bytes).context("ML-KEM ciphertext encoding")?;
    let ss_m = dk.decapsulate(&ct_m);

    let mut pk_x = [0u8; X_LEN];
    pk_x.copy_from_slice(&pk[MLKEM_PK_LEN..]);
    let mut ct_x_arr = [0u8; X_LEN];
    ct_x_arr.copy_from_slice(ct_x);
    let ss_x = StaticSecret::from(sk_x).diffie_hellman(&XPublicKey::from(ct_x_arr));
    Ok(combiner(ss_m.as_slice(), ss_x.as_bytes(), ct_x, &pk_x))
}

/// RFC 9180 `LabeledExtract` / `LabeledExpand` over HKDF-SHA256.
fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    let mut labeled = b"HPKE-v1".to_vec();
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled);
    prk.to_vec()
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let mut labeled_info = (len as u16).to_be_bytes().to_vec();
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| anyhow::anyhow!("invalid HKDF PRK"))?;
    let mut out = vec![0u8; len];
    hk.expand(&labeled_info, &mut out)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
    Ok(out)
}

/// RFC 9180 base-mode key schedule. Returns `(key, base_nonce)`.
pub fn key_schedule(
    shared_secret: &[u8],
    info: &[u8],
    kdf: u16,
    aead: u16,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if kdf != KDF_HKDF_SHA256 {
        bail!("unsupported HPKE KDF {kdf:#06x}");
    }
    let suite = hpke_suite_id(kdf, aead);
    let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
    let mut context = vec![0u8]; // mode_base
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = labeled_extract(&suite, shared_secret, b"secret", b"");
    let key = labeled_expand(&suite, &secret, b"key", &context, 32)?;
    let nonce = labeled_expand(&suite, &secret, b"base_nonce", &context, 12)?;
    Ok((key, nonce))
}

/// Result of sealing a message to a recipient.
pub struct Sealed {
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Encrypts `plaintext` to recipient `pk` in HPKE base mode with AES-256-GCM.
pub fn seal(pk: &[u8], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
    let (enc, ss) = encapsulate(pk)?;
    let (key, nonce) = key_schedule(&ss, info, KDF_HKDF_SHA256, AEAD_AES_256_GCM)?;
    let ciphertext = aead_seal(AEAD_AES_256_GCM, &key, &nonce, aad, plaintext)?;
    Ok(Sealed { enc, ciphertext })
}

/// Decrypts a message sealed to our secret key.
pub fn open(
    sk: &[u8; KEM_SK_LEN],
    info: &[u8],
    aad: &[u8],
    enc: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let ss = decapsulate(sk, enc)?;
    let (key, nonce) = key_schedule(&ss, info, KDF_HKDF_SHA256, AEAD_AES_256_GCM)?;
    aead_open(AEAD_AES_256_GCM, &key, &nonce, aad, ciphertext)
}

fn aead_seal(aead: u16, key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let payload = Payload { msg: pt, aad };
    let out = match aead {
        AEAD_AES_256_GCM => aes_gcm::Aes256Gcm::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("bad key"))?
            .encrypt(aes_gcm::Nonce::from_slice(nonce), payload),
        #[cfg(test)]
        AEAD_CHACHA20_POLY1305 => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("bad key"))?
            .encrypt(chacha20poly1305::Nonce::from_slice(nonce), payload),
        other => bail!("unsupported HPKE AEAD {other:#06x}"),
    };
    out.map_err(|_| anyhow::anyhow!("HPKE seal failed"))
}

fn aead_open(aead: u16, key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let payload = Payload { msg: ct, aad };
    let out = match aead {
        AEAD_AES_256_GCM => aes_gcm::Aes256Gcm::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("bad key"))?
            .decrypt(aes_gcm::Nonce::from_slice(nonce), payload),
        #[cfg(test)]
        AEAD_CHACHA20_POLY1305 => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("bad key"))?
            .decrypt(chacha20poly1305::Nonce::from_slice(nonce), payload),
        other => bail!("unsupported HPKE AEAD {other:#06x}"),
    };
    out.map_err(|_| anyhow::anyhow!("HPKE open failed: wrong key or tampered export"))
}
#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Vector: draft-ietf-hpke-pq-05 / hpke-pq test-vectors.json, MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305, mode 0.
    const SK_RM: &str = "b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be";
    const PK_RM: &str = "d3d102410970b8bab2984008669914490c95dea2c2ae331ca229aaf3609a6d5acbd60a9ecdd71cd462c08300c474e318b554675679b6d4e1bb1a76269a7a87e68335ba54593239290f35b65e5aa0d3352933339336e83260125e10ac21c97b40cff8385a18b2b7d62436377a13b00c27d22fea4176ff76ab80970ff0e26101c245b7c33dcaa420da8ab4df41b88985c6f3845e5a5364e7d7a74ae764c175bd462017cbbc5f684a7e4494391d050b83ba9ba66347774c707658c5cfe481a8c20efc670314d7569a4793625abfd6579435b31886f80924c88c9a4011a0c58b6fe85c5330ca27aa80ffcc58d3ac6a759897b44893bf8b520802b4d7d56bc24976ba32c070f0cc7fd88c19e958de0b8fe93a7669b5bb8cf80a88e6aa827924cb1659fe6177023611ddd30eb913ad8b2c08fc8209bb9719c61450518881ca5b12b8c73ba3c27824773b5ec6571df41b277555d9aa8f566444614a8473d3b1a5e997af066ae1f355338302952281c82ba94f50a22e9ba55a56193d1a3f4b5365f7eb2ca81cb4573c33d1d9861cac8d4cf327c0393ab0c0b02572bbc3821bedb45d40257e1f7643796786fcf50126eb136b35737794168a15643973639f6b6f3dd945d3ac6a5ab96e5d4b8fdcc54809053828610ee3a56bf4c84447147a9ca5745d5c05e3d9cfa659bb4c4c8f2e006826c27633a120c32151deaa2a98bc9578232b518604a5186fc7ac6a1e594b09106418eb1aa1ec6b44fabeae5105d75531b9279b07f6277ab297a5ea77d2383154bcb9db8a08fbb10522987d63c99958a774160333f5f208567a311464b59ebb8cc8375a1f02470de68bad55c8e5184c8c4a0dcd45bfb59995f4c48ecf947896126830818aca48c0749c057b6591d381922d8bb593e09d4bb7b6b046179c16a1d6b4149fb1cee31b6b9a015cca526cfac8bf060c699e751c9456c26d832d58926032bb78ffa44d0d024f7a417e1b452f1f779d49c86e0784ab97686acb025c90f9893cc13bfc9186f0e9946ba498eb15a6684828bc0ca91482ce91dc4c12d0ce4b936e2556aebdc48cede6adcc066e78895086b49316725d9a0987ca75a7e00b0bbe909397389fead7a8ff73bf94bb4272b27b9354bdbf3777a978024d074a45077ed0435b8b845e4481139b39ad1276973fd1cd8b1cc6e27b16998a7d6295c98347998d6669b15270dba7c098f16136015bd3b1c5897b1312f230e49bc07476cf4deb5bf0c971d5ac37f980283940c4e52999c549aed09681a7f350f5a1bb1dd5a3b8837a22d506eb2029146817ec955d9dbc2939514ecf468c4eeb85198230effac612fb73348b42bcb9b27d9816a16596fb3618e71bcc321a4523a66ca248ac032c06b9e24cb084c59bc489868639ae7533f8f03a4eeb56f8a3568f687f38f83fbe163673eb76275b79d7f32a9109c30eaa96a0f622503c0337801fd9b2007603ce73c0378b250c35b634b6c8ac2cec1fbb24561a7a7812e77b4844bf9c6a299b409303c85199ca5dc6eac4e4f85ff10a464d96c71382760af67fdf006c4eb6b627861d5bf1978588c02825ac70206274742af05a0dd136c2d465ac90b4293d05381d5911dcf48a878a6cf8d971d62c14700867e91dd050f85d68c32e227e5be68d3de029608179f6f83b95e5deb6263fc01c80641763ebe08e7add5686b0ed1d1e7053982aa616130939d0a09462df7dc74d05";
    const ENC: &str = "ab354dd589f74ee0eab7718a630cbec5df1d09058e177cd6dd141d883450ddd70c050d88bed3d07cce23415cab411108cc30906482a71adcb134a56e978a6152a8e063b24acd1534f264f10458152a9ed4f1f32b3d480c4f2453b7fdea7720146b3ee92cf8a13a4840076f68c911c65fa3db5053fb0aabf79e64cd5e7aa71b2b9641e713ec7df552e17d5020f8721ee449b42c888e2a3f87cfd96e3a98c3e7c4cd8f647f899570f596bf17d2b6fa2cad19706d9cc3cf09493e1c7ffa0eb2a4559ae1d940fdbef97bed383e6ccfdb448d9f1a81805166b32c2af2e16878c6dc46ab43323ed9c136b925239782e3c329c31a5cf2a80faf025a80766e244605c27afe4b624d9d8ca99b6ef5439ed1ad044b518c434385acd49f1369ded6624a2832a571ccdd70d08b3c04cb1cd3136166f9a485f536f69ec66f0293e840025ccaac42f8e5f7c9cb818076c272797047f5e50c1e9f1dab81cfb48fe4c4998b2427f009702b145f34ad8dbc3e7ad4e4023057ba31cd02c4c0545ebf71eb02533e8eaa2b2f2690ee1407bf1f66dc5f4d836c45b82f10b720df72d237488a9af1b6dfb4741fd613379c2e211e77f7fae6b3734ad81de2d452005334857c4a3cbc82afc7428fe510495969b296d24e1a7431f557d48578cf92ae86c0392f0ba73755a9e5465c8e3495e4cd2a82d463244341e39414e26c9b242f31d2cf0e46b2aeb11dd5e56ec44834350d151344229e410faff2b2ace5c9b3fa12571db1d28da2c7133492781dac41b7a7e2bac2260fd12f56939033587824c9dfb17d41b3bceea53763193abe0c7c184d5de161ef5312f31fab42478c9a193b868e4d29b2b7624f3ebe740f393d03d843cd5327286a579fd2a6e37aca5b64f9316115d612c7781e704ea7d182701c5019975cad14fbf4ab3904d4a35acaf0be32d716a1ef5d7188fc418ae9e60744325a3e8001655b756df94c24031c3ce32bd90c0ecdac52ca140fdad7f44d04bd0a7e2a726c54cf9793f8784a23296f65da3fd1cbc18300d503c5b27be99b9b0e32d20b3614dc8a999f30c2779dd7886cfd486dc1c93ebcf517b5210a4359d9fa1805381f0f2261ff47de01de555d98bc1a30dda557a83007b61636abaf9041f96890f0f565eefc45859fbcd32d91b203215541227a4fcc3d95be2ddb0702878caa20f2da62c4ff9fe33af591ba1ec241fbe2208e0480f8b1cca1679c096f8f5a02a33e9df445b3274ac112b43d51510135cd3f532a3379e90bb7f0cb43717e90555bb1a80924cc69577455687cceb9b1610c05839541e87ad83d79ef3ff24ace1934cfbe989691959d93ac48c716b672b370dd4c144ca1e32508707a6ef8aa29b55759b3d054c56bee1baa6f41b84b9fc3fd681a1a1528eac578141529836a29dda1501a49ba2455367256d2fe6f74ebb74ef9a49a94a4c6cd1dd09810f0e9bffa69dd8c94d226d0b2977b11a35382888961004a44c60fd602e9ff4271287e9240ba96146515b9db9da60375aeeafeac1eeb764faebacd197df27817c35fe4c5c802e43349d7bc95c8b40c001449d3251c1d92ff6d5c3b08c4b27c";
    const SHARED_SECRET: &str = "e059d39125d1f09a7232413a13ec5cb18a37417675442c962700d59da46d105a";
    const INFO: &str =
        "34663634363532303666366532303631323034373732363536333639363136653230353537323665";
    const KEY: &str = "100a6260ae1a2660dd575fd4f8bf8ebddda22b8bdb0f1bca9fcb26c0aa12418e";
    const BASE_NONCE: &str = "b55542ef5c7fc75d075bbfde";
    const AAD0: &str = "436f756e742d30";
    const PT0: &str = "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739";
    const CT0: &str = "a4ab74475a498ed725f685421f67c09a4783fe76f67bd251e1e73db8eb1452dfad4df3c6453f7edecc7bb055dde561e2efd54d73a3d4f1f2f02eac90ba1e9b84ded66d43aee6393524db";
    const NONCE0: &str = "b55542ef5c7fc75d075bbfde";

    #[test]
    fn expands_vector_secret_to_public_key() {
        let sk: [u8; 32] = hex(SK_RM).try_into().unwrap();
        let (_, _, pk) = expand_secret_key(&sk);
        assert_eq!(pk, hex(PK_RM));
    }

    #[test]
    fn decapsulates_vector_ciphertext() {
        let sk: [u8; 32] = hex(SK_RM).try_into().unwrap();
        let ss = decapsulate(&sk, &hex(ENC)).unwrap();
        assert_eq!(ss.to_vec(), hex(SHARED_SECRET));
    }

    #[test]
    fn key_schedule_matches_vector() {
        let (key, nonce) = key_schedule(
            &hex(SHARED_SECRET),
            &hex(INFO),
            KDF_HKDF_SHA256,
            AEAD_CHACHA20_POLY1305,
        )
        .unwrap();
        assert_eq!(key, hex(KEY));
        assert_eq!(nonce, hex(BASE_NONCE));
    }

    #[test]
    fn opens_vector_ciphertext() {
        let key = hex(KEY);
        let nonce = hex(NONCE0);
        let pt = aead_open(AEAD_CHACHA20_POLY1305, &key, &nonce, &hex(AAD0), &hex(CT0)).unwrap();
        assert_eq!(pt, hex(PT0));
    }

    #[test]
    fn seal_then_open_round_trip() {
        let (sk, pk) = generate_key_pair().unwrap();
        let sealed = seal(&pk, b"export-v1", b"agent|ns|key", b"memory export payload").unwrap();
        assert_eq!(sealed.enc.len(), KEM_CT_LEN);
        let pt = open(
            &sk,
            b"export-v1",
            b"agent|ns|key",
            &sealed.enc,
            &sealed.ciphertext,
        )
        .unwrap();
        assert_eq!(pt, b"memory export payload");
    }

    #[test]
    fn wrong_recipient_or_tampering_fails() {
        let (_sk, pk) = generate_key_pair().unwrap();
        let (other_sk, _) = generate_key_pair().unwrap();
        let sealed = seal(&pk, b"info", b"aad", b"secret").unwrap();
        assert!(open(&other_sk, b"info", b"aad", &sealed.enc, &sealed.ciphertext).is_err());

        let (sk, pk2) = generate_key_pair().unwrap();
        let sealed = seal(&pk2, b"info", b"aad", b"secret").unwrap();
        assert!(open(
            &sk,
            b"info",
            b"aad-changed",
            &sealed.enc,
            &sealed.ciphertext
        )
        .is_err());
    }
}
