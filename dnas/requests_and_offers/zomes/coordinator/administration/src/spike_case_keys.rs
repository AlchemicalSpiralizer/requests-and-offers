//! SPIKE, not for merging (stewarding step 4c-0, 21 December 2026).
//!
//! Proves on Holochain 0.7 that a case's content can be encrypted once with a key made
//! in the zome, and that key wrapped for each recipient under a key derived from BOTH a
//! post-quantum ML-KEM-768 shared secret and a classical X25519 box from Lair, so an
//! attacker must break both. Content is encrypted in the zome (XChaCha20-Poly1305), so
//! Lair's per-call size cap does not apply.
//!
//! Spike shortcuts, stated: the ML-KEM private key is returned to the caller and passed
//! back in, where the real build keeps it on the device; nothing is stored on the chain.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hdk::prelude::*;
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::Sha256;

type Ek = <MlKem768 as KemCore>::EncapsulationKey;
type Dk = <MlKem768 as KemCore>::DecapsulationKey;

const INFO: &[u8] = b"requests-and-offers case key wrap v0";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SpikeKeys {
  pub x25519: X25519PubKey,
  pub ek: Vec<u8>,
  /// Spike only: the real build never lets this leave the device.
  pub dk: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Recipient {
  pub x25519: X25519PubKey,
  pub ek: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Wrap {
  pub recipient_x25519: X25519PubKey,
  pub sender_x25519: X25519PubKey,
  pub kem_ciphertext: Vec<u8>,
  pub boxed_secret: XSalsa20Poly1305EncryptedData,
  pub nonce: Vec<u8>,
  pub wrapped_key: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Sealed {
  pub nonce: Vec<u8>,
  pub ciphertext: Vec<u8>,
  pub wraps: Vec<Wrap>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SealInput {
  pub content: Vec<u8>,
  pub me_x25519: X25519PubKey,
  pub recipients: Vec<Recipient>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct OpenInput {
  pub sealed: Sealed,
  pub my_x25519: X25519PubKey,
  pub dk: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct RewrapInput {
  pub sealed: Sealed,
  pub my_x25519: X25519PubKey,
  pub dk: Vec<u8>,
  pub to: Recipient,
}

fn err(what: &str) -> WasmError {
  wasm_error!(WasmErrorInner::Guest(format!("spike: {what}")))
}

fn rng() -> ExternResult<ChaCha20Rng> {
  let seed: [u8; 32] = random_bytes(32)?.as_ref().try_into().map_err(|_| err("seed"))?;
  Ok(ChaCha20Rng::from_seed(seed))
}

fn random<const N: usize>() -> ExternResult<[u8; N]> {
  random_bytes(N as u32)?.as_ref().try_into().map_err(|_| err("random"))
}

fn derive(kem_secret: &[u8], box_secret: &[u8]) -> ExternResult<[u8; 32]> {
  let mut ikm = Vec::with_capacity(64);
  ikm.extend_from_slice(kem_secret);
  ikm.extend_from_slice(box_secret);
  let mut out = [0u8; 32];
  Hkdf::<Sha256>::new(None, &ikm).expand(INFO, &mut out).map_err(|_| err("hkdf"))?;
  Ok(out)
}

fn seal_with(key: &[u8; 32], plain: &[u8]) -> ExternResult<(Vec<u8>, Vec<u8>)> {
  let nonce: [u8; 24] = random()?;
  let cipher = XChaCha20Poly1305::new(key.into());
  let ct = cipher.encrypt(XNonce::from_slice(&nonce), plain).map_err(|_| err("encrypt"))?;
  Ok((nonce.to_vec(), ct))
}

fn open_with(key: &[u8; 32], nonce: &[u8], ct: &[u8]) -> ExternResult<Vec<u8>> {
  if nonce.len() != 24 {
    return Err(err("nonce length"));
  }
  XChaCha20Poly1305::new(key.into())
    .decrypt(XNonce::from_slice(nonce), ct)
    .map_err(|_| err("decrypt failed"))
}

fn wrap_for(content_key: &[u8; 32], me: &X25519PubKey, to: &Recipient) -> ExternResult<Wrap> {
  let ek_bytes = to.ek.as_slice().try_into().map_err(|_| err("encapsulation key length"))?;
  let ek = Ek::from_bytes(ek_bytes);
  let (kem_ct, kem_secret) = ek.encapsulate(&mut rng()?).map_err(|_| err("encapsulate"))?;
  let box_secret: [u8; 32] = random()?;
  let boxed_secret = x_25519_x_salsa20_poly1305_encrypt(
    me.clone(),
    to.x25519.clone(),
    XSalsa20Poly1305Data::from(box_secret.to_vec()),
  )?;
  let wrap_key = derive(kem_secret.as_slice(), &box_secret)?;
  let (nonce, wrapped_key) = seal_with(&wrap_key, content_key)?;
  Ok(Wrap {
    recipient_x25519: to.x25519.clone(),
    sender_x25519: me.clone(),
    kem_ciphertext: kem_ct.as_slice().to_vec(),
    boxed_secret,
    nonce,
    wrapped_key,
  })
}

fn unwrap_key(sealed: &Sealed, me: &X25519PubKey, dk: &[u8]) -> ExternResult<[u8; 32]> {
  let wrap = sealed
    .wraps
    .iter()
    .find(|w| &w.recipient_x25519 == me)
    .ok_or_else(|| err("no wrap for me"))?;
  let dk_bytes = dk.try_into().map_err(|_| err("decapsulation key length"))?;
  let dk = Dk::from_bytes(dk_bytes);
  let ct: Ciphertext<MlKem768> =
    wrap.kem_ciphertext.as_slice().try_into().map_err(|_| err("kem ciphertext length"))?;
  // ML-KEM never fails to decapsulate: a wrong key or tampered ciphertext yields a
  // different secret, and the authenticated decrypt below is what refuses it.
  let kem_secret = dk.decapsulate(&ct).map_err(|_| err("decapsulate"))?;
  let box_secret = x_25519_x_salsa20_poly1305_decrypt(
    me.clone(),
    wrap.sender_x25519.clone(),
    wrap.boxed_secret.clone(),
  )?
  .ok_or_else(|| err("box did not open"))?;
  let wrap_key = derive(kem_secret.as_slice(), box_secret.as_ref())?;
  let key = open_with(&wrap_key, &wrap.nonce, &wrap.wrapped_key)?;
  key.as_slice().try_into().map_err(|_| err("content key length"))
}

#[hdk_extern]
pub fn spike_keys(_: ()) -> ExternResult<SpikeKeys> {
  let x25519 = create_x25519_keypair()?;
  let (dk, ek) = MlKem768::generate(&mut rng()?);
  Ok(SpikeKeys {
    x25519,
    ek: ek.as_bytes().as_slice().to_vec(),
    dk: dk.as_bytes().as_slice().to_vec(),
  })
}

#[hdk_extern]
pub fn spike_seal(input: SealInput) -> ExternResult<Sealed> {
  let content_key: [u8; 32] = random()?;
  let (nonce, ciphertext) = seal_with(&content_key, &input.content)?;
  let wraps = input
    .recipients
    .iter()
    .map(|r| wrap_for(&content_key, &input.me_x25519, r))
    .collect::<ExternResult<Vec<_>>>()?;
  Ok(Sealed { nonce, ciphertext, wraps })
}

#[hdk_extern]
pub fn spike_open(input: OpenInput) -> ExternResult<Vec<u8>> {
  let key = unwrap_key(&input.sealed, &input.my_x25519, &input.dk)?;
  open_with(&key, &input.sealed.nonce, &input.sealed.ciphertext)
}

#[hdk_extern]
pub fn spike_rewrap(input: RewrapInput) -> ExternResult<Sealed> {
  let key = unwrap_key(&input.sealed, &input.my_x25519, &input.dk)?;
  let mut sealed = input.sealed;
  sealed.wraps.push(wrap_for(&key, &input.my_x25519, &input.to)?);
  Ok(sealed)
}
