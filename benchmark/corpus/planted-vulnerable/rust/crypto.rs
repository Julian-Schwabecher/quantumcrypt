use jsonwebtoken::{Algorithm, Header};
use ring::agreement;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair};
use rsa::RsaPrivateKey;
use sha1::{Digest, Sha1};

pub fn keys(rng: &mut impl rand::RngCore, pkcs8: &[u8]) {
    let _rsa = RsaPrivateKey::new(rng, 2048); // marker: rs-rsa
    let _ec = EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, rng); // marker: rs-ecdsa
    let _ed = Ed25519KeyPair::from_pkcs8(pkcs8); // marker: rs-ed25519
    let _x = x25519_dalek::EphemeralSecret::random_from_rng(rng); // marker: rs-x25519
    let _p = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, rng); // marker: rs-ecdh
    let _o = openssl::ec::EcKey::generate(&group); // marker: rs-eckey
}

pub fn tokens() -> Header {
    let _other = Header::new(Algorithm::ES384); // marker: rs-jwt-es384
    let _quiet = Header::new(Algorithm::HS256); // marker: neg-rs-hs256
    Header::new(Algorithm::RS256) // marker: rs-jwt-rs256
}

pub fn digests(data: &[u8]) {
    let _a = Sha1::new(); // marker: rs-sha1
    let _b = md5::compute(data); // marker: rs-md5
    let _c = sha2::Sha256::new(); // marker: neg-rs-sha256
}

pub fn post_quantum(rng: &mut impl rand::RngCore) {
    let _kem = MlKem768::generate(rng); // marker: rs-mlkem
    let _sig = MlDsa65::key_gen(rng); // marker: rs-mldsa
}
