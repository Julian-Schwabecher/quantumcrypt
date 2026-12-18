const crypto = require("crypto");
const jwt = require("jsonwebtoken");

function keys(callback) {
  crypto.generateKeyPair("rsa-pss", { modulusLength: 3072 }, callback); // marker: js-rsa-pss
  crypto.generateKeyPairSync("ec", { publicKeyEncoding: { type: "spki", format: "pem" } }); // marker: js-ec-unnamed
  crypto.generateKeyPairSync("ed25519"); // marker: js-ed25519
  crypto.generateKeyPairSync("x25519"); // marker: js-x25519
  crypto.createDiffieHellman(2048); // marker: js-dh
  crypto.createECDH("secp384r1"); // marker: js-ecdh
  crypto.publicEncrypt(publicKey, Buffer.from("secret")); // marker: js-rsa-encrypt
  crypto.createSign("RSA-SHA256"); // marker: js-create-sign
  crypto.createHmac("sha1", "key"); // marker: js-hmac-sha1
  crypto.createHmac("sha256", "key"); // marker: neg-js-hmac-sha256
  crypto.createHash("sha256"); // marker: neg-js-sha256
}

function tokens(token, payload, key) {
  jwt.sign(payload, key, { algorithm: "ES384", expiresIn: "1h" }); // marker: js-jwt-es384
  jwt.verify(token, key, { algorithms: ["PS256"] }); // marker: js-jwt-ps256
  jwt.sign(payload, key, { algorithm: "HS256" }); // marker: neg-js-hs256
}

function server(tls, options) {
  return tls.createServer({ minVersion: "TLSv1.1", key: options.key }); // marker: js-tls11
}
