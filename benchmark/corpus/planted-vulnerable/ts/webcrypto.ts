export async function webKeys(data: ArrayBuffer, key: CryptoKey): Promise<void> {
  await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign"]); // marker: ts-web-rsassa
  await crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt"]); // marker: ts-web-oaep
  await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]); // marker: ts-web-ecdh
  await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data); // marker: ts-web-ecdsa
  await crypto.subtle.generateKey("Ed25519", true, ["sign"]); // marker: ts-web-ed25519
  await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]); // marker: neg-ts-web-aes
}

export function header(): object {
  return { alg: "RS512", typ: "JWT" }; // marker: ts-jose-rs512
}
