<?php

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

function keys(): void
{
    openssl_pkey_new(["private_key_bits" => 2048]); // marker: php-rsa
    openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]); // marker: php-ec
    openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_DSA]); // marker: php-dsa
    openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_DH]); // marker: php-dh
    sodium_crypto_sign_keypair(); // marker: php-ed25519
    sodium_crypto_box_keypair(); // marker: php-x25519
}

function wrap(string $secret, $publicKey): string
{
    openssl_public_encrypt($secret, $sealed, $publicKey); // marker: php-rsa-encrypt
    return $sealed;
}

function tokens(array $payload, $key, string $token): void
{
    JWT::encode($payload, $key, 'RS256'); // marker: php-jwt-rs256
    JWT::decode($token, new Key($key, 'ES256')); // marker: php-jwt-es256
    JWT::encode($payload, $key, 'HS256'); // marker: neg-php-hs256
}

function digests(string $data): void
{
    md5($data); // marker: php-md5
    sha1($data); // marker: php-sha1
    hash('md5', $data); // marker: php-hash-md5
    hash('sha256', $data); // marker: neg-php-sha256
}
