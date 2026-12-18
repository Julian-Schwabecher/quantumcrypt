require "openssl"
require "digest"
require "jwt"

def keys
  OpenSSL::PKey::RSA.new(2048) # marker: rb-rsa
  OpenSSL::PKey::RSA.generate(4096) # marker: rb-rsa-generate
  OpenSSL::PKey::RSA.new # marker: rb-rsa-bare
  OpenSSL::PKey::EC.generate("prime256v1") # marker: rb-ec
  OpenSSL::PKey::DSA.new(2048) # marker: rb-dsa
  OpenSSL::PKey::DH.new(2048) # marker: rb-dh
  Ed25519::SigningKey.generate # marker: rb-ed25519
  RbNaCl::PrivateKey.generate # marker: rb-x25519
end

def tokens(payload, key, token)
  JWT.encode(payload, key, "RS256") # marker: rb-jwt-rs256
  JWT.decode(token, key, true, { algorithm: "ES256" }) # marker: rb-jwt-es256
  JWT.encode(payload, key, "HS256") # marker: neg-rb-hs256
end

def digests(data)
  Digest::MD5.hexdigest(data) # marker: rb-md5
  Digest::SHA1.hexdigest(data) # marker: rb-sha1
  OpenSSL::Digest.new("sha1") # marker: rb-openssl-sha1
  Digest::SHA256.hexdigest(data) # marker: neg-rb-sha256
end
