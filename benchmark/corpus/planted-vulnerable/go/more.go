package planted

import (
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"

	"golang.org/x/crypto/curve25519"
)

func More(priv *rsa.PrivateKey, ec *ecdsa.PrivateKey, ed ed25519.PrivateKey, msg []byte) {
	ecdsa.GenerateKey(elliptic.P384(), rand.Reader)                  // marker: go-ecdsa-p384
	_ = elliptic.P224()                                              // marker: go-p224
	_ = ecdh.P256()                                                  // marker: go-ecdh-p256
	_ = ecdh.X25519()                                                // marker: go-ecdh-x25519
	curve25519.X25519(nil, nil)                                      // marker: go-curve25519
	dsa.GenerateParameters(nil, rand.Reader, dsa.L2048N256)          // marker: go-dsa
	md5.Sum(msg)                                                     // marker: go-md5-sum
	sha1.Sum(msg)                                                    // marker: go-sha1-sum
	des.NewCipher(make([]byte, 8))                                   // marker: go-des
	rc4.NewCipher(make([]byte, 16))                                  // marker: go-rc4
	rsa.SignPSS(rand.Reader, priv, 0, msg, nil)                      // marker: go-rsa-pss
	rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, msg, nil) // marker: go-rsa-oaep
	ecdsa.SignASN1(rand.Reader, ec, msg)                             // marker: go-ecdsa-sign
	ed25519.Sign(ed, msg)                                            // marker: go-ed25519-sign
}
