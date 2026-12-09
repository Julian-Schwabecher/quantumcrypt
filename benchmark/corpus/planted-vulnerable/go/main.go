package planted

import (
	"crypto/des"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
)

func Run() {
	curve := elliptic.P256()                     // marker: go-p256
	rsa.GenerateKey(rand.Reader, 2048)           // marker: go-rsa
	ecdsa.GenerateKey(curve, rand.Reader)        // marker: go-ecdsa
	ed25519.GenerateKey(rand.Reader)             // marker: go-ed25519
	md5.New()                                    // marker: go-md5
	sha1.New()                                   // marker: go-sha1
	des.NewTripleDESCipher(make([]byte, 24))     // marker: go-3des
	_, _ = rsa.SignPKCS1v15(rand.Reader, nil, 0, nil) // marker: go-rsa-sign
}
