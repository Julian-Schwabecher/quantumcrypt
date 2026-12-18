package planted

import "github.com/golang-jwt/jwt/v5"

func SignMore() {
	_ = jwt.SigningMethodPS384 // marker: go-jwt-ps384
	_ = jwt.SigningMethodES256 // marker: go-jwt-es256
	_ = jwt.SigningMethodEdDSA // marker: go-jwt-eddsa
	lookupBuiltinSignatureAlgorithm("RS256")     // marker: go-builtin-rs256
	lookupBuiltinSignatureAlgorithm("ES384")     // marker: go-builtin-es384
	lookupBuiltinSignatureAlgorithm("ML-DSA-65") // marker: go-builtin-mldsa
}
