package planted

import "github.com/golang-jwt/jwt/v5"

func Sign() {
	_ = jwt.SigningMethodRS256 // marker: go-jwt-rsa
}
