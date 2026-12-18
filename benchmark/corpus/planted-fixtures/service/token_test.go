package service

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestToken(t *testing.T) {
	rsa.GenerateKey(rand.Reader, 2048) // marker: fixture-go-rsa
}
