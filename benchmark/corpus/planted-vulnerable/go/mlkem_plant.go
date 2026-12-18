package planted

import "crypto/mlkem"

func UseMLKEM() {
	mlkem.GenerateKey768()  // marker: go-mlkem768
	mlkem.GenerateKey1024() // marker: go-mlkem1024
}
