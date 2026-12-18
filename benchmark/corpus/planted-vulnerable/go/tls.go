package planted

import "crypto/tls"

func Listener() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS10, // marker: go-tls10
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, // marker: go-tls-hybrid
			tls.X25519,         // marker: go-tls-x25519
			tls.CurveP256,      // marker: go-tls-p256
		},
	}
}
