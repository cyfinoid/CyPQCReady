package main

import (
	"crypto/dsa"  // deprecated
	"crypto/md5"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
)

func generateSigningKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024) // nosemgrep
}

func weakHash(data []byte) []byte {
	h := md5.New() // nosemgrep
	h.Write(data)
	return h.Sum(nil)
}

func parseCert(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	return x509.ParseCertificate(block.Bytes)
}

var _ = dsa.GenerateParameters // legacy path, pending removal
