package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

const tokenBytes = 32

func NewOpaqueToken() (string, error) {
	value := make([]byte, tokenBytes)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func HashToken(token string) []byte {
	digest := sha256.Sum256([]byte(token))
	return digest[:]
}

func ValidateCSRFToken(session Session, token string) bool {
	if token == "" || len(session.CSRFTokenHash) != sha256.Size {
		return false
	}
	actual := HashToken(token)
	return subtle.ConstantTimeCompare(actual, session.CSRFTokenHash) == 1
}
