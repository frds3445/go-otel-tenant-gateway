package gateway

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
)

// Domain-separated AAD ensures ciphertext sealed by this service cannot be
// replayed across unrelated AES-256-GCM contexts sharing key rotation windows.
const (
	aadDomain      = "go-otel-tenant-gateway:v1"
	claimsWireSize = 28
	uuidStringLen  = 36
)

var (
	// ErrInvalidTenantUUID rejects non-canonical tenant identifiers before crypto or SQL use.
	ErrInvalidTenantUUID = errors.New("gateway: invalid canonical tenant uuid")
	// ErrMalformedToken indicates Base64URL decode failure, truncated payload, or GCM auth mismatch.
	ErrMalformedToken = errors.New("gateway: invalid or tampered tenant envelope")
	// ErrExpiredToken indicates the sealed token deadline has elapsed or was non-positive.
	ErrExpiredToken = errors.New("gateway: tenant session envelope expired")
	// ErrInsufficientScope indicates missing RBAC bitmask privileges for the target route.
	ErrInsufficientScope = errors.New("gateway: insufficient tenant scope bitmask")
	uuidHyphenIndices    = [4]int{8, 13, 18, 23}
)

// EnvelopeKey represents a 256-bit symmetric sealing key.
type EnvelopeKey [32]byte

// TenantClaims carries authenticated authorization state without unverified JSON deserialization.
type TenantClaims struct {
	TenantUUID  string
	ScopeMask   uint32
	ExpiresUnix int64
}

// VerifyContext bundles verification inputs under two positional parameters.
type VerifyContext struct {
	Key          EnvelopeKey
	NowUnix      int64
	RequiredMask uint32
}

func isASCIIHexByte(b byte) bool {
	if b >= '0' && b <= '9' {
		return true
	}
	if b >= 'a' && b <= 'f' {
		return true
	}
	return b >= 'A' && b <= 'F'
}

func hasUUIDHyphens(raw string) bool {
	if len(raw) != uuidStringLen {
		return false
	}
	for _, pos := range uuidHyphenIndices {
		if raw[pos] != '-' {
			return false
		}
	}
	return true
}

func isUUIDHyphenPos(idx int) bool {
	for _, pos := range uuidHyphenIndices {
		if idx == pos {
			return true
		}
	}
	return false
}

func extractUUIDHexChars(raw string) ([32]byte, bool) {
	var hexChars [32]byte
	if !hasUUIDHyphens(raw) {
		return hexChars, false
	}
	pos := 0
	for i := 0; i < uuidStringLen; i++ {
		if isUUIDHyphenPos(i) {
			continue
		}
		if !isASCIIHexByte(raw[i]) {
			return hexChars, false
		}
		hexChars[pos] = raw[i]
		pos++
	}
	return hexChars, pos == 32
}

func parseCanonicalUUIDBytes(raw string) ([16]byte, error) {
	var out [16]byte
	hexChars, ok := extractUUIDHexChars(raw)
	if !ok {
		return out, ErrInvalidTenantUUID
	}
	if _, err := hex.Decode(out[:], hexChars[:]); err != nil {
		return out, ErrInvalidTenantUUID
	}
	return out, nil
}

func formatCanonicalUUID(raw []byte) string {
	h := hex.EncodeToString(raw)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func newGCM(key EnvelopeKey) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encodeClaimsPayload(uuidBytes [16]byte, claims TenantClaims) [claimsWireSize]byte {
	var plain [claimsWireSize]byte
	copy(plain[0:16], uuidBytes[:])
	binary.BigEndian.PutUint32(plain[16:20], claims.ScopeMask)
	binary.BigEndian.PutUint64(plain[20:28], uint64(claims.ExpiresUnix))
	return plain
}

func decodeClaimsPayload(plain []byte) (TenantClaims, error) {
	if len(plain) != claimsWireSize {
		return TenantClaims{}, ErrMalformedToken
	}
	return TenantClaims{
		TenantUUID:  formatCanonicalUUID(plain[0:16]),
		ScopeMask:   binary.BigEndian.Uint32(plain[16:20]),
		ExpiresUnix: int64(binary.BigEndian.Uint64(plain[20:28])),
	}, nil
}

func decryptEnvelopeBytes(key EnvelopeKey, raw []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonceLen := gcm.NonceSize()
	if len(raw) != nonceLen+claimsWireSize+gcm.Overhead() {
		return nil, ErrMalformedToken
	}
	plain, err := gcm.Open(nil, raw[:nonceLen], raw[nonceLen:], []byte(aadDomain))
	if err != nil {
		return nil, ErrMalformedToken
	}
	return plain, nil
}

func validateVerifiedClaims(claims TenantClaims, ctx VerifyContext) error {
	if claims.ExpiresUnix <= 0 {
		return ErrExpiredToken
	}
	if claims.ExpiresUnix <= ctx.NowUnix {
		return ErrExpiredToken
	}
	if (claims.ScopeMask & ctx.RequiredMask) != ctx.RequiredMask {
		return ErrInsufficientScope
	}
	return nil
}

// SealTenantToken seals fixed-width binary claims inside an authenticated AES-256-GCM token.
func SealTenantToken(key EnvelopeKey, claims TenantClaims) (string, error) {
	uuidBytes, err := parseCanonicalUUIDBytes(claims.TenantUUID)
	if err != nil {
		return "", err
	}
	if claims.ExpiresUnix <= 0 {
		return "", ErrExpiredToken
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	plain := encodeClaimsPayload(uuidBytes, claims)
	sealed := gcm.Seal(nonce, nonce, plain[:], []byte(aadDomain))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// VerifyTenantToken authenticates AES-256-GCM tags, expiration timestamps, and RBAC bitmasks.
func VerifyTenantToken(token string, ctx VerifyContext) (TenantClaims, error) {
	if token == "" {
		return TenantClaims{}, ErrMalformedToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return TenantClaims{}, ErrMalformedToken
	}
	plain, err := decryptEnvelopeBytes(ctx.Key, raw)
	if err != nil {
		return TenantClaims{}, err
	}
	claims, err := decodeClaimsPayload(plain)
	if err != nil {
		return TenantClaims{}, err
	}
	if err := validateVerifiedClaims(claims, ctx); err != nil {
		return TenantClaims{}, err
	}
	return claims, nil
}
