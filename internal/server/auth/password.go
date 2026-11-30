// Package auth implements local password authentication, session tokens and
// OpenID Connect login.
package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"regexp"

	"golang.org/x/crypto/bcrypt"
)

// MinPasswordLength is the minimum length of local passwords.
const MinPasswordLength = 10

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@+-]{0,127}$`)

// ValidUsername checks a web user name.
func ValidUsername(u string) bool { return usernameRe.MatchString(u) }

// ErrWeakPassword is returned for passwords that are too short.
var ErrWeakPassword = errors.New("password must be at least 10 characters long")

// BcryptCost is the bcrypt work factor (tests lower it).
var BcryptCost = 12

// HashPassword hashes a password with bcrypt.
func HashPassword(pw string) (string, error) {
	if len(pw) < MinPasswordLength {
		return "", ErrWeakPassword
	}
	if len(pw) > 72 {
		return "", errors.New("password must be at most 72 bytes long")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), BcryptCost)
	return string(h), err
}

// dummyHash is compared against when the user does not exist, so that the
// response time does not reveal valid user names.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("quadfleet-dummy-password"), 12)

// CheckPassword compares a password with a hash. An empty hash never matches
// but still costs a bcrypt comparison.
func CheckPassword(hash, pw string) bool {
	if hash == "" {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(pw))
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// RandomToken returns a URL-safe random token with 256 bits of entropy.
func RandomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
