package auth

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestIssueAndVerify(t *testing.T) {
	secret := []byte("test-secret-that-is-long-enough-123")
	tok, _, err := Issue(secret, "admin", "admin", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := Verify(secret, tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.Subject != "admin" {
		t.Fatalf("subject = %q", claims.Subject)
	}
}

func TestVerifyRejectsWrongSecret(t *testing.T) {
	tok, _, _ := Issue([]byte("secret-a"), "admin", "admin", time.Minute)
	if _, err := Verify([]byte("secret-b"), tok); err == nil {
		t.Fatal("expected failure with wrong secret")
	}
}

func TestVerifyRejectsExpired(t *testing.T) {
	tok, _, _ := Issue([]byte("s"), "admin", "admin", -time.Second)
	if _, err := Verify([]byte("s"), tok); err != ErrExpiredToken {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}

func TestVerifyRejectsAlgNone(t *testing.T) {
	tok, _, _ := Issue([]byte("s"), "admin", "admin", time.Minute)
	parts := strings.Split(tok, ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	if _, err := Verify([]byte("s"), none+"."+parts[1]+"."); err == nil {
		t.Fatal("alg=none must be rejected")
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	tok, _, _ := Issue([]byte("s"), "admin", "admin", time.Minute)
	parts := strings.Split(tok, ".")
	evil := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"root","role":"admin","iss":"phantommesh-api","exp":9999999999}`))
	if _, err := Verify([]byte("s"), parts[0]+"."+evil+"."+parts[2]); err == nil {
		t.Fatal("tampered payload must be rejected")
	}
}

func TestSecureCompare(t *testing.T) {
	if !SecureCompare("abc", "abc") || SecureCompare("abc", "abd") || SecureCompare("", "abc") {
		t.Fatal("SecureCompare mismatch")
	}
}
