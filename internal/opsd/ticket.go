package opsd

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type ticketClaims struct {
	InstanceID string `json:"instance_id"`
	JobID      string `json:"job_id"`
	Action     string `json:"action"`
	ActionID   string `json:"action_id"`
	ExpiresAt  int64  `json:"expires_at"`
}

// NewTicket signs a short-lived, job-bound one-time ticket. Issuance must be
// preceded by the durable ops-issued transition in Ledger.IssueTicket.
func NewTicket(secret []byte, instanceID, jobID, action string, ttl time.Duration) (string, error) {
	if len(secret) < 32 || !safeID(instanceID) || !safeID(jobID) || !safeAction(action) || ttl <= 0 || ttl > 24*time.Hour {
		return "", fmt.Errorf("invalid ticket parameters")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	claims := ticketClaims{InstanceID: instanceID, JobID: jobID, Action: action, ActionID: base64.RawURLEncoding.EncodeToString(nonce), ExpiresAt: time.Now().Add(ttl).Unix()}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ParseTicket verifies the signature before decoding claims and rejects
// expired or malformed tickets. The ledger separately enforces one-time use.
func ParseTicket(secret []byte, raw string) (ticketClaims, error) {
	var claims ticketClaims
	payloadPart, sigPart, ok := strings.Cut(raw, ".")
	if !ok || len(payloadPart) == 0 || len(sigPart) == 0 {
		return claims, ErrInvalidTicket
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return claims, ErrInvalidTicket
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigPart)
	if err != nil {
		return claims, ErrInvalidTicket
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), sig) {
		return claims, ErrInvalidTicket
	}
	if len(payload) > 8192 || !json.Valid(payload) {
		return claims, ErrInvalidTicket
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, ErrInvalidTicket
	}
	if !safeID(claims.InstanceID) || !safeID(claims.JobID) || !safeAction(claims.Action) || claims.ActionID == "" || claims.ExpiresAt <= time.Now().Unix() {
		return claims, ErrInvalidTicket
	}
	return claims, nil
}

func safeAction(action string) bool {
	return action != "" && len(action) <= 512 && !strings.ContainsAny(action, "\x00\r\n")
}
