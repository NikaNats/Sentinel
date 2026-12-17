package dpop

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"time"

	"github.com/google/uuid"
	"go.k6.io/k6/lib/netext/httpext"
)

// Transfer keeps proof generation and request construction in one VU call.
// Use the k6 HTTP engine for TLS, host mapping, timing, and failure metrics.
func (a *API) Transfer(url, key, token, nonce, body, scenario string, timeout int) (map[string]any, error) {
	target, err := httpext.NewURL(url, url)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(token))
	start := time.Now()
	// A VU reuses its parsed key, never a proof or a nonce.
	if a.transferKey == nil || a.transferKey.raw != key {
		a.transferKey, err = parseProofKey(key)
		if err != nil {
			return nil, err
		}
	}
	proof, err := a.transferKey.sign(http.MethodPost, url, map[string]any{
		"ath": b64url(hash[:]), "jti": uuid.NewString(), "nonce": nonce,
	})
	if err != nil {
		return nil, err
	}
	elapsed := time.Since(start).Seconds() * 1000
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", proof)
	req.Header.Set("Idempotency-Key", uuid.NewString())
	req.Header.Set("Content-Type", "application/json")
	if nonce != "" {
		req.Header.Set("DPoP-Nonce", nonce)
	}
	state := a.vu.State()
	tags := state.Tags.GetCurrentValues()
	tags.Tags = tags.Tags.With("chaos", scenario)
	response, err := httpext.MakeRequest(a.vu.Context(), state, &httpext.ParsedHTTPRequest{
		URL: &target, Req: req, Body: bytes.NewBufferString(body),
		Timeout: time.Duration(timeout) * time.Millisecond, TagsAndMeta: tags,
		ResponseCallback: func(code int) bool { return code >= 200 && code < 400 },
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": response.Status, "headers": response.Headers, "body": response.Body, "signMs": elapsed}, nil
}
