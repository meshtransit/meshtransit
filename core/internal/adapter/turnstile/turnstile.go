// Package turnstile checks Cloudflare Turnstile answers for the identity
// broker's password pages (design §11.4): one POST to the fixed siteverify
// endpoint, bounded in time and size, no redirects.
package turnstile

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	verifyURL          = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	verifyTimeout      = 5 * time.Second
	maximumAnswerBytes = 2048
	maximumReplyBytes  = 16 * 1024
	maximumSecretBytes = 256
)

var (
	// ErrInvalidVerifier reports a verifier that cannot be built.
	ErrInvalidVerifier = errors.New("invalid turnstile verifier")
	// ErrVerify reports a siteverify call that did not answer usably.
	ErrVerify = errors.New("turnstile verify failed")
)

// Verifier checks answers with one site's secret.
type Verifier struct {
	secret   string
	hostname string
	endpoint string
	client   *http.Client
}

// New builds a verifier for secret; hostname is the host the challenge must
// have been solved on (the broker's). client nil uses a bounded client.
func New(secret, hostname string, client *http.Client) (*Verifier, error) {
	if secret == "" || len(secret) > maximumSecretBytes || strings.ContainsAny(secret, "\r\n") || hostname == "" {
		return nil, ErrInvalidVerifier
	}
	if client == nil {
		client = boundedClient()
	}
	return &Verifier{secret: secret, hostname: hostname, endpoint: verifyURL, client: client}, nil
}

type verifyReply struct {
	Success  bool   `json:"success"`
	Hostname string `json:"hostname"`
}

// Verify reports whether answer passes; an empty or oversized answer simply
// does not.
func (verifier *Verifier) Verify(ctx context.Context, answer string) (bool, error) {
	if answer == "" || len(answer) > maximumAnswerBytes {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	form := url.Values{"secret": {verifier.secret}, "response": {answer}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, verifier.endpoint, strings.NewReader(form))
	if err != nil {
		return false, errors.Join(ErrVerify, err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := verifier.client.Do(request)
	if err != nil {
		return false, ErrVerify
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return false, ErrVerify
	}
	var reply verifyReply
	if err := json.NewDecoder(io.LimitReader(response.Body, maximumReplyBytes)).Decode(&reply); err != nil {
		return false, ErrVerify
	}
	return reply.Success && reply.Hostname == verifier.hostname, nil
}

// boundedClient talks to Cloudflare directly (no proxy from the
// environment), with small dial, handshake and header bounds and no
// redirects.
func boundedClient() *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		Proxy: nil, DialContext: dialer.DialContext, ForceAttemptHTTP2: true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: verifyTimeout,
		MaxResponseHeaderBytes: 16 * 1024, MaxIdleConns: 4, IdleConnTimeout: time.Minute,
	}
	return &http.Client{Timeout: verifyTimeout, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// String names the verifier without its secret.
func (*Verifier) String() string { return "turnstile.Verifier([REDACTED])" }
