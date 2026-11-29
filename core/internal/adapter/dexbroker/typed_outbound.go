//go:build dexbroker

package dexbroker

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"time"
)

// The typed connectors reach fixed upstream endpoints only; nothing in the
// configuration can point them elsewhere (design §3.6).
const (
	githubAuthorizationURL = "https://github.com/login/oauth/authorize"
	githubTokenURL         = "https://github.com/login/oauth/access_token" //nolint:gosec // Public OAuth endpoint, not a credential.
	githubUserURL          = "https://api.github.com/user"
	githubEmailsURL        = "https://api.github.com/user/emails"
	// githubEmailPages is how many /user/emails pages are followed: 30 emails
	// a page, so 150 addresses before a sign-in is refused.
	githubEmailPages = 5

	microsoftAuthorizationURL = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
	microsoftTokenURL         = "https://login.microsoftonline.com/common/oauth2/v2.0/token" //nolint:gosec // Public OAuth endpoint.
	microsoftUserURL          = "https://graph.microsoft.com/v1.0/me?$select=id,displayName,userPrincipalName"

	typedTokenResponseBytes int64 = 64 * 1024
	typedAPIResponseBytes   int64 = 64 * 1024
)

// typedEndpointsFor lists a kind's endpoints for the fingerprint.
func typedEndpointsFor(kind TypedConnectorKind) []string {
	switch kind {
	case TypedConnectorGitHub:
		return []string{githubAuthorizationURL, githubTokenURL, githubUserURL, githubEmailsURL}
	case TypedConnectorMicrosoft:
		return []string{microsoftAuthorizationURL, microsoftTokenURL, microsoftUserURL}
	default:
		return nil
	}
}

// typedOutboundRules are the exact requests a typed connector may send.
func typedOutboundRules(kind TypedConnectorKind) map[string]outboundEndpointRule {
	token := outboundEndpointRule{maxRequestBytes: outboundTokenRequestBytes, maxResponseBytes: typedTokenResponseBytes}
	api := outboundEndpointRule{maxResponseBytes: typedAPIResponseBytes}
	switch kind {
	case TypedConnectorGitHub:
		rules := map[string]outboundEndpointRule{
			outboundRuleKey(http.MethodPost, githubTokenURL): token,
			outboundRuleKey(http.MethodGet, githubUserURL):   api,
			outboundRuleKey(http.MethodGet, githubEmailsURL): api,
		}
		for page := 2; page <= githubEmailPages; page++ {
			rules[outboundRuleKey(http.MethodGet, githubEmailsURL+"?page="+strconv.Itoa(page))] = api
		}
		return rules
	case TypedConnectorMicrosoft:
		return map[string]outboundEndpointRule{
			outboundRuleKey(http.MethodPost, microsoftTokenURL): token,
			outboundRuleKey(http.MethodGet, microsoftUserURL):   api,
		}
	default:
		return nil
	}
}

// typedOutboundHosts are the hosts a typed connector dials, port 443.
func typedOutboundHosts(kind TypedConnectorKind) map[string]struct{} {
	hosts := map[string]struct{}{}
	switch kind {
	case TypedConnectorGitHub:
		hosts[net.JoinHostPort("github.com", "443")] = struct{}{}
		hosts[net.JoinHostPort("api.github.com", "443")] = struct{}{}
	case TypedConnectorMicrosoft:
		hosts[net.JoinHostPort("login.microsoftonline.com", "443")] = struct{}{}
		hosts[net.JoinHostPort("graph.microsoft.com", "443")] = struct{}{}
	}
	return hosts
}

// newTypedOutboundHTTPClient builds the client a typed connector's requests
// go through: exact-URL rules, public addresses only, no redirects, no
// claim guard (no ID token).
func newTypedOutboundHTTPClient(
	lifetime context.Context,
	kind TypedConnectorKind,
) (*http.Client, *http.Transport, error) {
	if lifetime == nil || !validTypedConnectorKind(kind) {
		return nil, nil, errOutboundHTTPPolicy
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	dialer := &secureOutboundDialer{
		resolver: net.DefaultResolver,
		dial: (&net.Dialer{
			Timeout: outboundDialTimeout, KeepAlive: outboundIdleConnectionTimeout,
		}).DialContext,
		allowedHosts: typedOutboundHosts(kind),
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.dialContext,
		ForceAttemptHTTP2:      false,
		Protocols:              protocols,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    outboundTLSHandshakeTimeout,
		ResponseHeaderTimeout:  outboundResponseHeaderTimeout,
		ExpectContinueTimeout:  time.Second,
		IdleConnTimeout:        outboundIdleConnectionTimeout,
		MaxResponseHeaderBytes: outboundMaxResponseHeaderBytes,
		MaxConnsPerHost:        outboundMaxConnectionsPerHost,
		MaxIdleConns:           outboundMaxIdleConnections,
		MaxIdleConnsPerHost:    outboundMaxConnectionsPerHost,
		DisableCompression:     true,
	}
	client := &http.Client{
		Transport: &boundedOutboundRoundTripper{
			base: transport, rules: typedOutboundRules(kind), lifetime: lifetime,
		},
		Timeout:       outboundRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, transport, nil
}
