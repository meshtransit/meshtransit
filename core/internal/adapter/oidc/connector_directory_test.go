package oidc

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"meshtransit.net/core/internal/domain/identity/signin"
)

func TestResolverReadsTheBrokerConnectorDirectory(t *testing.T) {
	t.Parallel()
	route := discoveryRoute(t)
	github, _ := signin.NewTyped("github-v1", signin.GitHub, "GitHub")
	directory, err := signin.EncodeDirectory([]signin.Connector{github})
	if err != nil {
		t.Fatal(err)
	}
	answer := func(status int, contentType, body string) doerFunc {
		return func(request *http.Request) (*http.Response, error) {
			if request.URL.String() != route.Issuer()+"/meshtransit/connectors" {
				t.Errorf("asked %s", request.URL)
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}},
				Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
		}
	}
	resolver, _ := newResolver(answer(http.StatusOK, "application/json", string(directory)), 64*1024)
	entries, err := resolver.ConnectorDirectory(t.Context(), route)
	if err != nil || len(entries) != 1 || entries[0].UpstreamDigest != github.UpstreamDigest() {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
	missing, _ := newResolver(answer(http.StatusNotFound, "text/plain", "not found"), 64*1024)
	if _, err := missing.ConnectorDirectory(t.Context(), route); !errors.Is(err, ErrNoConnectorDirectory) {
		t.Fatalf("missing directory: %v", err)
	}
	for name, doer := range map[string]doerFunc{
		"not JSON":     answer(http.StatusOK, "text/html", string(directory)),
		"malformed":    answer(http.StatusOK, "application/json", `{"version": 2}`),
		"server error": answer(http.StatusBadGateway, "application/json", string(directory)),
		"too large":    answer(http.StatusOK, "application/json", strings.Repeat(" ", 70*1024)),
	} {
		resolver, _ := newResolver(doer, 64*1024)
		if _, err := resolver.ConnectorDirectory(t.Context(), route); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
