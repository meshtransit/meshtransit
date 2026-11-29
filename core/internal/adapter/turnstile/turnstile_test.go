package turnstile

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func reply(status int, body string) roundTripFunc {
	return func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Request: request,
			Header: http.Header{}}, nil
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	var seen url.Values
	pass := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != verifyURL || request.Method != http.MethodPost {
			return nil, errors.New("unexpected request")
		}
		body, _ := io.ReadAll(request.Body)
		seen, _ = url.ParseQuery(string(body))
		return reply(http.StatusOK, `{"success": true, "hostname": "id.example.test"}`)(request)
	})
	cases := []struct {
		name      string
		transport http.RoundTripper
		answer    string
		want      bool
		wantErr   bool
	}{
		{"passes", pass, "answer", true, false},
		{"empty answer", pass, "", false, false},
		{"oversized answer", pass, strings.Repeat("a", maximumAnswerBytes+1), false, false},
		{"failed", reply(http.StatusOK, `{"success": false}`), "answer", false, false},
		{"other host", reply(http.StatusOK, `{"success": true, "hostname": "evil.example.test"}`), "a", false, false},
		{"server error", reply(http.StatusBadGateway, ``), "answer", false, true},
		{"not JSON", reply(http.StatusOK, `<html>`), "answer", false, true},
		{"redirect", reply(http.StatusFound, ``), "answer", false, true},
		{"truncated", reply(http.StatusOK, `{"success": tr`), "answer", false, true},
		{"oversized", reply(http.StatusOK, `{"success": true, "x": "`+strings.Repeat("a", maximumReplyBytes)+`"}`),
			"answer", false, true},
		{"network", roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("down")
		}), "answer", false, true},
	}
	for _, test := range cases {
		verifier, err := New("s3cret", "id.example.test", &http.Client{Transport: test.transport})
		if err != nil {
			t.Fatal(err)
		}
		got, err := verifier.Verify(t.Context(), test.answer)
		if got != test.want || (err != nil) != test.wantErr {
			t.Errorf("%s: %v, %v", test.name, got, err)
		}
	}
	if seen.Get("secret") != "s3cret" || seen.Get("response") != "answer" {
		t.Fatalf("form = %v", seen)
	}
}

func TestNewRefusesBadInput(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][2]string{
		"no secret":        {"", "id.example.test"},
		"multiline secret": {"a\nb", "id.example.test"},
		"no hostname":      {"secret", ""},
		"oversized secret": {strings.Repeat("s", maximumSecretBytes+1), "id.example.test"},
	} {
		if _, err := New(args[0], args[1], nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	verifier, err := New("secret", "id.example.test", nil)
	if err != nil || strings.Contains(verifier.String(), "secret") || verifier.client.Timeout != verifyTimeout {
		t.Fatalf("default verifier: %v", err)
	}
	transport, ok := verifier.client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || transport.MaxResponseHeaderBytes != 16*1024 {
		t.Fatal("the default client takes a proxy or unbounded headers")
	}
}
