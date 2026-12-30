package public_key_handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	rsaJWKsBody   = `{"jwks":[{"kty":"RSA","kid":"rsa-1","use":"sig","n":"AQAB","e":"AQAB"}]}`
	ecdsaJWKsBody = `{"jwks":[{"kty":"EC","crv":"P-384","kid":"ec-1","x":"sC1IpRQTKG3a_ULMXQZmP95vXUg3qWq1wUy_qIedfBU","y":"74SsB5DCdaML6rt99v0DVPRIoGh0WR3G8mxYUr4uUtM"}]}`
)

// closeTracker records whether every response body handed to the client was closed.
type closeTracker struct {
	opened, closed int
}

type trackedBody struct {
	io.ReadCloser
	tracker *closeTracker
}

func (b trackedBody) Close() error {
	b.tracker.closed++
	return b.ReadCloser.Close()
}

func (c *closeTracker) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := http.DefaultTransport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	c.opened++
	response.Body = trackedBody{ReadCloser: response.Body, tracker: c}
	return response, nil
}

func TestPublicKeyHandler_GetPublicKeyMapFromJWKEndpoint(t *testing.T) {
	// Each fetcher returns the key IDs so that RSA and ECDSA share the same cases.
	fetchers := []struct {
		name      string
		validBody string
		wantKid   string
		fetch     func(PublicKeyHandler, string) ([]string, error)
	}{
		{
			name:      "RSA",
			validBody: rsaJWKsBody,
			wantKid:   "rsa-1",
			fetch: func(h PublicKeyHandler, endpoint string) ([]string, error) {
				keyMap, err := h.GetRSAPublicKeyMapFromJWKEndpoint(endpoint)
				return kids(keyMap), err
			},
		},
		{
			name:      "ECDSA",
			validBody: ecdsaJWKsBody,
			wantKid:   "ec-1",
			fetch: func(h PublicKeyHandler, endpoint string) ([]string, error) {
				keyMap, err := h.GetECDSAPublicKeyMapFromJWKEndpoint(endpoint)
				return kids(keyMap), err
			},
		},
	}

	for _, f := range fetchers {
		cases := []struct {
			name    string
			status  int
			body    string
			wantErr string // empty means success
		}{
			{name: "200 with a key", status: http.StatusOK, body: f.validBody},
			{name: "500 with a JSON body", status: http.StatusInternalServerError, body: `{"error":"internal"}`, wantErr: "500"},
			{name: "503 with keys in the body", status: http.StatusServiceUnavailable, body: f.validBody, wantErr: "503"},
			{name: "404 with a JSON body", status: http.StatusNotFound, body: `{"message":"Not Found"}`, wantErr: "404"},
			{name: "200 with an empty key list", status: http.StatusOK, body: `{"jwks":[]}`, wantErr: "no keys"},
			{name: "200 without the jwks field", status: http.StatusOK, body: `{}`, wantErr: "no keys"},
			{name: "200 with broken JSON", status: http.StatusOK, body: `{"jwks":[`, wantErr: "JSON"},
		}
		for _, tc := range cases {
			t.Run(f.name+"/"+tc.name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
				}))
				defer server.Close()

				tracker := &closeTracker{}
				handler := PublicKeyHandler{httpClient: &http.Client{Transport: tracker}}
				got, err := f.fetch(handler, server.URL)

				if tc.wantErr == "" {
					if err != nil {
						t.Errorf("unexpected error: %v", err)
					}
					if len(got) != 1 || got[0] != f.wantKid {
						t.Errorf("want key %q, got %v", f.wantKid, got)
					}
				} else {
					if err == nil {
						t.Errorf("want an error containing %q, got nil with keys %v", tc.wantErr, got)
					} else if !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("want an error containing %q, got %v", tc.wantErr, err)
					}
				}
				if tracker.opened != 1 || tracker.closed != 1 {
					t.Errorf("response body: opened %d, closed %d; want 1 and 1", tracker.opened, tracker.closed)
				}
			})
		}
	}
}

func kids[V any](keyMap map[string]V) []string {
	ids := make([]string, 0, len(keyMap))
	for id := range keyMap {
		ids = append(ids, id)
	}
	return ids
}
