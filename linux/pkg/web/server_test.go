package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFAndHostMiddleware(t *testing.T) {
	srv := NewServer(18080)
	if len(srv.token) != 64 {
		t.Fatalf("expected 64-char hex token, got %d", len(srv.token))
	}
	h := srv.routes()

	// Index should inject token and never contain raw placeholder
	reqIdx := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/", nil)
	recIdx := httptest.NewRecorder()
	h.ServeHTTP(recIdx, reqIdx)
	if recIdx.Code != http.StatusOK {
		t.Fatalf("expected 200 on index, got %d", recIdx.Code)
	}
	body := recIdx.Body.String()
	if strings.Contains(body, "__ASHA_SESSION_TOKEN__") {
		t.Fatal("index still contains raw session token placeholder")
	}
	if !strings.Contains(body, srv.token) {
		t.Fatal("index did not contain injected session token")
	}

	// API without token -> 403
	reqNoTok := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/api/vpn/status", nil)
	recNoTok := httptest.NewRecorder()
	h.ServeHTTP(recNoTok, reqNoTok)
	if recNoTok.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without token, got %d", recNoTok.Code)
	}

	// API with bad Host -> 403 even with valid token
	reqBadHost := httptest.NewRequest(http.MethodGet, "http://evil.com:8080/api/vpn/status", nil)
	reqBadHost.Header.Set("X-Asha-Token", srv.token)
	recBadHost := httptest.NewRecorder()
	h.ServeHTTP(recBadHost, reqBadHost)
	if recBadHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on non-loopback Host, got %d", recBadHost.Code)
	}

	// API with bad Origin -> 403 even with valid token & Host
	reqBadOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/api/vpn/disconnect", nil)
	reqBadOrigin.Header.Set("X-Asha-Token", srv.token)
	reqBadOrigin.Header.Set("Origin", "https://attacker.example")
	recBadOrigin := httptest.NewRecorder()
	h.ServeHTTP(recBadOrigin, reqBadOrigin)
	if recBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin Origin, got %d", recBadOrigin.Code)
	}

	// API with valid Host, Origin, and X-Asha-Token -> 200
	reqOk := httptest.NewRequest(http.MethodGet, "http://localhost:18080/api/vpn/status", nil)
	reqOk.Header.Set("X-Asha-Token", srv.token)
	reqOk.Header.Set("Origin", "http://localhost:18080")
	recOk := httptest.NewRecorder()
	h.ServeHTTP(recOk, reqOk)
	if recOk.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid request, got %d", recOk.Code)
	}
}
