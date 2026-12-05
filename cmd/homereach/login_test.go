package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogin(t *testing.T) {
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			json.NewEncoder(w).Encode(map[string]any{"device_code": "dev", "user_code": "BCDF-GHJK",
				"verification_uri": "https://app.test/activate",
				"expires_in":       60, "interval": 1})
		case "/api/login/poll":
			if r.FormValue("device_code") != "dev" {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": "expired_token"})
				return
			}
			if polls++; polls < 2 {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"pair_url": "https://connect.test/pair/tok"})
		}
	}))
	defer srv.Close()
	got, err := login(context.Background(), srv.URL)
	if err != nil || got != "https://connect.test/pair/tok" || polls != 2 {
		t.Fatalf("login: %q, %v after %d polls", got, err, polls)
	}

	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/login" {
			json.NewEncoder(w).Encode(map[string]any{"device_code": "dev", "user_code": "BCDF-GHJK", "expires_in": 60, "interval": 1})
			return
		}
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": "access_denied", "error_description": "Your account has 1 tunnel"})
	}))
	defer refuse.Close()
	if _, err := login(context.Background(), refuse.URL); err == nil || !strings.Contains(err.Error(), "1 tunnel") {
		t.Fatalf("refused: %v", err)
	}

	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(429)
		json.NewEncoder(w).Encode(map[string]string{"error": "slow_down", "error_description": "too many login attempts"})
	}))
	defer limited.Close()
	if _, err := login(context.Background(), limited.URL); err == nil || !strings.Contains(err.Error(), "too many login attempts") {
		t.Fatalf("rate limited: %v", err)
	}
}
