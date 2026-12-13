package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type bindTestConn struct{ ssh.Conn }

func (bindTestConn) User() string { return "grant-1" }

func TestHTTPBindRequest(t *testing.T) {
	namedBindingConfig(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.URL.Query().Get("region") != "us" {
			t.Error("expected a JSON POST preserving the endpoint query")
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 2 || body["user"] != "grant-1" {
			t.Errorf("unexpected bind payload: %v (%v)", body, err)
		}
		if body["hostname"] != "app" {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	setViper(t, map[string]any{
		"http-bind-request-url":      server.URL + "?region=us",
		"http-bind-request-timeout":  time.Second,
		"force-requested-subdomains": true,
		"http-load-balancer":         true,
	})

	conn := newTestSSHConnection()
	conn.SSHConn = &ssh.ServerConn{Conn: bindTestConn{}}
	state := NewState()
	u, _ := GetOpenHost("user:pass@App/api", state, conn)
	if u == nil || u.Host != "app.example.com" || u.Path != "/api" || u.User.String() != "user:pass" {
		t.Fatalf("unexpected authorized binding: %v", u)
	}
	if denied, _ := GetOpenHost("other", state, conn); denied != nil {
		t.Error("accepted a denied label on the same connection")
	}

	storeHTTPHolder(t, state, "http://user:pass@app.example.com/api")
	for _, addr := range []string{"user:pass@app/api", "user:other@app/api", "app/other"} {
		if bound, _ := GetOpenHost(addr, state, conn); bound != nil {
			t.Errorf("allowed a second binding for %q", addr)
		}
	}
	u.User = url.UserPassword("another", "password")
	if !HTTPBindingTaken(state, u, conn) {
		t.Error("registration did not recheck a conflicting binding")
	}
}

func TestHTTPBindRequestFailsClosed(t *testing.T) {
	setViper(t, map[string]any{"domain": "example.com", "http-bind-request-timeout": time.Second})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/allow", http.StatusFound)
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		case "/timeout":
			time.Sleep(100 * time.Millisecond)
		}
	}))
	defer server.Close()

	for _, host := range []string{"example.com", "other.test", "app.other.example.com", "*.example.com"} {
		if authorizeHTTPBind(server.URL+"/allow", "grant-1", host) {
			t.Errorf("accepted an out-of-scope host: %s", host)
		}
	}
	for _, path := range []string{"/redirect", "/error"} {
		if authorizeHTTPBind(server.URL+path, "grant-1", "app.example.com") {
			t.Errorf("accepted a bind after %s", path)
		}
	}

	setViper(t, map[string]any{"http-bind-request-timeout": 20 * time.Millisecond})
	if authorizeHTTPBind(server.URL+"/timeout", "grant-1", "app.example.com") {
		t.Error("accepted a bind after timeout")
	}
}
