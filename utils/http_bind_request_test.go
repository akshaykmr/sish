package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type bindTestConn struct{ ssh.Conn }

func (bindTestConn) User() string { return "alice" }

func TestHTTPBindRequest(t *testing.T) {
	namedBindingConfig(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.URL.Query().Get("key") != "test" {
			t.Error("expected a JSON POST preserving the endpoint query")
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 2 || body["user"] != "alice" {
			t.Errorf("unexpected bind payload: %v (%v)", body, err)
		}
		if body["hostname"] != "app.example.com" {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	setViper(t, map[string]any{
		"authorization-hostname-request-url":     server.URL + "?key=test",
		"authorization-hostname-request-timeout": time.Second,
		"force-requested-subdomains":             true,
		"http-load-balancer":                     true,
	})

	conn := newTestSSHConnection()
	conn.SSHConn = &ssh.ServerConn{Conn: bindTestConn{}}
	state := NewState()
	u, _ := GetOpenHost("user:pass@App/api", state, conn)
	if u == nil || u.Host != "app.example.com" || u.Path != "/api" || u.User.String() != "user:pass" {
		t.Fatalf("unexpected authorized binding: %v", u)
	}
	if denied, _ := GetOpenHost("other", state, conn); denied != nil {
		t.Error("accepted a denied hostname on the same connection")
	}

	bound := storeHTTPHolder(t, state, "http://user:pass@app.example.com/api")
	if _, holder := GetOpenHost("user:pass@app/api", state, conn); holder != bound {
		t.Error("authorized binding did not join the existing load balancer")
	}
}

func TestHTTPBindRequestFailsClosed(t *testing.T) {
	setViper(t, map[string]any{"authorization-hostname-request-timeout": time.Second})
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

	for _, path := range []string{"/redirect", "/error"} {
		if authorizeHTTPBind(server.URL+path, "alice", "app.example.com") {
			t.Errorf("accepted a bind after %s", path)
		}
	}

	setViper(t, map[string]any{"authorization-hostname-request-timeout": 20 * time.Millisecond})
	if authorizeHTTPBind(server.URL+"/timeout", "alice", "app.example.com") {
		t.Error("accepted a bind after timeout")
	}
}
