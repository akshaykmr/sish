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
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 3 || body["user"] != "alice" {
			t.Errorf("unexpected bind payload: %v (%v)", body, err)
		}
		if body["hostname"] != "app.example.com" || body["subdomain"] != "app" {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	setViper(t, map[string]any{
		"authorization-hostname-request-url": server.URL + "?key=test",
		"force-requested-subdomains":         true,
		"http-load-balancer":                 true,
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

func TestHTTPBindRequestSubdomain(t *testing.T) {
	setViper(t, map[string]any{"domain": "US.Example.com"})
	for _, tc := range []struct{ host, want string }{
		{"api.dev.us.example.com", "api.dev"},
		{"us.example.com", ""},
		{"app.customer.org", ""},
		{"bonus.example.com", ""},
	} {
		t.Run(tc.host, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					return
				}
				subdomain, present := body["subdomain"]
				if body["hostname"] != tc.host || subdomain != tc.want || present != (tc.want != "") {
					t.Errorf("unexpected bind payload: %v", body)
				}
			}))
			defer server.Close()

			if !authorizeHTTPBind(server.URL, "alice", tc.host) {
				t.Error("webhook approval was ignored")
			}
		})
	}
}

func TestHTTPBindRequestFailsClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/allow", http.StatusFound)
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		case "/timeout":
			select {
			case <-r.Context().Done():
			case <-time.After(6 * time.Second):
			}
		}
	}))
	defer server.Close()

	for _, path := range []string{"/redirect", "/error", "/timeout"} {
		if authorizeHTTPBind(server.URL+path, "alice", "app.example.com") {
			t.Errorf("accepted a bind after %s", path)
		}
	}
}
