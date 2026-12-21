//go:build darwin || linux

package integration

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/internal/externalmtls"
	"github.com/Suhaibinator/kms/internal/server/httpserver"
	"github.com/Suhaibinator/kms/internal/server/listenertls"
	"github.com/Suhaibinator/kms/internal/storage"
)

// A resumed session carries the same leaf as the old connection, yet its
// mapping comes from a new handshake. Exercise the actual HTTP/2 adapter and
// the HTTP/1.1 fallback with both TLS versions.
func TestExternalHTTPResumption(t *testing.T) {
	for _, ver := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, proto := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/http%d", tls.VersionName(ver), proto), func(t *testing.T) {
				checkExternalHTTP(t, ver, proto)
			})
		}
	}
}

func checkExternalHTTP(t *testing.T, ver uint16, proto int) {
	t.Helper()
	h := newHarness(t)
	billing := nsRef("prod", "billing")
	h.ensureNSRef(billing, domain.AuthMethodMTLS)
	mustPutParam(t, h, "/prod/billing/mode", "verified")
	for _, name := range []string{"alice", "bob"} {
		var home *domain.NamespaceRef
		if name == "alice" {
			home = &billing
		}
		_, err := h.svc.CreateIdentity(t.Context(), h.admin, core.CreateIdentityInput{
			Kind: domain.IdentityKindClient, Name: name, Namespace: home, AuthMethods: []domain.AuthMethod{"external-mtls"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	ca := workloadCA(t, "cluster-prod")
	pair, roots := newLoopbackServerCertificate(t)
	trustPath := filepath.Join(h.dir, "trust.yaml")
	builtin, err := h.svc.CACertificate()
	if err != nil {
		t.Fatal(err)
	}
	holder := listenertls.NewReloadable(&tls.Config{MinVersion: tls.VersionTLS12})
	publish := func(name string, issuer workloadIssuer) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(h.dir, "ca.pem"), []byte(issuer.pem()), 0600); err != nil {
			t.Fatal(err)
		}
		y := fmt.Sprintf("anchors:\n- name: prod\n  roots_file: ca.pem\n  mappings:\n  - {uri: %q, identity: %s}\n", billingURI, name)
		if err := os.WriteFile(trustPath, []byte(y), 0600); err != nil {
			t.Fatal(err)
		}
		snap := externalmtls.Load(trustPath, builtin)
		if err := snap.Err(); err != nil {
			t.Fatal(err)
		}
		cfg, err := listenertls.Build(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, h.svc)
		if err != nil {
			t.Fatal(err)
		}
		snap.AddRoots(cfg.ClientCAs)
		holder.SwapExternal(cfg, snap, h.svc)
	}
	publish("alice", ca)
	srv, err := httpserver.New(h.svc, httpserver.Config{TLSEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	srv.TLSConfig = holder.Listener("h2", "http/1.1")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- httpserver.ServeTLS(srv, h.svc, l) }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	})
	tickets := tls.NewLRUClientSessionCache(4)
	leaf := ca.client(t, 100, billingURI)
	newClient := func() *http.Client {
		tr := &http.Transport{ForceAttemptHTTP2: proto == 2, TLSClientConfig: &tls.Config{
			RootCAs: roots, MinVersion: ver, MaxVersion: ver, ClientSessionCache: tickets,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &leaf, nil },
		}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 15 * time.Second}
	}
	base := "https://" + l.Addr().String() + "/api/v1"
	url := base + "/whoami"
	check := func(c *http.Client, want string, resumed bool) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != proto || resp.TLS.DidResume != resumed {
			t.Fatalf("protocol %s, resumed=%t, expected HTTP/%d resumed=%t", resp.Proto, resp.TLS.DidResume, proto, resumed)
		}
		if want == "" && resp.StatusCode == http.StatusUnauthorized && !strings.Contains(string(data), "audit") {
			return
		}
		var out struct {
			Name   string `json:"name"`
			Method string `json:"auth_method"`
		}
		if err := json.Unmarshal(data, &out); err != nil || out.Name != want || out.Method != "mtls" || resp.StatusCode != 200 {
			t.Fatalf("expected %s via mtls, got %s %s: %v", want, resp.Status, data, err)
		}
	}
	old := newClient()
	// A failed mandatory insert must produce the same 401 as a refused
	// mapping. A retry on the same connection must still earn its pin.
	h.withRawDB(func(db *sql.DB) {
		if _, err := db.ExecContext(t.Context(), `CREATE TRIGGER fail_auth BEFORE INSERT ON audit_events
			WHEN NEW.event_type = 'auth.success' BEGIN SELECT RAISE(ABORT, 'audit offline'); END`); err != nil {
			t.Fatal(err)
		}
		check(old, "", false)
		check(old, "", false)
		if _, err := db.ExecContext(t.Context(), "DROP TRIGGER fail_auth"); err != nil {
			t.Fatal(err)
		}
	})
	check(old, "alice", false)
	publish("bob", ca)
	fresh := newClient()
	check(fresh, "bob", true)
	check(old, "alice", false)
	rows, _, err := h.store.ListAudit(t.Context(), domain.AuditFilter{EventType: "auth.success"}, storage.ListPage{Limit: 3})
	if err != nil || len(rows) != 2 || rows[0].ActorIdentity != "bob" || rows[1].ActorIdentity != "alice" {
		t.Fatalf("expected one success per connection, including resumption: %+v, %v", rows, err)
	}
	// The pin determines real permissions as well as the whoami response.
	// Only Alice has an implicit home grant and neither client can write.
	for _, tc := range []struct {
		client             *http.Client
		method, path, body string
		want               int
	}{
		{old, http.MethodGet, "/parameters/get?env=prod&app=billing&key=mode", "", http.StatusOK},
		{fresh, http.MethodGet, "/parameters/get?env=prod&app=billing&key=mode", "", http.StatusForbidden},
		{old, http.MethodPut, "/parameters", `{"env":"prod","app":"billing","key":"mode","value":"changed","content_type":"string"}`, http.StatusForbidden},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, base+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := tc.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != tc.want {
			t.Fatalf("%s %s: want %d, got %s, %v", tc.method, tc.path, tc.want, resp.Status, err)
		}
	}
	var stream *bufio.Reader
	if proto == 2 && ver == tls.VersionTLS13 {
		stream = externalSubscriberStream(t, h, old, base)
	}
	publish("alice", workloadCA(t, "replacement"))
	check(fresh, "", true)
	check(old, "", false)
	if stream != nil {
		// The next scheduled refresh must end the stream before sending
		// any further rollout data. A client timeout is a test failure.
		if data, err := io.ReadAll(stream); err != nil || len(data) != 0 {
			t.Fatalf("expected EOF after retiring the workload CA, got %q, %v", data, err)
		}
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := newClient().Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("retired root accepted during TLS reconnect: %s", resp.Status)
	}
}

func externalSubscriberStream(t *testing.T, h *harness, client *http.Client, base string) *bufio.Reader {
	t.Helper()
	ns := nsRef("prod", "billing")
	_, err := h.svc.CreatePolicy(t.Context(), h.admin, domain.Policy{
		Name: "observe", Subject: "alice",
		Allow: []domain.PolicyRule{{Operation: domain.OpConfigurationReleaseInstanceManage, Env: ns.Env, App: ns.App}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := domain.ReleaseSessionRef{
		Track:    domain.ReleaseTrack{Namespace: ns, Name: "runtime"},
		Identity: h.admin.Identity.Name, SessionID: "session", ClientName: "observer", InstanceID: "i1",
	}
	if err := h.svc.RegisterReleaseSession(t.Context(), h.admin, ref, false); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		base+"/release-subscribers/stream?env=prod&app=billing&name=runtime&schema_version=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	reader := bufio.NewReader(res.Body)
	if line, err := reader.ReadString('\n'); err != nil || line != "event: snapshot\n" {
		t.Fatalf("opening subscriber stream: %s %q %v", res.Status, line, err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\n" {
			return reader
		}
	}
}
