//go:build darwin || linux

package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/domain"
)

// Exercise directory notifications, including a second projected volume for
// the trust-manager bundle. The deadline is shorter than the polling fallback.
func TestExternalMTLSFileWatch(t *testing.T) {
	binary := buildParameterStoreBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	h := newHarness(t)
	for _, name := range []string{"alice", "bob"} {
		if _, err := h.svc.CreateIdentity(ctx, h.admin, core.CreateIdentityInput{
			Name: name, Kind: domain.IdentityKindClient, AuthMethods: []domain.AuthMethod{"external-mtls"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	adminCert, root, write := prepareWorkloadServer(t, ctx, h)
	project := func(dir, file string) func(string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(h.dir, dir), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..data", file), filepath.Join(h.dir, dir, file)); err != nil {
			t.Fatal(err)
		}
		var gen int
		return func(data string) {
			t.Helper()
			gen++
			name := fmt.Sprintf("..version%d", gen)
			if err := os.Mkdir(filepath.Join(h.dir, dir, name), 0700); err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(dir, name, file), data)
			tmp := filepath.Join(h.dir, dir, "..data_tmp")
			if err := os.Symlink(name, tmp); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, filepath.Join(h.dir, dir, "..data")); err != nil {
				t.Fatal(err)
			}
		}
	}
	trust := project(".", "trust.yaml")
	bundle := project("bundle", "prod.pem")
	prod, replacement := workloadCA(t, "prod"), workloadCA(t, "replacement")
	bundle(prod.pem())
	rules := func(name string) string {
		return fmt.Sprintf("anchors:\n- name: prod\n  roots_file: bundle/prod.pem\n  mappings:\n  - {uri: %q, identity: %s}\n", billingURI, name)
	}
	trust(rules("alice"))
	process, dial := serveWorkloads(t, h, binary, write, "--external-mtls-watch")
	admin := kmsv1.NewAdminServiceClient(dial(adminCert))
	wait := func(rev string, rejected bool) string {
		t.Helper()
		for {
			got, err := admin.GetExternalMTLSStatus(root, &kmsv1.GetExternalMTLSStatusRequest{}, grpc.WaitForReady(true))
			if err != nil {
				t.Fatalf("waiting for trust update: %v", err)
			}
			if got.GetError() != "" {
				t.Fatalf("active trust degraded: %s", got.GetError())
			}
			if rejected && got.GetLastReloadError() != "" {
				if got.GetRevision() != rev {
					t.Fatal("rejected update changed active trust")
				}
				return rev
			}
			if !rejected && got.GetLastReloadError() == "" && got.GetRevision() != rev && got.GetRevision() != "" {
				return got.GetRevision()
			}
			select {
			case <-ctx.Done():
				t.Fatalf("trust did not update: %v", got)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	check := func(conn *grpc.ClientConn, name string) {
		t.Helper()
		id, err := kmsv1.NewAdminServiceClient(conn).WhoAmI(ctx, &kmsv1.WhoAmIRequest{})
		if name == "" && status.Code(err) == codes.Unauthenticated {
			return
		}
		if err != nil || id.GetName() != name {
			t.Fatalf("want %q, got %v, %v", name, id, err)
		}
	}
	rev := wait("", false)
	leaf := prod.client(t, 11, billingURI)
	old := dial(leaf)
	check(old, "alice")
	// A valid remap next to an incomplete profile must not be applied.
	trust(rules("bob") + "- name: incomplete\n  roots_file: missing.pem\n")
	wait(rev, true)
	check(old, "alice")
	check(dial(leaf), "alice")
	rows, err := admin.ListAuditEvents(root, &kmsv1.ListAuditEventsRequest{EventType: "external_mtls.reload"})
	if err != nil || len(rows.GetEvents()) < 2 {
		t.Fatalf("missing reload audit: %v %v", rows, err)
	}
	evt := rows.GetEvents()[0]
	if evt.GetDecision() != "error" || !strings.Contains(evt.GetMetadataJson(), "incomplete") ||
		!strings.Contains(evt.GetMetadataJson(), `"trigger":"watch"`) || !strings.Contains(evt.GetMetadataJson(), `"retained_previous":"true"`) {
		t.Fatalf("rejection audit: %v", evt)
	}
	trust(rules("bob"))
	rev = wait(rev, false)
	check(old, "alice")
	check(dial(leaf), "bob")

	bundle("partial PEM")
	wait(rev, true)
	check(dial(leaf), "bob")
	bundle(replacement.pem())
	rev = wait(rev, false)
	check(old, "")
	current := dial(replacement.client(t, 12, billingURI))
	check(current, "bob")
	trust("anchors: [")
	wait(rev, true)
	check(current, "bob")
	// Explicit SIGHUP retains fail-closed semantics for emergency withdrawal.
	if err := process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	for {
		got, err := admin.GetExternalMTLSStatus(root, &kmsv1.GetExternalMTLSStatusRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if got.GetError() != "" && got.GetLastReloadError() == "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	check(current, "")
}
