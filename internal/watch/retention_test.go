package watch

import (
	"testing"
	"time"

	"github.com/Suhaibinator/kms/internal/domain"
)

func TestPrunePreservesUndispatchedChanges(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"row limit", Options{RetainRows: 1}},
		{"age limit", Options{RetainDuration: time.Nanosecond}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			st, ns := releaseWatchStore(t)
			h := NewHub(st, nil, tc.opts)
			namespace, err := st.GetNamespace(ctx, ns)
			if err != nil {
				t.Fatal(err)
			}
			sub, err := h.Subscribe(ctx, Registration{
				Namespaces:   []domain.NamespaceRef{ns},
				NamespaceIDs: map[domain.NamespaceRef]int64{ns: namespace.ID},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Close()

			put := func(key string) uint64 {
				t.Helper()
				_, rev, err := st.PutParameter(ctx, domain.Ref{NS: ns, Key: key}, "value", "string", "{}", "test")
				if err != nil {
					t.Fatal(err)
				}
				return rev
			}
			// Run the prune tick before the pending wake, as can happen when
			// both are ready or when the hub is waiting to retry a failed read.
			first, second := put("a"), put("b")
			h.pruneChangeLog(ctx)
			cursor, err := h.drain(ctx, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []uint64{first, second} {
				select {
				case event := <-sub.Events():
					if event.Revision != want {
						t.Fatalf("delivered revision %d, want %d", event.Revision, want)
					}
				default:
					t.Fatalf("missing revision %d", want)
				}
			}

			// Even with another batch pending, retention still applies up to
			// and including the last dispatch cursor.
			third := put("c")
			put("d")
			h.pruneChangeLog(ctx)
			oldest, err := st.OldestRetainedRevision(ctx)
			if err != nil || oldest != third || cursor != second {
				t.Fatalf("after dispatch through %d, oldest = %d, want %d (err %v)", cursor, oldest, third, err)
			}
		})
	}
}
