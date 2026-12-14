package core

import (
	"context"
	"testing"

	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/internal/storage"
)

// Advance a different key between validation and release creation.
type shipLabelStore struct{ *storage.SQLStore }

func (s shipLabelStore) PutParameter(ctx context.Context, ref domain.Ref, value, contentType, metadata, createdBy string) (uint64, uint64, error) {
	other := domain.Ref{NS: ref.NS, Key: "rate_limits"}
	if _, _, err := s.SQLStore.PutParameter(ctx, other, "42", "integer", "{}", "other"); err != nil {
		return 0, 0, err
	}
	return s.SQLStore.PutParameter(ctx, ref, value, contentType, metadata, createdBy)
}

func TestShipKeepsResolvedLabelDuringWrite(t *testing.T) {
	ctx := t.Context()
	svc, st := newConsoleTestService(t)
	pr := adminPrincipal()
	seedConsoleApp(t, svc, pr)
	svc.store = shipLabelStore{st}

	result, err := svc.ShipApplicationChange(ctx, pr, domain.ShipInput{
		Application: "gradethis", Environment: "dev", SchemaVersion: new(uint64(1)),
		Changes: []domain.ShipChange{
			{Alias: "database", Value: new(`{"host":"db2"}`)},
			{Alias: "rate_limits", Label: domain.LabelCurrent},
		},
	})
	if err != nil || result.Status != domain.ShipStatusActivated {
		t.Fatalf("ship status = %s, err = %v", result.Status, err)
	}
	preview := previewEntry(t, result, "rate_limits")
	for _, pin := range result.Release.Entries {
		if pin.Alias != preview.Alias {
			continue
		}
		current, err := st.GetParameter(ctx, pin.Ref, 0, domain.LabelCurrent)
		if err != nil || current.Version != 2 {
			t.Fatalf("current version = %d, err = %v", current.Version, err)
		}
		if preview.ToVersion != 1 || pin.Version != preview.ToVersion {
			t.Fatalf("validated version %d, released version %d", preview.ToVersion, pin.Version)
		}
		return
	}
	t.Fatal("release missing rate_limits")
}

// Roll back immediately after the first read of the active release.
type diffLabelStore struct {
	*storage.SQLStore
	rolledBack bool
}

func (s *diffLabelStore) GetActiveConfigurationRelease(ctx context.Context, track domain.ReleaseTrack) (domain.ActiveConfigurationRelease, error) {
	active, err := s.SQLStore.GetActiveConfigurationRelease(ctx, track)
	if err == nil && !s.rolledBack {
		_, _, err = s.SQLStore.ActivateConfigurationRelease(ctx, track, active.PreviousVersion, &active.Release.Version)
		s.rolledBack = true
	}
	return active, err
}

func TestDiffUsesOneActivationForBothLabels(t *testing.T) {
	ctx := t.Context()
	svc, st := newConsoleTestService(t)
	pr := adminPrincipal()
	seedConsoleApp(t, svc, pr)
	for _, value := range []string{"7", "8"} {
		result, err := svc.ShipApplicationChange(ctx, pr, domain.ShipInput{
			Application: "gradethis", Environment: "dev", SchemaVersion: new(uint64(1)),
			Changes: []domain.ShipChange{{Alias: "rate_limits", Value: &value}},
		})
		if err != nil || result.Status != domain.ShipStatusActivated {
			t.Fatalf("ship status = %s, err = %v", result.Status, err)
		}
	}
	svc.store = &diffLabelStore{SQLStore: st}
	track := domain.ReleaseTrack{Namespace: domain.NamespaceRef{Env: "dev", App: "gradethis"}, Name: "runtime", SchemaVersion: 1}
	diff, err := svc.DiffConfigurationReleases(ctx, pr, domain.ReleaseDiffInput{
		From: track, To: track,
		FromSelector: domain.ReleaseDiffSelector{Label: domain.LabelPrevious},
		ToSelector:   domain.ReleaseDiffSelector{Label: domain.LabelCurrent},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !diff.From.Previous || !diff.To.Current || diff.From.Release.Version != 1 || diff.To.Release.Version != 2 {
		t.Fatalf("inconsistent labels: previous=%d, current=%d", diff.From.Release.Version, diff.To.Release.Version)
	}
}
