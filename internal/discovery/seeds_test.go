package discovery

import (
	"net/netip"
	"strings"
	"testing"
)

func TestExpandSeeds(t *testing.T) {
	cases := []struct {
		name    string
		seeds   []string
		want    []string
		wantErr bool
	}{
		{
			name:  "single address",
			seeds: []string{"10.0.0.1"},
			want:  []string{"10.0.0.1"},
		},
		{
			name:  "slash 30 skips network and broadcast",
			seeds: []string{"192.168.1.0/30"},
			want:  []string{"192.168.1.1", "192.168.1.2"},
		},
		{
			name:  "slash 31 is a point-to-point link, both addresses usable",
			seeds: []string{"192.168.1.0/31"},
			want:  []string{"192.168.1.0", "192.168.1.1"},
		},
		{
			name:  "explicit range",
			seeds: []string{"10.1.1.5-10.1.1.8"},
			want:  []string{"10.1.1.5", "10.1.1.6", "10.1.1.7", "10.1.1.8"},
		},
		{
			name:  "last octet shorthand range",
			seeds: []string{"10.1.1.5-7"},
			want:  []string{"10.1.1.5", "10.1.1.6", "10.1.1.7"},
		},
		{
			name:  "duplicates across seeds are collapsed",
			seeds: []string{"10.0.0.1", "10.0.0.1", "10.0.0.0/30"},
			want:  []string{"10.0.0.1", "10.0.0.2"},
		},
		{
			name:    "reversed range is rejected",
			seeds:   []string{"10.0.0.9-10.0.0.2"},
			wantErr: true,
		},
		{
			name:    "malformed seed is rejected",
			seeds:   []string{"not-an-address"},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExpandSeeds(tc.seeds, ExpandOptions{Max: 1024})
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error, got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d addresses %v, want %d %v", len(got), got, len(tc.want), tc.want)
			}
			for i, w := range tc.want {
				if got[i] != netip.MustParseAddr(w) {
					t.Errorf("index %d: got %s, want %s", i, got[i], w)
				}
			}
		})
	}
}

// A mistyped wide prefix must be refused rather than launching millions of probes.
func TestExpandSeedsRefusesOversizedBlock(t *testing.T) {
	if _, err := ExpandSeeds([]string{"10.0.0.0/8"}, ExpandOptions{Max: 65536}); err == nil {
		t.Fatal("expected a /8 to be refused against a 65536 cap")
	}
}

func TestExpandSeedsRespectsCap(t *testing.T) {
	got, err := ExpandSeeds([]string{"10.0.0.0/24"}, ExpandOptions{Max: 1024})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// /24 minus network and broadcast.
	if len(got) != 254 {
		t.Fatalf("got %d addresses, want 254", len(got))
	}
}

func TestLoopbackIsSkippedUnlessAllowed(t *testing.T) {
	// Skipped by default: discovering 127.0.0.1 is almost always a typo.
	if _, err := ExpandSeeds([]string{"127.0.0.2"}, ExpandOptions{Max: 1024}); err == nil {
		t.Error("a loopback seed was accepted by default")
	} else if !strings.Contains(err.Error(), "allow_loopback") {
		t.Errorf("error does not say how to allow it: %v", err)
	}

	// Allowed on request, so a simulated or lab estate can be discovered.
	got, err := ExpandSeeds([]string{"127.0.0.2"}, ExpandOptions{Max: 1024, AllowLoopback: true})
	if err != nil {
		t.Fatalf("ExpandSeeds(allow loopback): %v", err)
	}
	if len(got) != 1 || got[0].String() != "127.0.0.2" {
		t.Errorf("got %v, want [127.0.0.2]", got)
	}
}

func TestSkippedSeedsReportWhyRatherThanReturningNothing(t *testing.T) {
	// The failure this guards against is a silent empty result: the caller then
	// reports "no probeable addresses" and the operator goes looking for a fault in
	// the collector instead of in their seed list.
	_, err := ExpandSeeds([]string{"224.0.0.1", "0.0.0.0"}, ExpandOptions{Max: 1024})
	if err == nil {
		t.Fatal("multicast and unspecified seeds produced no error")
	}
	if !strings.Contains(err.Error(), "skipped") {
		t.Errorf("error does not explain the skip: %v", err)
	}
}
