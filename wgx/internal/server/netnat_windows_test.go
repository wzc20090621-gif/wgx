//go:build windows

package server

import (
	"net/netip"
	"testing"
	"time"
)

func TestClassifyNetNatEntriesExactMatchOnly(t *testing.T) {
	target := netip.MustParsePrefix("10.254.0.0/24")
	now := time.Date(2026, 11, 23, 3, 0, 0, 0, time.UTC)

	tests := []struct {
		name         string
		entries      []psNetNatEntry
		wantActive   bool
		wantConflict bool
	}{
		{
			name:         "exact match",
			entries:      []psNetNatEntry{{Name: "WgxNat", InternalIPInterfaceAddressPrefix: "10.254.0.0/24"}},
			wantActive:   true,
			wantConflict: false,
		},
		{
			name:         "supernet does not count as active",
			entries:      []psNetNatEntry{{Name: "WgxNat", InternalIPInterfaceAddressPrefix: "10.252.0.0/22"}},
			wantActive:   false,
			wantConflict: true,
		},
		{
			name:         "different /24 conflicts",
			entries:      []psNetNatEntry{{Name: "wg_server_nat", InternalIPInterfaceAddressPrefix: "10.253.0.0/24"}},
			wantActive:   false,
			wantConflict: true,
		},
		{
			name:         "empty entries",
			entries:      nil,
			wantActive:   false,
			wantConflict: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyNetNatEntries("WgxNat", target, tc.entries, now)
			if got.Active != tc.wantActive || got.Conflict != tc.wantConflict {
				t.Fatalf("classifyNetNatEntries(%+v) = Active:%v Conflict:%v (msg=%q), want Active:%v Conflict:%v",
					tc.entries, got.Active, got.Conflict, got.Message, tc.wantActive, tc.wantConflict)
			}
		})
	}
}
