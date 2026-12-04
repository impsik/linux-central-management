package internal

import "testing"

func TestNativePackageManagerForMixedInventoryTools(t *testing.T) {
	for _, tt := range []struct {
		id, like, want string
		dpkg, rpm      bool
	}{
		{"rhel", "fedora", "rpm", true, true},
		{"rhel", "fedora", "", true, false},
		{"ubuntu", "debian", "dpkg", true, true},
		{"ubuntu", "debian", "", false, true},
		{"debian", "", "dpkg", true, false},
		{"custom-rpm", "rhel fedora", "rpm", true, true},
		{"unknown", "", "", true, true},
		{"unknown", "", "rpm", false, true},
	} {
		t.Run(tt.id, func(t *testing.T) {
			got := selectPackageManager(map[string]string{"ID": tt.id, "ID_LIKE": tt.like}, tt.dpkg, tt.rpm)
			if got != tt.want {
				t.Errorf("native manager = %q, want %q", got, tt.want)
			}
		})
	}
}
