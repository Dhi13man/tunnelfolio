package manager

import (
	"slices"
	"testing"
)

func TestBypassAccounts(t *testing.T) {
	for _, bad := range []string{"root", "daemon\ndaemon", "does-not-exist-tunnelfolio", "daemon # trailing"} {
		if _, err := parseBypasses([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	a, err := parseBypasses([]byte("bin\n# test\n\ndaemon\n"))
	if err != nil || len(a) != 2 || !slices.IsSorted(a) {
		t.Fatalf("bypasses: %v %v", a, err)
	}
	b, err := parseBypasses([]byte("daemon\nbin"))
	if err != nil || !slices.Equal(a, b) {
		t.Fatalf("reordered: %v %v", b, err)
	}
}
