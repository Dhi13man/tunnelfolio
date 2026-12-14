package profiles

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestWireRoutes(t *testing.T) {
	for _, tc := range []struct {
		table, allowed string
		full           bool
	}{
		{"", "::0/0", true}, {"auto", "0.0.0.0/1,128.0.0.0/1", true}, {"auto", "0.0.0.0/1,128.0.0.0/2", false},
		{"off", "0.0.0.0/0", false}, {"123", "::/0", false},
	} {
		data := "[Interface]\n"
		if tc.table != "" {
			data += "Table = " + tc.table + "\n"
		}
		data += "[Peer]\nAllowedIPs = " + tc.allowed + "\nEndpoint = 192.0.2.1:1234\n"
		r, err := wireRoutes([]byte(data), "wg0")
		if err != nil || r.Full() != tc.full {
			t.Fatalf("%+v: %v, %v", tc, r, err)
		}
		if !tc.full {
			continue
		}
		for _, up := range []bool{true, false} {
			b, err := WireExecution(context.Background(), []byte(data), up)
			if err != nil || !strings.Contains(string(b), "Endpoint = 192.0.2.1:1234") || strings.Count(string(b), "Table") != 1 || !strings.Contains(string(b), "Table = off\nFwMark = 51820") {
				t.Fatalf("execution: %q %v", b, err)
			}
		}
	}
}

func TestOpenVPNRoutes(t *testing.T) {
	for _, tc := range []struct {
		local     []string
		push      string
		full, bad bool
	}{
		{nil, "redirect-gateway def1", true, false},
		{nil, "route 0.0.0.0 128.0.0.0,route 128.0.0.0 128.0.0.0", true, false},
		{nil, "route 10.0.0.0 255.0.0.0", false, false},
		{[]string{"route-nopull"}, "redirect-gateway def1", false, false},
		{[]string{"pull-filter", "ignore", "redirect-gateway"}, "redirect-gateway def1", false, false},
		{[]string{"redirect-gateway", "ipv6", "!ipv4"}, "ping 1", true, false},
		{nil, "", false, true}, {nil, "route 10.0.0.0 255.0.255.0", false, true},
	} {
		r := Routing{Pull: true}
		if tc.local != nil {
			r.Options = append(r.Options, tc.local)
		}
		if err := r.Negotiated(tc.push); (err != nil) != tc.bad || r.Full() != tc.full {
			t.Fatalf("%+v: %v %v", tc, r, err)
		}
		if len(tc.local) == 3 && tc.local[1] == "ipv6" && r.Prefixes[0] != netip.MustParsePrefix("::/0") {
			t.Fatal("unexpected IPv4 default")
		}
	}
}
