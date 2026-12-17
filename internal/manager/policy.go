package manager

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Dhi13man/tunnelfolio/internal/profiles"
	"github.com/Dhi13man/tunnelfolio/internal/securefs"
	"github.com/Dhi13man/tunnelfolio/internal/tunnel"
)

const validMark = "/proc/sys/net/ipv4/conf/all/src_valid_mark"

var families = []string{"-4", "-6"}

type policyRecord struct {
	Boot, Owner, Profile, Device string
	Index                        int
	UIDs                         []uint32
	Routes                       []netip.Prefix
	RestoreMark, Admitted        bool
	GuardHash                    string
}

type Policy struct {
	path     string
	run      tunnel.CommandRunner
	tailnet  map[string]bool
	prepared map[string]preparedRoute
	policyRecord
}

func OpenPolicy(dir string) (*Policy, error) {
	p := &Policy{path: filepath.Join(dir, "routing.json")}
	err := securefs.ReadJSON(p.path, &p.policyRecord, 1<<20, 0)
	if err != nil && !securefs.IsNotExist(err) {
		return nil, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	if p.Boot != string(boot) {
		if p.Boot != "" {
			if removeErr := os.Remove(p.path); removeErr != nil && !securefs.IsNotExist(removeErr) {
				return nil, removeErr
			}
		}
		p.policyRecord = policyRecord{Boot: string(boot)}
	}
	return p, nil
}

func (p *Policy) save() error {
	_, err := securefs.WriteJSONAtomic(p.path, p.policyRecord, 0, nil)
	return err
}

func bypasses() ([]uint32, error) {
	data, err := securefs.ReadPrivateFile("/etc/tunnelfolio/bypass.conf", 8192, 0)
	if securefs.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseBypasses(data)
}

func parseBypasses(data []byte) ([]uint32, error) {
	var ids []uint32
	for _, line := range strings.Split(string(data), "\n") {
		name := strings.TrimSpace(line)
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		u, err := user.Lookup(name)
		if err != nil || u.Username != name {
			return nil, errors.New("unknown bypass account")
		}
		id, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil || id == 0 || id == 4294967295 || slices.Contains(ids, uint32(id)) || len(ids) >= 100 {
			return nil, errors.New("invalid bypass account")
		}
		ids = append(ids, uint32(id))
	}
	slices.Sort(ids)
	return ids, nil
}

func (p *Policy) command(ctx context.Context, tool, line string) (string, error) {
	args := strings.Fields(line)
	if tool == "nft" {
		args = []string{line}
	}
	out, err := p.run.Run(ctx, tool, args...)
	if err != nil {
		return "", fmt.Errorf("%s policy operation: %w", tool, err)
	}
	return string(out), nil
}

func (p *Policy) rules() map[int]string {
	result := map[int]string{10100: "fwmark 0xca6c lookup 254", 10101: "lookup 254 suppress_prefixlength 0", 10102: "lookup 51820", 10103: "unreachable"}
	for i, id := range p.UIDs {
		result[10000+i] = fmt.Sprintf("uidrange %d-%d lookup 254", id, id)
	}
	return result
}

func (p *Policy) inspect(ctx context.Context, family string, complete bool) ([]int, error) {
	raw, err := p.command(ctx, "ip", family+" -N -d rule show")
	if err != nil {
		return nil, err
	}
	want := p.rules()
	var owned []int
	native := map[int]string{5210: "fwmark 0x80000/0xff0000 lookup 254", 5230: "fwmark 0x80000/0xff0000 lookup 253", 5250: "fwmark 0x80000/0xff0000 7", 5270: "lookup 52"}
	for line := range strings.Lines(raw) {
		key, value, _ := strings.Cut(line, ":")
		n, err := strconv.Atoi(key)
		if err != nil {
			return nil, err
		}
		value = strings.Join(strings.Fields(value), " ")
		if n == 0 && value == "from all lookup 255 proto 2" {
			continue
		}
		if n > 10103 && !strings.Contains(value, "lookup 51820") && !strings.Contains(value, "fwmark 0xca6c") {
			continue
		}
		if rule, ok := native[n]; ok && value == "from all "+rule+" proto 0" {
			delete(native, n)
			continue
		}
		spec, ok := want[n]
		if n == 10103 {
			spec = "7"
		}
		if p.Owner == "" || !ok || value != "from all "+spec+" proto 242" {
			return nil, fmt.Errorf("foreign policy rule at %d", n)
		}
		owned = append(owned, n)
		delete(want, n)
	}
	if complete && len(want) != 0 {
		return nil, errors.New("incomplete policy")
	}
	if len(native) == 0 {
		table, err := p.command(ctx, "ip", family+" route show table 52")
		dns := "100.100.100.100"
		if family == "-6" {
			dns = "fd7a:115c:a1e0::53"
		}
		if err != nil || strings.Contains(table, "default") || !strings.Contains(table, dns+" dev tailscale0") {
			return nil, errors.New("unsafe tailnet table")
		}
		p.tailnet[family] = true
	}
	return owned, nil
}

// nft renders interface indices as names until the device disappears.
// Normalize only index selectors, never name selectors, before comparison.
var indexSelector = regexp.MustCompile(`\b[io]if (?:!= )?"[^"]+"`)

func (p *Policy) firewallHash(ctx context.Context) (string, error) {
	raw, err := p.run.Run(ctx, "nft", "-a", "-n", "list", "table", "inet", "tunnelfolio")
	if err != nil || p.Owner == "" || !strings.Contains(string(raw), "chain "+p.Owner+" {") {
		return "", errors.New("unknown firewall ownership")
	}
	normalized := indexSelector.ReplaceAllStringFunc(string(raw), func(match string) string {
		selector, name, _ := strings.Cut(match, "\"")
		link, e := net.InterfaceByName(strings.TrimSuffix(name, "\""))
		if e != nil {
			return match
		}
		return selector + strconv.Itoa(link.Index)
	})
	return fmt.Sprintf("%x", sha256.Sum256([]byte(normalized))), nil
}

func (p *Policy) preflight(ctx context.Context) error {
	p.tailnet = make(map[string]bool)
	if p.run == nil {
		r, err := tunnel.NewExecRunner("ip", "nft")
		if err != nil {
			return err
		}
		p.run = r
	}
	tables, err := p.command(ctx, "nft", "list tables")
	if err != nil {
		return err
	}
	exists := slices.Contains(strings.Split(tables, "\n"), "table inet tunnelfolio")
	if exists {
		hash, err := p.firewallHash(ctx)
		if err != nil || hash != p.GuardHash {
			return errors.New("foreign firewall table")
		}
	} else if p.Index != 0 {
		return errors.New("missing policy guard")
	}
	for _, family := range families {
		if _, err := p.inspect(ctx, family, false); err != nil {
			return err
		}
		routes, err := p.command(ctx, "ip", family+" -N route show table all")
		if err != nil {
			return err
		}
		for line := range strings.Lines(routes) {
			if strings.Contains(line, " table 51820 ") && (p.Device == "" || !strings.Contains(line, " dev "+p.Device+" ") || !strings.Contains(line, " proto 242")) {
				return errors.New("foreign tunnel route")
			}
		}
	}
	return nil
}

func (p *Policy) guard(ctx context.Context, index int) error {
	var b strings.Builder
	tables, err := p.command(ctx, "nft", "list tables")
	if err != nil {
		return err
	}
	if slices.Contains(strings.Split(tables, "\n"), "table inet tunnelfolio") {
		hash, err := p.firewallHash(ctx)
		if err != nil || hash != p.GuardHash {
			return errors.New("firewall ownership changed")
		}
		b.WriteString("delete table inet tunnelfolio\n")
	}
	fmt.Fprintf(&b, "create table inet tunnelfolio\nadd chain inet tunnelfolio %s\n", p.Owner)
	b.WriteString(`add chain inet tunnelfolio out { type filter hook output priority 100; policy drop; }
add chain inet tunnelfolio transit { type filter hook forward priority 100; policy drop; }
add chain inet tunnelfolio save { type filter hook postrouting priority mangle; policy accept; }
add chain inet tunnelfolio restore { type filter hook prerouting priority mangle; policy accept; }
add rule inet tunnelfolio save meta l4proto udp meta mark 51820 ct mark set meta mark
add rule inet tunnelfolio restore meta l4proto udp ct mark 51820 meta mark set ct mark
add rule inet tunnelfolio out oifname "lo" accept
add rule inet tunnelfolio out meta oifkind "bridge" meta nfproto ipv4 ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept
add rule inet tunnelfolio out meta oifkind "bridge" meta nfproto ipv6 ip6 daddr { fc00::/7, fe80::/10 } accept
add rule inet tunnelfolio transit meta oifkind "bridge" meta nfproto ipv4 ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept
add rule inet tunnelfolio transit meta oifkind "bridge" meta nfproto ipv6 ip6 daddr { fc00::/7, fe80::/10 } accept
add rule inet tunnelfolio out meta mark 51820 accept
add rule inet tunnelfolio out udp sport 68 udp dport 67 accept
add rule inet tunnelfolio out udp sport 546 udp dport 547 accept
add rule inet tunnelfolio out icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
`)
	for _, family := range families {
		if !p.tailnet[family] {
			continue
		}
		proto, network := "ip", "100.64.0.0/10"
		if family == "-6" {
			proto, network = "ip6", "fd7a:115c:a1e0::/48"
		}
		fmt.Fprintf(&b, "add rule inet tunnelfolio out meta nfproto %s meta mark & 0xff0000 == 0x80000 accept\n", map[string]string{"ip": "ipv4", "ip6": "ipv6"}[proto])
		for _, chain := range []string{"out", "transit"} {
			fmt.Fprintf(&b, "add rule inet tunnelfolio %s oifname \"tailscale0\" %s daddr %s accept\n", chain, proto, network)
		}
	}
	for _, uid := range p.UIDs {
		fmt.Fprintf(&b, "add rule inet tunnelfolio out meta skuid %d accept\n", uid)
	}
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, link := range links {
		if link.Name == "tailscale0" || link.Flags&net.FlagUp == 0 || link.Index == index || link.Name == p.Device {
			continue
		}
		addresses, err := link.Addrs()
		if err != nil {
			return err
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				return err
			}
			if prefix.Bits() == 0 || (!prefix.Addr().IsPrivate() && !prefix.Addr().IsLinkLocalUnicast()) {
				continue
			}
			proto := "ip6"
			if prefix.Addr().Is4() {
				proto = "ip"
			}
			for _, chain := range []string{"out", "transit"} {
				fmt.Fprintf(&b, "add rule inet tunnelfolio %s meta oif %d %s daddr %s accept\n", chain, link.Index, proto, prefix.Masked())
			}
		}
	}
	for _, chain := range []string{"out", "transit"} {

		if index != 0 {
			fmt.Fprintf(&b, "add rule inet tunnelfolio %s meta oif %d accept\n", chain, index)
		}
	}
	if index != 0 {
		link, err := net.InterfaceByIndex(index)
		if err != nil {
			return err
		}
		addresses, err := link.Addrs()
		if err != nil {
			return err
		}
		b.WriteString("add chain inet tunnelfolio rawin { type filter hook prerouting priority raw; policy accept; }\n")
		for _, addr := range addresses {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil {
				return err
			}
			proto := "ip6"
			if prefix.Addr().Is4() {
				proto = "ip"
			}
			fmt.Fprintf(&b, "add rule inet tunnelfolio rawin meta iif != %d %s daddr %s fib saddr type != local drop\n", index, proto, prefix.Addr())
		}
	}
	if _, err = p.command(ctx, "nft", b.String()); err != nil {
		return err
	}
	p.GuardHash, err = p.firewallHash(ctx)
	if err != nil {
		return err
	}
	return p.save()
}

func (p *Policy) closeGate(ctx context.Context) error {
	if p == nil || p.Owner == "" {
		return nil
	}
	if err := p.preflight(ctx); err != nil {
		return err
	}
	if err := p.guard(ctx, 0); err != nil {
		return err
	}
	p.Index = 0
	p.Admitted = false
	return p.save()
}

func (p *Policy) clearRules(ctx context.Context) error {
	for _, family := range families {
		owned, err := p.inspect(ctx, family, false)
		if err != nil {
			return err
		}
		specs := p.rules()
		for _, n := range owned {
			if _, err = p.command(ctx, "ip", fmt.Sprintf("%s rule del pref %d %s protocol 242", family, n, specs[n])); err != nil {
				return err
			}
		}
		remaining, err := p.inspect(ctx, family, false)
		if err != nil || len(remaining) != 0 {
			return errors.New("policy cleanup unproved")
		}
	}
	return nil
}

func (p *Policy) release(ctx context.Context) error {
	if p == nil || p.Owner == "" {
		return nil
	}
	if err := p.closeGate(ctx); err != nil {
		return err
	}
	if err := p.clearRules(ctx); err != nil {
		return err
	}
	if p.RestoreMark {
		if err := os.WriteFile(validMark, []byte("0"), 0600); err != nil {
			return err
		}
	}
	if hash, err := p.firewallHash(ctx); err != nil || hash != p.GuardHash {
		return errors.New("firewall ownership changed")
	}
	if _, err := p.command(ctx, "nft", "delete table inet tunnelfolio"); err != nil {
		return err
	}
	if err := os.Remove(p.path); err != nil && !securefs.IsNotExist(err) {
		return err
	}
	p.policyRecord = policyRecord{Boot: p.Boot}
	return nil
}

func (p *Policy) stage(ctx context.Context, id string, ids []uint32) error {
	if err := p.preflight(ctx); err != nil {
		return err
	}
	if p.Owner != "" {
		if err := p.closeGate(ctx); err != nil {
			return err
		}
		if err := p.clearRules(ctx); err != nil {
			return err
		}
	} else {
		p.Owner = "tf" + rand.Text()
	}
	p.Profile = id
	p.UIDs = ids
	p.Device = ""
	p.Routes = nil
	mark, err := os.ReadFile(validMark)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(mark)) == "0" {
		p.RestoreMark = true
	}
	if err = p.save(); err != nil {
		return err
	}
	if err = p.guard(ctx, 0); err != nil {
		return err
	}
	if p.RestoreMark {
		if err = os.WriteFile(validMark, []byte("1"), 0600); err != nil {
			return err
		}
	}
	mark, err = os.ReadFile(validMark)
	if err != nil || strings.TrimSpace(string(mark)) != "1" {
		return errors.New("failed to enable marked reverse path validation")
	}
	specs := p.rules()
	for _, family := range families {
		for n := 10103; n >= 10000; n-- {
			if spec, ok := specs[n]; ok {
				if _, err = p.command(ctx, "ip", fmt.Sprintf("%s rule add pref %d %s protocol 242", family, n, spec)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (p *Policy) admit(ctx context.Context, r profiles.Routing) error {
	link, err := net.InterfaceByName(r.Device)
	if err != nil {
		return err
	}
	p.Device = r.Device
	p.Routes = r.Prefixes
	if err = p.save(); err != nil {
		return err
	}
	seen := map[netip.Prefix]bool{}
	for _, prefix := range r.Prefixes {
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		family := "-6"
		if prefix.Addr().Is4() {
			family = "-4"
		}
		if _, err = p.command(ctx, "ip", family+" route add "+prefix.String()+" dev "+r.Device+" table 51820 protocol 242"); err != nil {
			return err
		}
	}
	p.Index = link.Index
	if err = p.save(); err != nil {
		return err
	}
	if err = p.verify(ctx, p.Profile); err != nil {
		return err
	}
	if err = p.guard(ctx, link.Index); err != nil {
		return err
	}
	p.Admitted = true
	return p.save()
}

func (p *Policy) verify(ctx context.Context, id string) error {
	if p == nil || p.Owner == "" {
		return nil
	}
	if err := p.preflight(ctx); err != nil {
		return err
	}
	link, err := net.InterfaceByName(p.Device)
	if p.Profile != id || err != nil || link.Index != p.Index || link.Flags&net.FlagUp == 0 {
		return tunnel.ErrIdentityConflict
	}
	for _, family := range families {
		if _, err = p.inspect(ctx, family, true); err != nil {
			return err
		}
		want := map[netip.Prefix]bool{}
		for _, prefix := range p.Routes {
			if prefix.Addr().Is4() == (family == "-4") {
				want[prefix] = true
			}
		}
		if len(want) == 0 {
			continue
		}
		raw, err := p.command(ctx, "ip", family+" -N route show table 51820")
		if err != nil {
			return err
		}
		for line := range strings.Lines(raw) {
			dst := strings.Fields(line)[0]
			if dst == "default" {
				dst = "::/0"
				if family == "-4" {
					dst = "0.0.0.0/0"
				}
			}
			if a, e := netip.ParseAddr(dst); e == nil {
				dst = netip.PrefixFrom(a, a.BitLen()).String()
			}
			prefix, e := netip.ParsePrefix(dst)
			if e != nil || !want[prefix] {
				return tunnel.ErrIdentityConflict
			}
			delete(want, prefix)
		}
		if len(want) != 0 {
			return errors.New("incomplete tunnel routes")
		}
	}
	return nil
}

func (m *Manager) verifyActive(ctx context.Context, profile profiles.Profile) error {
	if m.policy == nil {
		return nil
	}
	r, err := m.store.Routing(profile)
	if err != nil {
		return err
	}
	if (r.Full() || m.policy.Owner != "") && !m.policy.Admitted {
		return tunnel.ErrIdentityConflict
	}
	return m.policy.verify(ctx, profile.ID)
}

func rewriteWire(ctx context.Context, path string, up bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	data, err = profiles.WireExecution(ctx, data, up)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

type preparedRoute struct {
	data []byte
	ids  []uint32
}

func (m *Manager) prepareRoute(ctx context.Context, profile profiles.Profile) (preparedRoute, error) {
	r, err := m.store.Routing(profile)
	if err != nil {
		return preparedRoute{}, err
	}
	if profile.Protocol != profiles.ProtocolOpenVPN && !r.Full() {
		return preparedRoute{}, nil
	}
	ids, err := bypasses()
	if err != nil {
		return preparedRoute{}, err
	}
	data, err := m.store.VerifiedData(profile)
	if err != nil {
		return preparedRoute{}, err
	}
	if profile.Protocol == profiles.ProtocolOpenVPN {
		data, err = profiles.OpenExecution(ctx, data)
	} else {
		data, err = profiles.WireExecution(ctx, data, true)
	}
	return preparedRoute{data, ids}, err
}

func (p *Policy) commit(ctx context.Context) error {
	if p == nil || p.Admitted {
		return nil
	}
	return p.release(ctx)
}

func (m *Manager) activate(ctx context.Context, backend tunnel.Backend, profile profiles.Profile, path string) error {
	runtime := runtimeProfileAt(profile, path)
	p := m.policy
	if p == nil {
		return backend.Start(ctx, runtime)
	}
	r, err := m.store.Routing(profile)
	if err != nil {
		return err
	}
	ovpn := profile.Protocol == profiles.ProtocolOpenVPN
	runtime.ManagedWireGuardRoutes = !ovpn && r.Full()
	if ovpn || r.Full() {
		prepared, ok := p.prepared[profile.ID]
		if !ok {
			prepared, err = m.prepareRoute(ctx, profile)
			if err != nil {
				return err
			}
		}
		if err = os.WriteFile(path, prepared.data, 0600); err != nil {
			return err
		}
		if err = p.stage(ctx, profile.ID, prepared.ids); err != nil {
			return err
		}
	}
	if err = backend.Start(ctx, runtime); err != nil {
		return err
	}
	if ovpn {
		var push string
		r.Device, push, err = backend.(*tunnel.OpenVPNAdapter).Negotiation()
		if err == nil && r.Device == "" {
			err = tunnel.ErrObservationFailed
		}
		if err == nil {
			err = r.Negotiated(push)
		}
	}
	if err == nil {
		if r.Full() {
			err = p.admit(ctx, r)
		} else {
			if ovpn {
				for _, prefix := range r.Prefixes {
					if _, err = p.command(ctx, "ip", "route add "+prefix.String()+" dev "+r.Device+" protocol 242"); err != nil {
						break
					}
				}
			}

		}
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), m.timeout)
		defer cancel()
		if stopErr := errors.Join(p.closeGate(cleanup), backend.Stop(cleanup, runtime)); stopErr != nil {
			return errors.Join(err, stopErr, tunnel.ErrCleanupUnproved)
		}
	}
	return err
}
