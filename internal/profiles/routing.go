package profiles

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
)

// Routing reads only verified objects. Rewriting is confined to the execution copy.
type Routing struct {
	Prefixes []netip.Prefix
	Options  [][]string
	Device   string
	Pull     bool
}

func (s *Store) VerifiedData(p Profile) ([]byte, error) { return s.readValidatedObject(p) }

func (s *Store) Routing(p Profile) (Routing, error) {
	data, err := s.readValidatedObject(p)
	if err != nil {
		return Routing{}, err
	}
	if p.Protocol == ProtocolOpenVPN {
		var r Routing
		err = parseOpenVPN(data, func(args []string) {
			switch args[0] {
			case "dev":
				r.Device = args[1]
			case "client", "pull":
				r.Pull = true
			case "route", "route-ipv6", "redirect-gateway", "route-nopull", "pull-filter":
				r.Options = append(r.Options, args)
			}
		})
		return r, err
	}
	return wireRoutes(data, p.Identifier)
}

func wireRoutes(data []byte, device string) (Routing, error) {
	sections, err := parseWireGuardSections(data)
	if err != nil {
		return Routing{}, err
	}
	table := strings.ToLower(singleValue(sections[0], "table"))
	if table != "" && table != "auto" {
		return Routing{}, nil
	}
	r := Routing{Device: device}
	for _, peer := range sections[1:] {
		for _, v := range splitList(singleValue(peer, "allowedips")) {
			p, err := netip.ParsePrefix(v)
			if err != nil {
				return Routing{}, err
			}
			r.Prefixes = append(r.Prefixes, p.Masked())
		}
	}
	return r, nil
}

// Fold sibling networks to detect defaults expressed as multiple routes.
func (r Routing) Full() bool {
	seen := map[netip.Prefix]bool{}
	for _, p := range r.Prefixes {
		for {
			if p.Bits() == 0 {
				return true
			}
			seen[p] = true
			b := p.Addr().AsSlice()
			bit := p.Bits() - 1
			b[bit/8] ^= 128 >> uint(bit%8)
			a, _ := netip.AddrFromSlice(b)
			if !seen[netip.PrefixFrom(a, p.Bits())] {
				break
			}
			p = netip.PrefixFrom(p.Addr(), bit).Masked()
		}
	}
	return false
}

func WireExecution(ctx context.Context, data []byte, up bool) ([]byte, error) {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		raw, _, _ := strings.Cut(line, "#")
		key, val, assignment := strings.Cut(raw, "=")
		if !assignment && strings.EqualFold(strings.TrimSpace(strings.Trim(strings.TrimSpace(raw), "[]")), "interface") {
			lines[i] = "[Interface]\nTable = off\nFwMark = 51820"
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "table":
			lines[i] = ""
		case "endpoint":
			if !up {
				continue
			}
			host, port, err := net.SplitHostPort(strings.TrimSpace(val))
			if err != nil {
				return nil, err
			}
			if _, err := netip.ParseAddr(host); err == nil {
				continue
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("cannot resolve WireGuard endpoint")
			}
			lines[i] = "Endpoint = " + net.JoinHostPort(ips[0].Unmap().String(), port)
		}
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// Resolve remote hosts before the closed guard takes away ordinary DNS.
func OpenExecution(ctx context.Context, data []byte) ([]byte, error) {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		args, e := tokenizeOpenVPNLine(line)
		if e != nil || len(args) < 2 || strings.TrimLeft(args[0], "-") != "remote" {
			continue
		}
		if _, e = netip.ParseAddr(args[1]); e == nil {
			continue
		}
		network := "ip"
		if len(args) == 4 {
			if strings.Contains(args[3], "6") {
				network = "ip6"
			} else if strings.Contains(args[3], "4") {
				network = "ip4"
			}
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, network, args[1])
		if e != nil || len(ips) == 0 {
			return nil, errors.New("cannot resolve OpenVPN endpoint")
		}
		for _, arg := range args[2:] {
			if strings.ContainsAny(arg, " \t\\\"'") {
				return nil, errors.New("invalid remote option")
			}
		}
		args[1] = ips[0].Unmap().String()
		lines[i] = strings.Join(args, " ")
	}
	return []byte(strings.Join(lines, "\n") + "\nroute-noexec\nmark 51820\n"), nil
}

func (r *Routing) Negotiated(push string) error {
	if r.Pull {
		if push == "" {
			return errors.New("missing OpenVPN push")
		}
		local := r.Options
	pushed:
		for _, line := range strings.Split(push, ",") {
			for _, opt := range local {
				if opt[0] == "route-nopull" {
					continue pushed
				}
				if opt[0] == "pull-filter" && strings.HasPrefix(line, opt[2]) {
					if opt[1] == "ignore" {
						continue pushed
					}
					break
				}
			}
			tokens, err := tokenizeOpenVPNLine(line)
			if err != nil {
				return err
			}
			if len(tokens) > 0 && (tokens[0] == "route" || tokens[0] == "route-ipv6" || tokens[0] == "redirect-gateway") {
				r.Options = append(r.Options, tokens)
			}
		}
	}
	invalid := errors.New("unsupported negotiated route")
	for _, opt := range r.Options {
		switch opt[0] {
		case "redirect-gateway":
			v4 := true
			for _, flag := range opt[1:] {
				if flag == "!ipv4" {
					v4 = false
				}
				if flag == "ipv6" {
					r.Prefixes = append(r.Prefixes, netip.MustParsePrefix("::/0"))
				}
			}
			if v4 {
				r.Prefixes = append(r.Prefixes, netip.MustParsePrefix("0.0.0.0/0"))
			}
		case "route", "route-ipv6":
			if len(opt) < 2 {
				return invalid
			}
			if opt[0] == "route-ipv6" {
				p, err := netip.ParsePrefix(opt[1])
				if err != nil || !p.Addr().Is6() || len(opt) > 2 {
					return invalid
				}
				r.Prefixes = append(r.Prefixes, p.Masked())
				continue
			}
			a, err := netip.ParseAddr(opt[1])
			if err != nil || !a.Is4() {
				return invalid
			}
			bits := 32
			if len(opt) > 2 {
				mask := net.ParseIP(opt[2]).To4()
				n, size := net.IPMask(mask).Size()
				if size != 32 {
					return invalid
				}
				bits = n
			}
			if len(opt) > 3 && opt[3] != "vpn_gateway" {
				return invalid
			}
			r.Prefixes = append(r.Prefixes, netip.PrefixFrom(a, bits).Masked())
		}
	}
	return nil
}
