#!/bin/sh
set -eu

[ "$(id -u)" -eq 0 ] || {
	echo "network namespace test must run as root" >&2
	exit 1
}
for command in go ip nft ping setpriv python3 wg wg-quick openvpn openssl curl jq pgrep sed; do
	command -v "$command" >/dev/null 2>&1 || {
		echo "missing test command: $command" >&2
		exit 1
	}
done

source_root=${GITHUB_WORKSPACE:-$(pwd)}
case $source_root in
/*) ;;
*) echo "source root must be absolute" >&2; exit 1 ;;
esac
namespace=tunnelfolio-ci-$$
fixture=/run/$namespace
binary=/tmp/$namespace
netns_config=/etc/netns/$namespace
probes=
created_config=false
manager_pid=
openvpn_server_pid=
wireguard_object=
wireguard_identifier=
wireguard_second_identifier=
broken_object=
broken_identifier=

wireguard_quick_path() {
	ident=$1
	library=$2
	if [ -n "$ident" ] && [ -f "/etc/wireguard/$ident.conf" ]; then
		printf '%s\n' "/etc/wireguard/$ident.conf"
	else
		printf '%s\n' "$library"
	fi
}

cleanup() {
	status=$?
	for pid in $probes; do kill "$pid" 2>/dev/null || true; done
	if [ "$status" -ne 0 ]; then
		for log in "$fixture/server.log" "$fixture/openvpn-server.log"; do
			if [ -f "$log" ]; then
				echo "--- ${log##*/} (tail)" >&2
				tail -n 80 "$log" >&2
			fi
		done
		echo "--- ip link ---" >&2
		ip netns exec "$namespace" ip -d link show >&2 || true
		echo "--- openvpn processes ---" >&2
		ps -ww -eo pid,args | grep -F openvpn | grep -v grep >&2 || true
		echo "--- fixture json ---" >&2
		for json in "$fixture"/status-*.json "$fixture"/connect-*.json "$fixture"/switch-*.json; do
			if [ -f "$json" ]; then
				echo "== ${json##*/} ==" >&2
				cat "$json" >&2
				echo >&2
			fi
		done
	fi
	if [ -n "$manager_pid" ]; then
		kill "$manager_pid" 2>/dev/null || true
		wait "$manager_pid" 2>/dev/null || true
	fi
	if [ -n "$openvpn_server_pid" ]; then
		kill "$openvpn_server_pid" 2>/dev/null || true
		wait "$openvpn_server_pid" 2>/dev/null || true
	fi
	if [ -n "$wireguard_object" ]; then
		ip netns exec "$namespace" wg-quick down "$(wireguard_quick_path "$wireguard_identifier" "$wireguard_object")" >/dev/null 2>&1 || true
	fi
	if [ -n "$broken_object" ]; then
		ip netns exec "$namespace" wg-quick down "$(wireguard_quick_path "$broken_identifier" "$broken_object")" >/dev/null 2>&1 || true
	fi
	rm -f /etc/wireguard/tfstrip.conf
	[ -z "$wireguard_identifier" ] || rm -f "/etc/wireguard/$wireguard_identifier.conf"
	[ -z "$wireguard_second_identifier" ] || rm -f "/etc/wireguard/$wireguard_second_identifier.conf"
	[ -z "$broken_identifier" ] || rm -f "/etc/wireguard/$broken_identifier.conf"
	ip netns delete "$namespace-ctr" 2>/dev/null || true
	ip netns delete "$namespace-client" 2>/dev/null || true
	ip netns delete "$namespace-wan" 2>/dev/null || true
	if [ "$created_config" = true ]; then rmdir /etc/tunnelfolio; fi
	ip netns delete "$namespace" 2>/dev/null || true
	[ ! -e "$fixture" ] || find "$fixture" -depth -delete
	[ ! -e "$binary" ] || find "$binary" -delete
	[ ! -e "$netns_config" ] || find "$netns_config" -depth -delete
	return "$status"
}
trap cleanup EXIT HUP INT TERM

install -d -m 0700 "$fixture" "$fixture/certs" "$fixture/state" "$netns_config"
if [ ! -d /etc/tunnelfolio ]; then
	install -d -m 0700 /etc/tunnelfolio
	created_config=true
fi
install -d -m 0700 "$netns_config/tunnelfolio"
printf 'bin\ndaemon\n' > "$netns_config/tunnelfolio/bypass.conf"
chmod 0600 "$netns_config/tunnelfolio/bypass.conf"
printf 'nameserver 192.0.2.53\n' > "$netns_config/resolv.conf"
chmod 0600 "$netns_config/resolv.conf"
proxy_token=tunnelfolio-test-proxy-token-value
printf '%s\n' "$proxy_token" > "$fixture/proxy-token"
chmod 0600 "$fixture/proxy-token"

private_key=$(wg genkey)
peer_key=$(printf '%s' "$private_key" | wg pubkey)
cat > "$fixture/wgtest.conf" <<EOF
[Interface]
PrivateKey = $private_key
Address = 192.0.2.1/32
Table = off

[Peer]
PublicKey = $peer_key
AllowedIPs = 198.51.100.1/32
Endpoint = 192.0.2.2:51820
EOF
second_private_key=$(wg genkey)
second_peer_key=$(printf '%s' "$second_private_key" | wg pubkey)
cat > "$fixture/wgsecond.conf" <<EOF
[Interface]
PrivateKey = $second_private_key
Address = 192.0.2.3/32
Table = off

[Peer]
PublicKey = $second_peer_key
AllowedIPs = 198.51.100.2/32
Endpoint = 192.0.2.4:51820
EOF
broken_private_key=$(wg genkey)
broken_peer_key=$(printf '%s' "$broken_private_key" | wg pubkey)
cat > "$fixture/broken.conf" <<EOF
[Interface]
PrivateKey = $broken_private_key
Address = 192.0.2.5/32
Table = off

[Peer]
PublicKey = $broken_peer_key
AllowedIPs = 198.51.100.3/32
Endpoint = 192.0.2.6:51820
EOF
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
	-keyout "$fixture/certs/ca.key" \
	-out "$fixture/certs/ca.crt" \
	-subj /CN=TunnelfolioTestCA >/dev/null 2>&1
for identity in server client; do
	openssl req -newkey rsa:2048 -nodes \
		-keyout "$fixture/certs/$identity.key" \
		-out "$fixture/$identity.csr" \
		-subj "/CN=TunnelfolioTest$identity" >/dev/null 2>&1
	printf 'keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%sAuth\n' "$identity" > "$fixture/$identity.ext"
	openssl x509 -req -days 1 \
		-in "$fixture/$identity.csr" \
		-CA "$fixture/certs/ca.crt" \
		-CAkey "$fixture/certs/ca.key" \
		-set_serial "$(test "$identity" = server && printf 1 || printf 2)" \
		-extfile "$fixture/$identity.ext" \
		-out "$fixture/certs/$identity.crt" >/dev/null 2>&1
done
{
	printf '%s\n' \
		'client' \
		'dev tunclient' \
		'proto udp' \
		'remote 127.0.0.1 11940' \
		'nobind' \
		'remote-cert-tls server' \
		'auth-nocache' \
		'<ca>'
	cat "$fixture/certs/ca.crt"
	printf '%s\n' '</ca>' '<cert>'
	cat "$fixture/certs/client.crt"
	printf '%s\n' '</cert>' '<key>'
	cat "$fixture/certs/client.key"
	printf '%s\n' '</key>'
} > "$fixture/null.ovpn"
sed 's/^dev tunclient$/dev tunsecond/; /^client$/a\
route-nopull\
redirect-gateway def1
' "$fixture/null.ovpn" > "$fixture/second.ovpn"
cat > "$fixture/openvpn-server.conf" <<EOF
dev tunserver
disable-dco
proto udp
local 127.0.0.1
port 11940
topology subnet
server 10.8.0.0 255.255.255.0
tls-server
push "redirect-gateway def1"
ca $fixture/certs/ca.crt
cert $fixture/certs/server.crt
key $fixture/certs/server.key
dh none
keepalive 1 10
verb 3
EOF
chmod 0600 "$fixture/"*.conf "$fixture/"*.ovpn "$fixture/certs/"* "$fixture/openvpn-server.conf"

(cd "$source_root" && go build -trimpath -o "$binary" ./cmd/tunnelfolio)
ip netns add "$namespace"
ip netns exec "$namespace" ip link set lo up
ns() { ip netns exec "$namespace" "$@"; }
ip netns add "$namespace-wan"
wan() { ip netns exec "$namespace-wan" "$@"; }
ns ip link add uplink type veth peer name router netns "$namespace-wan"
ns ip link set uplink up
wan ip link set router up
wan ip link set lo up
ns ip addr add 192.0.2.10/24 dev uplink
wan ip addr add 192.0.2.254/24 dev router
wan ip addr add 203.0.113.10/32 dev lo
ns ip route add default via 192.0.2.254
ns ip -6 addr add 2001:db8:1::10/64 dev uplink nodad
wan ip -6 addr add 2001:db8:1::fe/64 dev router nodad
wan ip -6 addr add 2001:db8:2::1/128 dev lo nodad
ns ip -6 route add default via 2001:db8:1::fe
ip netns add "$namespace-client"
client() { ip netns exec "$namespace-client" "$@"; }
ns ip link add lan type veth peer name peer netns "$namespace-client"
ns ip link set lan up
ns ip addr add 10.23.0.1/24 dev lan
client ip link set peer up
client ip addr add 10.23.0.2/24 dev peer
client ip route add default via 10.23.0.1
wan ip route add 10.23.0.0/24 via 192.0.2.10
ns sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
client ping -c 1 -W 1 203.0.113.10 >/dev/null
ns ip link add tailscale0 type dummy
ns ip link set tailscale0 up
ns ip route add table 52 100.100.100.100 dev tailscale0
ns ip -6 route add table 52 fd7a:115c:a1e0::53 dev tailscale0
ns ip -6 route add table 52 fd7a:115c:a1e0::/48 dev tailscale0
for family in -4 -6; do
	ns ip "$family" rule add pref 5210 fwmark 0x80000/0xff0000 lookup main
	ns ip "$family" rule add pref 5230 fwmark 0x80000/0xff0000 lookup default
	ns ip "$family" rule add pref 5250 fwmark 0x80000/0xff0000 unreachable
	ns ip "$family" rule add pref 5270 lookup 52
done
ns ping -c 1 -W 1 203.0.113.10 >/dev/null
ns ping -6 -c 1 -W 1 2001:db8:2::1 >/dev/null
ip netns exec "$namespace" openvpn --config "$fixture/openvpn-server.conf" \
	>"$fixture/openvpn-server.log" 2>&1 &
openvpn_server_pid=$!
sleep 0.5

request() {
	method=$1
	path=$2
	body=${3-}
	set -- --silent --show-error --fail --max-time 40 \
		--header "X-Tunnelfolio-Proxy-Token: $proxy_token" \
		--header 'X-Forwarded-Proto: https' \
		--header 'X-Forwarded-Host: vpn.example.test' \
		--header 'X-Remote-User: ci' \
		--request "$method"
	if [ "$method" != GET ]; then
		set -- "$@" --header 'Origin: https://vpn.example.test' --header 'Content-Type: application/json'
	fi
	if [ -n "$body" ]; then
		set -- "$@" --data "$body"
	fi
	ip netns exec "$namespace" curl "$@" "http://127.0.0.1:50001$path"
}

request_form() {
	path=$1
	shift
	set -- --silent --show-error --fail --max-time 40 \
		--header "X-Tunnelfolio-Proxy-Token: $proxy_token" \
		--header 'X-Forwarded-Proto: https' \
		--header 'X-Forwarded-Host: vpn.example.test' \
		--header 'X-Remote-User: ci' \
		--header 'Origin: https://vpn.example.test' \
		"$@"
	ip netns exec "$namespace" curl "$@" "http://127.0.0.1:50001$path"
}

# wg-quick strip (used during WireGuard inspect) runs `stat -c '0%#a'`.
# Ubuntu 26's default uutils stat can reject or misformat that conversion.
# A PATH prefix is not enough: wg-quick prepends /usr/bin to PATH. Bind-mount
# the already-installed GNU tools over /usr/bin for this ephemeral CI job.
setup_gnu_coreutils_path() {
	for tool in stat readlink; do
		gnu=$(command -v "gnu$tool" || true)
		target=/usr/bin/$tool
		if [ -n "$gnu" ] && [ -x "$gnu" ] && [ -e "$target" ]; then
			mount --bind "$gnu" "$target"
			echo "network-namespace bound $gnu over $target" >&2
		fi
	done
	manager_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}

preflight_wg_quick_strip() {
	sample=$fixture/wg-quick-strip.conf
	cp "$fixture/wgtest.conf" "$sample"
	chmod 600 "$sample"
	mkdir -p /etc/wireguard
	chmod 700 /etc/wireguard
	cp "$sample" /etc/wireguard/tfstrip.conf
	chmod 600 /etc/wireguard/tfstrip.conf
	if PATH="$manager_path" wg-quick strip /etc/wireguard/tfstrip.conf \
		>"$fixture/wg-quick-strip.out" 2>"$fixture/wg-quick-strip.err"; then
		rm -f /etc/wireguard/tfstrip.conf
		echo "wg-quick strip preflight ok via /etc/wireguard/tfstrip.conf" >&2
		return 0
	fi
	echo "wg-quick strip via /etc/wireguard failed:" >&2
	cat "$fixture/wg-quick-strip.err" >&2
	echo "--- wg-quick lines 1-55 ---" >&2
	sed -n '1,55p' /usr/bin/wg-quick >&2 || true
	echo "--- ids and paths ---" >&2
	id -a >&2
	ip netns exec "$namespace" id -a >&2 || true
	ls -ld /run "$fixture" "$sample" >&2
	ip netns exec "$namespace" ls -ld /run "$fixture" "$sample" >&2 || true
	echo "--- stat 0%#a host/netns ---" >&2
	stat -c 'file=0%#a dir=0%#a' "$sample" "${sample%/*}" >&2 || true
	ip netns exec "$namespace" env PATH="$manager_path" stat -c 'file=0%#a dir=0%#a' "$sample" "${sample%/*}" >&2 || true
	echo "--- cat file in netns ---" >&2
	ip netns exec "$namespace" cat "$sample" >&2 || echo "netns cat failed: $?" >&2
	echo "--- host wg-quick strip ---" >&2
	if PATH="$manager_path" wg-quick strip "$sample" >"$fixture/wg-quick-strip.host.out" 2>"$fixture/wg-quick-strip.host.err"; then
		echo "host strip ok" >&2
	else
		echo "host strip failed:" >&2
		cat "$fixture/wg-quick-strip.host.err" >&2
	fi
	echo "--- netns wg-quick strip ---" >&2
	if ! ip netns exec "$namespace" env PATH="$manager_path" wg-quick strip "$sample" \
		>"$fixture/wg-quick-strip.out" 2>"$fixture/wg-quick-strip.err"; then
		echo "wg-quick strip preflight failed:" >&2
		cat "$fixture/wg-quick-strip.err" >&2
		tmp_sample=/tmp/tunnelfolio-wg-quick-strip.conf
		cp "$sample" "$tmp_sample"
		chmod 600 "$tmp_sample"
		echo "--- netns strip from /tmp ---" >&2
		ip netns exec "$namespace" env PATH="$manager_path" wg-quick strip "$tmp_sample" >&2 || true
		chmod 755 "$fixture"
		chmod 644 "$sample"
		echo "--- netns strip after 0755/0644 ---" >&2
		ip netns exec "$namespace" env PATH="$manager_path" wg-quick strip "$sample" >&2 || true
		chmod 700 "$fixture"
		chmod 600 "$sample"
		return 1
	fi
}

start_manager() {
	ip netns exec "$namespace" env PATH="$manager_path" \
		"$binary" \
		--listen 127.0.0.1:50001 \
		--state-dir "$fixture/state" \
		--trusted-proxy \
		--proxy-token-file "$fixture/proxy-token" \
		>>"$fixture/server.log" 2>&1 &
	manager_pid=$!
	ready=false
	for unused in 1 2 3 4 5 6 7 8 9 10; do
		if request GET /healthz > "$fixture/health.json" 2>/dev/null; then
			ready=true
			break
		fi
		sleep 0.2
	done
	test "$ready" = true
}

crash_manager() {
	kill -KILL "$manager_pid"
	wait "$manager_pid" 2>/dev/null || true
	manager_pid=
}

import_profile() {
	profile_path=$1
	filename=$2
	result_path=$3
	request_form /api/imports/inspect -F "files=@$profile_path;filename=$filename" > "$fixture/inspect.json"
	if ! jq -e '.commit_ready == true and (.inspection_records | length == 1)' "$fixture/inspect.json" >/dev/null; then
		echo "profile inspection was not commit-ready for $filename:" >&2
		cat "$fixture/inspect.json" >&2
		return 1
	fi
	records=$(jq -c '.inspection_records' "$fixture/inspect.json")
	receipt=$(jq -r '.receipt' "$fixture/inspect.json")
	revision=$(jq -r '.library_revision' "$fixture/inspect.json")
	metadata=$(jq -c '{"0": {"display_name": .suggestions[0].display_name, "group": "Tests", "location": "Lab"}}' "$fixture/inspect.json")
	request_form /api/profiles/import \
		-F "files=@$profile_path;filename=$filename" \
		-F "inspection_records=$records" \
		-F "metadata=$metadata" \
		-F "receipt=$receipt" \
		-F "library_revision=$revision" \
		-F 'trust_profile_policy=true' > "$result_path"
	jq -e '.records[0].result == "imported"' "$result_path" >/dev/null
}

wait_for_lifecycle() {
	result_path=$1
	expected=$2
	temporary=$result_path.tmp
	attempt=0
	while [ "$attempt" -lt 175 ]; do
		attempt=$((attempt + 1))
		if request GET /api/status > "$temporary" 2>/dev/null &&
			jq -e --arg expected "$expected" '.lifecycle == $expected' "$temporary" >/dev/null; then
			mv "$temporary" "$result_path"
			return 0
		fi
		sleep 0.2
	done
	[ ! -f "$temporary" ] || mv "$temporary" "$result_path"
	echo "status did not reach lifecycle $expected" >&2
	return 1
}

openvpn_client_pids() {
	pgrep -f "^.*openvpn --config $fixture/state/library/\\.executions/exec-[^/]*/profile\\.ovpn --verb 3 --suppress-timestamps( --disable-dco)?$" || true
}

wait_for_openvpn_absence() {
	device=$1
	attempt=0
	while [ "$attempt" -lt 50 ]; do
		attempt=$((attempt + 1))
		if ! ip netns exec "$namespace" ip link show "$device" >/dev/null 2>&1 &&
			[ -z "$(openvpn_client_pids)" ]; then
			return 0
		fi
		sleep 0.2
	done
	echo "OpenVPN state did not become absent for $device" >&2
	return 1
}

setup_gnu_coreutils_path
preflight_wg_quick_strip
start_manager
grep -F '"live":true' "$fixture/health.json"
import_profile "$fixture/wgtest.conf" wgtest.conf "$fixture/import-wg.json"
import_profile "$fixture/wgsecond.conf" wgsecond.conf "$fixture/import-wg-second.json"
import_profile "$fixture/null.ovpn" null.ovpn "$fixture/import-openvpn.json"
import_profile "$fixture/second.ovpn" second.ovpn "$fixture/import-openvpn-second.json"
import_profile "$fixture/broken.conf" broken.conf "$fixture/import-broken.json"

wireguard_id=$(jq -r '.records[0].profile.id' "$fixture/import-wg.json")
wireguard_identifier=$(jq -r '.records[0].profile.identifier' "$fixture/import-wg.json")
wireguard_second_id=$(jq -r '.records[0].profile.id' "$fixture/import-wg-second.json")
wireguard_second_identifier=$(jq -r '.records[0].profile.identifier' "$fixture/import-wg-second.json")
openvpn_id=$(jq -r '.records[0].profile.id' "$fixture/import-openvpn.json")
openvpn_second_id=$(jq -r '.records[0].profile.id' "$fixture/import-openvpn-second.json")
broken_id=$(jq -r '.records[0].profile.id' "$fixture/import-broken.json")
broken_identifier=$(jq -r '.records[0].profile.identifier' "$fixture/import-broken.json")
wireguard_object="$fixture/state/library/wireguard/$wireguard_id/$wireguard_identifier.conf"
broken_object="$fixture/state/library/wireguard/$broken_id/$broken_identifier.conf"

request GET /api/profiles > "$fixture/profiles.json"
jq -e \
	--arg wg "$wireguard_id" \
	--arg wg_second "$wireguard_second_id" \
	--arg ovpn "$openvpn_id" \
	--arg ovpn_second "$openvpn_second_id" \
	--arg broken "$broken_id" \
	'length == 5 and any(.id == $wg) and any(.id == $wg_second) and any(.id == $ovpn) and any(.id == $ovpn_second) and any(.id == $broken)' \
	"$fixture/profiles.json" >/dev/null

sed -e 's/^Table = off/Table = auto/' -e 's|^AllowedIPs = .*|AllowedIPs = 0.0.0.0/0, ::0/0|' \
	-e 's|^Address = .*|Address = 10.42.0.1/32, fd42::1/128|' \
	-e "s|^PrivateKey = .*|PrivateKey = $(wg genkey)|" "$fixture/wgtest.conf" > "$fixture/full.conf"
import_profile "$fixture/full.conf" full.conf "$fixture/import-full.json"
full_id=$(jq -r '.records[0].profile.id' "$fixture/import-full.json")
full_dev=$(jq -r '.records[0].profile.identifier' "$fixture/import-full.json")
ns ip -6 rule add pref 10102 lookup main
if request POST /api/connect "{\"profile\":\"$full_id\"}" >/dev/null 2>&1; then exit 1; fi
ns ip -6 rule del pref 10102 lookup main
{ ns ip -4 rule; ns ip -6 rule; } > "$fixture/original"
# Count plaintext at the receiver, including packets whose replies never arrive.
wan nft add table inet probe
wan nft 'add chain inet probe incoming { type filter hook input priority filter; }'
wan nft add rule inet probe incoming udp dport 41515 counter
cat > "$fixture/stream.py" <<'PYTHON'
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if len(sys.argv) > 1:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'uplink')
s.connect(('203.0.113.10', 41515))
while True:
    try:
        s.send(b'test')
    except OSError:
        pass
    time.sleep(.01)
PYTHON
for mode in existing bound forwarded; do
	case "$mode" in
	existing) ip netns exec "$namespace" python3 "$fixture/stream.py" & ;;
	bound) ip netns exec "$namespace" python3 "$fixture/stream.py" bound & ;;
	forwarded) ip netns exec "$namespace-client" python3 "$fixture/stream.py" & ;;
	esac
	probes="$probes $!"
done
packets() { wan nft list chain inet probe incoming | awk '/counter packets/ {print $6}'; }
sleep 0.4
test "$(packets)" -gt 0
for cycle in 1 2 3; do
	request POST /api/connect "{\"profile\":\"$full_id\"}" > "$fixture/connect-full.json"
	before=$(packets)
	{ ns ip -4 rule; ns ip -6 rule; } > "$fixture/rules-$cycle"
	cmp "$fixture/rules-1" "$fixture/rules-$cycle"
	for account in bin daemon; do
		uid=$(id -u "$account")
		ns ip route get 203.0.113.10 uid "$uid" | grep -F 'dev uplink src 192.0.2.10'
		ns ip -6 route get 2001:db8:2::1 uid "$uid" | grep -F 'dev uplink'
	done
	ns ip route get 203.0.113.10 | grep -F "dev $full_dev"
	ns ip -6 route get 2001:db8:2::1 | grep -F "dev $full_dev"
	ns ip route get 100.100.100.100 | grep -F 'dev tailscale0'
	ns ip route get 203.0.113.10 mark 51820 | grep -F 'dev uplink'
	ns ip route get 203.0.113.10 mark 0x80000 | grep -F 'dev uplink'
	ns setpriv --reuid=bin --regid=bin --clear-groups ping -c 1 -W 1 203.0.113.10 >/dev/null
	# A bridge created after the guard was applied (a container runtime starting late) must stay reachable from the host,
	# and from forwarded LAN clients.
	ip netns add "$namespace-ctr"
	ctr() { ip netns exec "$namespace-ctr" "$@"; }
	ns ip link add tfbr0 type bridge
	ns ip addr add 172.31.99.1/24 dev tfbr0
	ns ip link set tfbr0 up
	ns ip link add tfbr0p type veth peer name tfbr0c netns "$namespace-ctr"
	ns ip link set tfbr0p master tfbr0 up
	ctr ip link set lo up
	ctr ip link set tfbr0c up
	ctr ip addr add 172.31.99.2/24 dev tfbr0c
	ctr ip route add default via 172.31.99.1
	ns ping -c 1 -W 1 172.31.99.2 >/dev/null
	client ping -c 1 -W 1 172.31.99.2 >/dev/null
	ns ip link del tfbr0p
	ns ip link del tfbr0
	ip netns del "$namespace-ctr"
	if [ "$cycle" = 1 ]; then
		crash_manager
		start_manager
		wait_for_lifecycle "$fixture/status-full-restarted.json" active
	fi
	ns ip route add 203.0.113.10 via 192.0.2.254
	if [ "$cycle" = 2 ]; then
		printf 'root\n' > "$netns_config/tunnelfolio/bypass.conf"
		if request POST /api/connect "{\"profile\":\"$openvpn_id\"}" >/dev/null 2>&1; then exit 1; fi
		ns ip link show "$full_dev" >/dev/null
		printf 'daemon\nbin\n' > "$netns_config/tunnelfolio/bypass.conf"
		request POST /api/connect "{\"profile\":\"$openvpn_id\"}" > "$fixture/switch-full-openvpn.json"
		request POST /api/connect "{\"profile\":\"$full_id\"}" > "$fixture/switch-full-wireguard.json"
	fi
	if ns ping -c 1 -W 1 203.0.113.10 >/dev/null; then echo 'physical leak' >&2; exit 1; fi
	if client ping -c 1 -W 1 203.0.113.10 >/dev/null; then echo 'forward leak' >&2; exit 1; fi
	ns ip route del 203.0.113.10
	if [ "$cycle" = 3 ]; then
		ns ip -6 route del default table 51820
		if ns ip -6 route get 2001:db8:2::1 2>/dev/null; then exit 1; fi
		ns ip link del "$full_dev"
		if ns ip route get 203.0.113.10 2>/dev/null; then exit 1; fi
		ns ip route get 203.0.113.10 uid "$(id -u bin)" | grep -F 'dev uplink'
	fi
	for pid in $probes; do kill -0 "$pid"; done
	test "$(packets)" = "$before"
	request POST /api/disconnect > "$fixture/disconnect-full.json"
	{ ns ip -4 rule; ns ip -6 rule; } > "$fixture/restored"
	cmp "$fixture/original" "$fixture/restored"
	if ns nft list table inet tunnelfolio 2>/dev/null; then exit 1; fi
	ns ping -c 1 -W 1 203.0.113.10 >/dev/null
done
for pid in $probes; do kill "$pid"; wait "$pid" 2>/dev/null || true; done
probes=

request POST /api/connect "{\"profile\":\"$wireguard_id\"}" > "$fixture/connect-wg.json"
ip netns exec "$namespace" ip link show "$wireguard_identifier" >/dev/null
request POST /api/connect "{\"profile\":\"$wireguard_second_id\"}" > "$fixture/switch-wg.json"
if ip netns exec "$namespace" ip link show "$wireguard_identifier" >/dev/null 2>&1; then
	echo "previous WireGuard interface survived a same-protocol switch" >&2
	exit 1
fi
ip netns exec "$namespace" ip link show "$wireguard_second_identifier" >/dev/null
request GET /api/status > "$fixture/status-wg-second.json"
jq -e --arg id "$wireguard_second_id" '.lifecycle == "active" and .connected == true and .profile.id == $id' \
	"$fixture/status-wg-second.json" >/dev/null

crash_manager
ip netns exec "$namespace" ip link show "$wireguard_second_identifier" >/dev/null
start_manager
wait_for_lifecycle "$fixture/status-wg-restarted.json" active
jq -e --arg id "$wireguard_second_id" '.connected == true and .profile.id == $id' "$fixture/status-wg-restarted.json" >/dev/null
request POST /api/disconnect > "$fixture/disconnect-after-wg-restart.json"
request POST /api/connect "{\"profile\":\"$wireguard_id\"}" > "$fixture/reconnect-wg.json"

request POST /api/connect "{\"profile\":\"$openvpn_id\"}" > "$fixture/connect-openvpn.json"
if ip netns exec "$namespace" ip link show "$wireguard_identifier" >/dev/null 2>&1; then
	echo "WireGuard interface survived a cross-backend switch" >&2
	exit 1
fi
request GET /api/status > "$fixture/status-openvpn.json"
jq -e --arg id "$openvpn_id" '.connected == true and .profile.id == $id' "$fixture/status-openvpn.json" >/dev/null
ip netns exec "$namespace" ip link show tunclient >/dev/null
ns ip route get 203.0.113.10 | grep -F 'table 51820'
ns ip route get 203.0.113.10 uid "$(id -u bin)" | grep -F 'dev uplink'
test "$(openvpn_client_pids | wc -l)" -eq 1
request POST /api/connect "{\"profile\":\"$openvpn_second_id\"}" > "$fixture/switch-openvpn.json"
if ip netns exec "$namespace" ip link show tunclient >/dev/null 2>&1; then
	echo "previous OpenVPN interface survived a same-protocol switch" >&2
	exit 1
fi
ip netns exec "$namespace" ip link show tunsecond >/dev/null
ns ip route get 203.0.113.10 | grep -F 'table 51820'
ns ip route get 203.0.113.10 uid "$(id -u bin)" | grep -F 'dev uplink'
test "$(openvpn_client_pids | wc -l)" -eq 1
request GET /api/status > "$fixture/status-openvpn-second.json"
jq -e --arg id "$openvpn_second_id" '.lifecycle == "active" and .connected == true and .profile.id == $id' \
	"$fixture/status-openvpn-second.json" >/dev/null

crash_manager
wait_for_openvpn_absence tunsecond
start_manager
wait_for_lifecycle "$fixture/status-openvpn-restarted.json" failed
jq -e '.connected == false and .observation_available == true' "$fixture/status-openvpn-restarted.json" >/dev/null
jq -e --arg id "$openvpn_second_id" \
	'.startup_mode == "manual" and .desired_profile == $id' "$fixture/state/manifest.json" >/dev/null

request POST /api/connect "{\"profile\":\"$openvpn_second_id\"}" > "$fixture/reconnect-openvpn.json"
request PUT /api/preferences '{"favorites":[],"recents":[],"startup_mode":"restore"}' > "$fixture/preferences-restore.json"
jq -e '.favorites == [] and .recents == [] and .startup_mode == "restore"' "$fixture/preferences-restore.json" >/dev/null
crash_manager
wait_for_openvpn_absence tunsecond
start_manager
wait_for_lifecycle "$fixture/status-openvpn-restored.json" active
jq -e --arg id "$openvpn_second_id" '.connected == true and .profile.id == $id and .observation_available == true' \
	"$fixture/status-openvpn-restored.json" >/dev/null
ip netns exec "$namespace" ip link show tunsecond >/dev/null
request GET /api/preferences > "$fixture/preferences-restored.json"
jq -e '.startup_mode == "restore"' "$fixture/preferences-restored.json" >/dev/null
jq -e --arg id "$openvpn_second_id" \
	'.startup_mode == "restore" and .desired_profile == $id' "$fixture/state/manifest.json" >/dev/null

printf '[Interface]\nPrivateKey = invalid\nAddress = 192.0.2.5/32\n' > "$broken_object"
chmod 0600 "$broken_object"
if request POST /api/connect "{\"profile\":\"$broken_id\"}" > "$fixture/broken.json" 2>/dev/null; then
	echo "invalid WireGuard profile connected" >&2
	exit 1
fi
request GET /api/status > "$fixture/status-restored.json"
jq -e --arg id "$openvpn_second_id" '.connected == true and .profile.id == $id' "$fixture/status-restored.json" >/dev/null
ip netns exec "$namespace" ip link show tunsecond >/dev/null
if ip netns exec "$namespace" ip link show "$broken_identifier" >/dev/null 2>&1; then
	echo "failed switch left its WireGuard interface active" >&2
	exit 1
fi

request POST /api/connect "{\"profile\":\"$wireguard_id\"}" > "$fixture/cross-back.json"
ip netns exec "$namespace" ip link show "$wireguard_identifier" >/dev/null
request POST /api/disconnect > "$fixture/disconnect.json"
if ip netns exec "$namespace" ip link show "$wireguard_identifier" >/dev/null 2>&1; then
	echo "WireGuard interface survived disconnect" >&2
	exit 1
fi
request GET /api/status > "$fixture/status-disconnected.json"
jq -e '.lifecycle == "disconnected"' "$fixture/status-disconnected.json" >/dev/null

install -m 0600 "$fixture/broken.conf" "$broken_object"
request POST /api/connect "{\"profile\":\"$broken_id\"}" > "$fixture/connect-broken-valid.json"
ip netns exec "$namespace" ip link show "$broken_identifier" >/dev/null
crash_manager
ip netns exec "$namespace" ip link show "$broken_identifier" >/dev/null
ip netns exec "$namespace" wg-quick down "$(wireguard_quick_path "$broken_identifier" "$broken_object")" > "$fixture/down-broken.log" 2>&1
if ip netns exec "$namespace" ip link show "$broken_identifier" >/dev/null 2>&1; then
	echo "WireGuard interface survived the no-active restore setup" >&2
	exit 1
fi
printf '[Interface]\nPrivateKey = invalid\nAddress = 192.0.2.5/32\n' > "$broken_object"
chmod 0600 "$broken_object"
start_manager
wait_for_lifecycle "$fixture/status-restore-failed.json" failed
jq -e \
	'.connected == false and .observation_available == true and .profile == null and .error == "The desired profile could not be restored."' \
	"$fixture/status-restore-failed.json" >/dev/null
request GET /api/preferences > "$fixture/preferences-restore-failed.json"
jq -e '.startup_mode == "restore"' "$fixture/preferences-restore-failed.json" >/dev/null
jq -e --arg id "$broken_id" \
	'.startup_mode == "restore" and .desired_profile == $id and (.connected_at // 0) == 0' "$fixture/state/manifest.json" >/dev/null
if ip netns exec "$namespace" ip link show "$broken_identifier" >/dev/null 2>&1; then
	echo "failed startup restore left its WireGuard interface active" >&2
	exit 1
fi
if ip netns exec "$namespace" ip link show tunclient >/dev/null 2>&1 ||
	ip netns exec "$namespace" ip link show tunsecond >/dev/null 2>&1; then
	echo "failed startup restore left an OpenVPN interface active" >&2
	exit 1
fi
test -z "$(find "$fixture/state/library/.executions" -mindepth 1 -maxdepth 1 -print -quit)"
test -z "$(ip netns exec "$namespace" wg show interfaces)"
for identifier in "$wireguard_identifier" "$wireguard_second_identifier" "$broken_identifier"; do
	test -z "$(wg show interfaces | tr ' ' '\n' | grep -Fx "$identifier" || true)"
done
