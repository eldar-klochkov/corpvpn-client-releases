#!/usr/bin/env bash
# CorpVPN deep diagnostics on macOS.
#
# Usage:
#   1. Connect to CorpVPN in the app (so we capture the active/broken state)
#   2. Run:   curl -fsSL https://raw.githubusercontent.com/eldar-klochkov/corpvpn-client-releases/main/diag.sh -o ~/diag.sh
#             sudo bash ~/diag.sh
#   3. Send the contents of /tmp/corpvpn-diag-deep.txt to the maintainer.
#
# What it captures (~30 sections):
#   A. macOS / hardware / MDM enrollment
#   B. Network interfaces, MTU, routing tables
#   C. DNS configuration (resolv.conf, /etc/resolver, scutil)
#   D. pf firewall rules, anchors, NAT, active states, Amnezia leftovers
#   E. openconnect + CorpVPN processes, tmp state files, sudoers
#   F. Other VPN/DNS apps, system extensions, MDM-managed extensions
#   G. DNS resolution via 5 different APIs
#   H. Reachability (TCP/UDP/ICMP/traceroute/MTU)
#   I. Live tcpdump while running parallel dig probes
#   J. mDNSResponder logs, network change history
#   K. CorpVPN.app version, codesign, data dirs

OUT=/tmp/corpvpn-diag-deep.txt
exec > >(tee "$OUT") 2>&1

set +e   # never abort on a failing check
sep() { echo; echo "═══════════════ $* ═══════════════"; }

# Portable "timeout" — macOS lacks GNU `timeout` by default. Use this
# wrapper instead. Backgrounds the command, sleeps, then SIGTERM.
run_timeout() {
  local secs="$1"; shift
  "$@" &
  local _pid=$!
  ( sleep "$secs" && kill -TERM "$_pid" 2>/dev/null ) &
  local _killer=$!
  wait "$_pid" 2>/dev/null
  local _rc=$?
  kill "$_killer" 2>/dev/null
  return $_rc
}

# Cache sudo creds once so the script doesn't re-prompt mid-stream.
sudo -v 2>/dev/null

sep "0. Stamp"
date; echo "user: $(id -un)  host: $(hostname)  tz: $(date +%Z)"
echo "diag-script-version: 2"

# ───────────────────────────── A. System
sep "A1. macOS version"
sw_vers
sep "A2. Kernel + arch"
uname -a
sep "A3. Hardware"
system_profiler SPHardwareDataType 2>/dev/null | grep -E 'Model|Chip|Memory|System Firmware|OS Loader' | head
sep "A4. MDM enrollment"
profiles status -type enrollment 2>&1
sep "A5. Uptime"
uptime

# ───────────────────────────── B. Network interfaces + routing
sep "B1. ALL interfaces (one-line per)"
ifconfig -a | awk '/^[a-z]/{name=$1;sub(":","",name);printf "%s  ",name}/inet /{print $2}END{print ""}'
sep "B2. Full ifconfig"
ifconfig -a
sep "B3. utun MTU summary"
for u in $(ifconfig -l | tr ' ' '\n' | grep '^utun'); do
  ifconfig "$u" | head -2 | tr -d '\n'; echo
done
sep "B4. netstat routes (inet)"
netstat -rn -f inet
sep "B5. netstat routes (inet6)"
netstat -rn -f inet6 | head -20
sep "B6. route get for key destinations"
# 10.53.0.2 = corp DNS (must go through CorpVPN tunnel)
# 10.99.0.1 = CorpVPN gateway
# 10.47.0.1 = sample corp host (must go through CorpVPN tunnel)
# 8.8.8.8   = public DNS (must go through default route — en0 or other VPN)
# 1.1.1.1   = public DNS (sanity check)
for dst in 10.53.0.2 10.99.0.1 10.47.0.1 8.8.8.8 1.1.1.1; do
  echo "--- $dst ---"; route get "$dst" 2>&1 | head -10
done

# ───────────────────────────── C. DNS configuration
sep "C1. /etc/resolv.conf"
cat /etc/resolv.conf 2>&1
sep "C2. /etc/resolver/ contents"
ls -la /etc/resolver/ 2>&1
for f in /etc/resolver/*; do
  [ -f "$f" ] || continue
  echo "--- $f ---"; sudo cat "$f"
done
sep "C3. scutil --dns (full)"
scutil --dns
sep "C4. scutil --proxy"
scutil --proxy
sep "C5. scutil State:/Network/Service/.../DNS keys"
echo "list State:/Network/Service/.*/DNS" | scutil 2>&1 | head -30

# ───────────────────────────── D. pf (firewall)
sep "D1. pf info"
sudo pfctl -s info 2>&1
sep "D2. pf main rules"
sudo pfctl -s rules 2>&1 | head -50
sep "D3. pf nat rules"
sudo pfctl -s nat 2>&1 | head -30
sep "D4. pf anchors"
sudo pfctl -s Anchors -a '*' 2>&1
sep "D5. pf anchor com.apple/corpvpn rules"
sudo pfctl -a com.apple/corpvpn -s rules 2>&1
sep "D6. pf anchor com.apple rules (top-level)"
sudo pfctl -a com.apple -s rules 2>&1 | head -20
sep "D7. pf amn anchor (any Amnezia leftovers)"
sudo pfctl -a amn -s all 2>&1 | head -30
sudo pfctl -a amn/310.blockDNS -s all 2>&1 | head -10
sep "D8. pf states for 10.53.0.2 (active flows)"
sudo pfctl -ss 2>&1 | grep '10.53.0.2' | head

# ───────────────────────────── E. openconnect + CorpVPN processes
sep "E1. openconnect processes"
pgrep -fl openconnect
echo "count: $(pgrep -f openconnect | wc -l | tr -d ' ')"
sep "E2. CorpVPN process tree (start time + cmdline)"
# Match only the actual binary paths, NOT random tools that happen to
# have 'corpvpn' as a path substring (e.g. development shells).
ps -ax -o pid,ppid,user,lstart,command 2>/dev/null | \
  awk '/\/CorpVPN\.app\/Contents\/MacOS\/corpvpn|\/openconnect( |$)|vpnc-script/ && !/awk/ {print}'
sep "E3. openconnect binary version + path"
which openconnect
openconnect --version 2>&1 | head -3
sep "E4. Bundled openconnect inside CorpVPN.app (if exists)"
ls -la /Applications/CorpVPN.app/Contents/Resources/resources/openconnect-* 2>&1 | head
sep "E5. CorpVPN tmp state files"
ls -la /tmp/corpvpn-* 2>&1
for f in /tmp/corpvpn-tundev /tmp/corpvpn-split-domains /tmp/corpvpn-dns-ip; do
  [ -f "$f" ] && echo "--- $f ---" && cat "$f"
done
sep "E6. CorpVPN script log (last 30 lines)"
tail -30 /tmp/corpvpn-vpnc.log 2>&1
sep "E7. CorpVPN diagnostic log if present"
tail -50 /tmp/corpvpn-diagnostic.log 2>&1
sep "E8. CorpVPN sudoers"
sudo cat /etc/sudoers.d/corpvpn 2>&1

# ───────────────────────────── F. Other VPN / network apps
sep "F1. Installed VPN-ish apps"
ls /Applications 2>&1 | grep -iE 'vpn|tunnel|wire[g]uard|outline|amnezia|cloudflare|warp|nord|express|proton|mullvad|tunnelb|visc'
sep "F2. Loaded system extensions (network)"
systemextensionsctl list 2>&1 | head -30
sep "F3. launchctl: VPN/DNS-ish services"
sudo launchctl list 2>/dev/null | grep -iE 'vpn|dns|tunnel|openconnect|wireguard|outline|amnezia|warp|nord|cloudflare|onepassword|crowdstrike|sentinel|sophos|webroot' | head -20
sep "F4. Network kernel extensions (legacy)"
kextstat 2>/dev/null | grep -v com.apple | head
sep "F5. Network content filters (Privacy & Security)"
pluginkit -m -A 2>/dev/null | grep -iE 'network|firewall|filter' | head

# ───────────────────────────── G. Resolution tests
sep "G1. dscacheutil (macOS resolver API)"
echo "--- int.stellarcard.io ---"
dscacheutil -q host -a name int.stellarcard.io 2>&1
echo
echo "--- int.netreach.digital ---"
dscacheutil -q host -a name int.netreach.digital 2>&1

sep "G2. dig @10.53.0.2 (UDP)"
dig @10.53.0.2 int.stellarcard.io +tries=1 +timeout=3 2>&1
sep "G3. dig @10.53.0.2 (TCP)"
dig @10.53.0.2 +tcp int.stellarcard.io +tries=1 +timeout=3 2>&1
sep "G4. dig @10.53.0.2 ANY"
dig @10.53.0.2 ANY int.stellarcard.io +tries=1 +timeout=3 +short 2>&1
sep "G5. nslookup explicit server"
nslookup int.stellarcard.io 10.53.0.2 2>&1 | head -10
sep "G6. host(1)"
host int.stellarcard.io 10.53.0.2 2>&1
sep "G7. dig via system resolver (no @)"
dig int.stellarcard.io +short 2>&1
sep "G8. dig non-existent name to verify SOA/auth"
dig @10.53.0.2 nonexistent12345.int.stellarcard.io +tries=1 +timeout=3 2>&1 | head -15

# ───────────────────────────── H. Reachability
sep "H1. nc TCP to DNS port"
nc -vz -w 3 10.53.0.2 53 2>&1
sep "H2. nc UDP to DNS port"
nc -uvz -w 3 10.53.0.2 53 2>&1
sep "H3. ping VPN gateway (10.99.0.1)"
ping -c 3 -W 2000 10.99.0.1 2>&1 | tail -5
sep "H4. ping internet to confirm general network"
ping -c 2 -W 2000 1.1.1.1 2>&1 | tail -3
sep "H5. traceroute to 10.53.0.2 (max 5 hops)"
traceroute -m 5 -w 2 10.53.0.2 2>&1 | head -10
sep "H6. Near-MTU ping through tunnel (sub-MTU, must succeed)"
TUN=$(ifconfig -l | tr ' ' '\n' | grep utun | tail -1)
MTU=$(ifconfig $TUN 2>/dev/null | awk '/mtu/{print $NF; exit}')
echo "Using $TUN, MTU=$MTU"
# 1300 < 1378 typical MTU. If this fails the tunnel itself can't carry
# anything bigger than ~64-byte ICMPs.
ping -c 2 -s 1300 -W 1000 10.99.0.1 2>&1 | tail -5

# ───────────────────────────── I. Live tcpdump while sending probes
sep "I1. Live tcpdump on the CorpVPN utun while sending DNS probes"
# CorpVPN's tun is identified by the 10.99.0.x address (CLIENTNET).
# Don't just take the last utun — Amnezia / Tailscale / WireGuard may
# attach AFTER CorpVPN and the "last" utun would then be wrong.
TUN=$(ifconfig | awk '/^utun[0-9]/{name=$1;sub(":","",name)} /inet 10\.99\./{print name; exit}')
if [ -z "$TUN" ]; then
  TUN=$(ifconfig -l | tr ' ' '\n' | grep utun | tail -1)
  echo "WARN: no utun has 10.99.x address — falling back to last utun ($TUN)"
fi
echo "Capturing on $TUN (CorpVPN's tunnel — has the 10.99.x IP). 6-second window."
TMP_PCAP=$(mktemp -t corpvpn-dns-XXXXXX).log
(
  sudo tcpdump -ni "$TUN" -nn "host 10.53.0.2 or port 53" > "$TMP_PCAP" 2>&1 &
  TPID=$!
  sleep 1
  # Fire two parallel probes — one via dig direct to 10.53.0.2, one
  # via the macOS resolver path so we see whether dscacheutil picks
  # 10.53.0.2 at all.
  dig @10.53.0.2 int.stellarcard.io   +tries=1 +timeout=2 +short >/dev/null 2>&1 &
  dig @10.53.0.2 int.netreach.digital +tries=1 +timeout=2 +short >/dev/null 2>&1 &
  dscacheutil -q host -a name int.stellarcard.io >/dev/null 2>&1 &
  sleep 4
  sudo kill "$TPID" 2>/dev/null
  wait 2>/dev/null
)
echo "--- captured packets ---"
cat "$TMP_PCAP" | tail -40
rm -f "$TMP_PCAP"

sep "I2. Same window — also sniff host en0 (in case the query escaped the tunnel onto the local LAN)"
# If we see 10.53.0.2 traffic on en0 (a real public route somewhere)
# something is leaking DNS outside the tunnel.
PHYS=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
echo "Default physical iface = ${PHYS:-?}"
if [ -n "$PHYS" ]; then
  TMP_PCAP2=$(mktemp -t corpvpn-leak-XXXXXX).log
  (
    sudo tcpdump -ni "$PHYS" -nn "host 10.53.0.2 or (port 53 and dst host 10.53.0.2)" > "$TMP_PCAP2" 2>&1 &
    TPID2=$!
    sleep 1
    dig @10.53.0.2 int.stellarcard.io +tries=1 +timeout=2 +short >/dev/null 2>&1
    sleep 2
    sudo kill "$TPID2" 2>/dev/null
    wait 2>/dev/null
  )
  echo "--- captured on $PHYS (should be empty — DNS to 10.53.0.2 must go via tunnel) ---"
  cat "$TMP_PCAP2" | tail -10
  rm -f "$TMP_PCAP2"
fi

# ───────────────────────────── J. Daemons + caches
sep "J1. mDNSResponder state"
sudo launchctl list 2>/dev/null | grep -i mdns
sep "J2. mDNSResponder recent activity around our domains"
# Trigger fresh lookups so we have something to see in the log, then
# wait briefly for the events to flush, then read the last 2 min.
(
  dscacheutil -q host -a name int.stellarcard.io   >/dev/null 2>&1
  dscacheutil -q host -a name int.netreach.digital >/dev/null 2>&1
) &
sleep 1
sudo log show --predicate 'process == "mDNSResponder"' --last 2m 2>/dev/null | \
  grep -iE 'int\.stellarcard|int\.netreach|10\.53\.0\.2' | tail -20
sep "J3. Network config changes recent (last 10 min)"
sudo log show --predicate '(subsystem == "com.apple.SystemConfiguration") OR (subsystem == "com.apple.network.configuration")' --last 10m 2>/dev/null | \
  grep -iE 'DNS|resolver|utun4|10\.99|10\.53' | tail -20

sep "J4. Application firewalls / network filters / EDR processes"
# Anything on this list will quietly modify DNS or block traffic.
ps -axo pid,user,command 2>/dev/null | grep -iE 'littlesnitch|lulu|radiosilence|handsoff|murus|crowdstrike|sentinel|sophos|webroot|malwarebytes|carbon[ -]?black|jamf|cloudflared|warp-svc|nordvpn|outline|amneziavpn|wireguard' | grep -v grep | head -20

sep "J5. Active VPN configurations on the system (system VPN preferences)"
scutil --nc list 2>/dev/null | head -20

# ───────────────────────────── K. CorpVPN-specific app info
sep "K1. CorpVPN.app version"
defaults read /Applications/CorpVPN.app/Contents/Info.plist CFBundleShortVersionString 2>&1
defaults read /Applications/CorpVPN.app/Contents/Info.plist CFBundleVersion 2>&1
sep "K2. CorpVPN xattr / Gatekeeper state"
xattr -l /Applications/CorpVPN.app 2>&1
codesign -dvv /Applications/CorpVPN.app 2>&1 | head -10
sep "K3. CorpVPN data dir"
ls -la "$HOME/Library/Application Support/com.corpvpn.app" 2>&1 | head -15
sep "K4. CorpVPN webkit / cache"
ls -la "$HOME/Library/WebKit/com.corpvpn.app" 2>&1 | head -5

echo
echo "═══════════════ DONE ═══════════════"
echo "Output saved to: $OUT"
echo "Send the contents of that file to the maintainer."
