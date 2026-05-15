#!/usr/bin/env bash
# CorpVPN deep diagnostics on macOS.
#
# Usage:
#   1. Connect to CorpVPN in the app (so we capture the active/broken state)
#   2. Run:   curl -fsSL https://raw.githubusercontent.com/eldar-klochkov/corpvpn-client/v1.7.6-windows-port/scripts/diag.sh -o ~/diag.sh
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

sep "0. Stamp"
date; echo "user: $(id -un)  host: $(hostname)  tz: $(date +%Z)"
echo "diag-script-version: 1"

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
for dst in 10.53.0.2 10.99.0.1 10.47.0.1 1.1.1.1 192.168.0.1; do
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
echo "count: $(pgrep -fc openconnect)"
sep "E2. corpvpn / CorpVPN processes"
ps -ax -o pid,ppid,user,command 2>/dev/null | grep -iE 'corpvpn|openconnect|vpnc' | grep -v grep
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
sep "H4. ping ANOTHER 10.53 host (gateway), if available"
ping -c 2 -W 2000 10.53.0.1 2>&1 | tail -3
sep "H5. ping internet to confirm general network"
ping -c 2 -W 2000 1.1.1.1 2>&1 | tail -3
sep "H6. traceroute to 10.53.0.2 (max 5 hops)"
traceroute -m 5 -w 2 10.53.0.2 2>&1 | head -10
sep "H7. Path MTU on utun (large packet)"
TUN=$(ifconfig -l | tr ' ' '\n' | grep utun | tail -1)
echo "Using $TUN, MTU=$(ifconfig $TUN | awk '/mtu/{print $NF; exit}')"
ping -c 2 -D -s 1400 -W 1000 10.99.0.1 2>&1 | tail -5

# ───────────────────────────── I. Live tcpdump while sending probes
sep "I1. Live tcpdump on every utun + en0 for DNS to 10.53.0.2 (5 sec)"
TUN=$(ifconfig -l | tr ' ' '\n' | grep utun | tail -1)
echo "Last utun = $TUN (this should be CorpVPN's)"
(
  sudo timeout 8 tcpdump -ni any -nn "host 10.53.0.2" -c 20 2>&1 &
  TPID=$!
  sleep 1
  dig @10.53.0.2 int.stellarcard.io +tries=1 +timeout=2 +short >/dev/null 2>&1 &
  dig @10.53.0.2 int.netreach.digital +tries=1 +timeout=2 +short >/dev/null 2>&1 &
  sleep 5
  wait $TPID 2>/dev/null
) 2>&1 | tail -25

# ───────────────────────────── J. Daemons + caches
sep "J1. mDNSResponder state"
sudo launchctl list | grep -i mdns
sep "J2. DNS cache hit?"
sudo log show --predicate 'process == "mDNSResponder"' --info --last 30s 2>/dev/null | grep -iE 'int\.stellarcard|int\.netreach|10\.53\.0\.2' | head -10
sep "J3. Network changes recent"
sudo log show --predicate 'subsystem CONTAINS "com.apple.SystemConfiguration"' --info --last 5m 2>/dev/null | grep -iE 'DNS|resolver' | tail -10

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
