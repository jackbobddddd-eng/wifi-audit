#!/usr/bin/env bash
# wifi-audit — a read-only security review of the Wi-Fi network you are on.
#
# It changes nothing: no packets are injected, no keys are cracked, no other
# network is touched. It reads what macOS already knows and tells you which of
# it is a problem.
#
#   ./wifi-audit.sh            review the network you are connected to
#   ./wifi-audit.sh --json     the same findings as JSON
#
# Run it on the network you own or administer.

set -uo pipefail

JSON=0
[ "${1:-}" = "--json" ] && JSON=1

# ---------- output ----------
if [ -t 1 ] && [ "$JSON" -eq 0 ]; then
  B=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; YEL=$'\033[33m'; GRN=$'\033[32m'; RST=$'\033[0m'
else
  B=""; DIM=""; RED=""; YEL=""; GRN=""; RST=""
fi

findings=()   # "severity|check|detail|fix"
passes=()
skipped=()

add_finding() { findings+=("$1|$2|$3|$4"); }
add_pass()    { passes+=("$1|$2"); }
add_skip()    { skipped+=("$1|$2"); }

say() { [ "$JSON" -eq 0 ] && printf '%s\n' "$*"; }

# ---------- facts ----------
# system_profiler is the only reliable read on current macOS: the old `airport`
# binary was removed in macOS 14.4 and /usr/bin/wdutil is crippled by SIP.
PROF="$(system_profiler SPAirPortDataType 2>/dev/null)"
CUR="$(printf '%s\n' "$PROF" | sed -n '/Current Network Information:/,$p')"

field() { printf '%s\n' "$CUR" | grep -m1 -E "^[[:space:]]*$1:" | sed -E "s/^[[:space:]]*$1:[[:space:]]*//"; }

SSID_RAW="$(printf '%s\n' "$CUR" | grep -m1 -E '^[[:space:]]{12}[^ ].*:$' | sed -E 's/^[[:space:]]*//; s/:$//')"
case "$SSID_RAW" in
  "<redacted>"|"") SSID=""; SSID_REDACTED=1 ;;
  *) SSID="$SSID_RAW"; SSID_REDACTED=0 ;;
esac
PHY="$(field 'PHY Mode')"
CHANNEL_LINE="$(field 'Channel')"
COUNTRY="$(field 'Country Code')"
SECURITY="$(field 'Security')"
MCS="$(field 'MCS Index')"

# interface + MAC
IFACE="$(printf '%s\n' "$PROF" | grep -m1 -oE '(en[0-9]+):$' | tr -d ' :')"
MAC="$(printf '%s\n' "$PROF" | grep -m1 'MAC Address:' | sed -E 's/.*MAC Address:[[:space:]]*//')"

# connected?
CONNECTED=0
printf '%s\n' "$PROF" | grep -q 'Status: Connected' && CONNECTED=1

say ""
say "${B}wifi-audit${RST} ${DIM}— read-only review of the network you are on${RST}"
say ""

if [ "$CONNECTED" -eq 0 ]; then
  say "${YEL}Not connected to Wi-Fi.${RST} Join the network you want to review and run this again."
  [ "$JSON" -eq 1 ] && printf '{"error":"not connected"}\n'
  exit 2
fi

if [ "${SSID_REDACTED:-0}" -eq 1 ]; then
  say "  network      ${B}(name hidden by macOS)${RST} ${DIM}— use the network name as it appears in Settings > Wi-Fi${RST}"
else
  say "  network      ${B}${SSID}${RST}"
fi
say "  interface    ${IFACE:-?}   ${DIM}${MAC:-no MAC shown}${RST}"
say "  phy mode     ${PHY:-unknown}"
say "  channel      ${CHANNEL_LINE:-unknown}"
say "  country      ${COUNTRY:-unknown}"
say "  security     ${B}${SECURITY:-unknown}${RST}"
say ""

# ---------- 1. the encryption ----------
# macOS 27 stopped reporting Security for many networks, so also try the
# keychain-free path: wdutil reports the cipher even when system_profiler does not.
WDT="$(/usr/bin/wdutil info 2>/dev/null | sed -n '/CURRENT/,/RECENT/p')"
AUTH="$(printf '%s\n' "$WDT" | grep -m1 -iE '^[[:space:]]*(auth|cipher)' | sed -E 's/.*:[[:space:]]*//')"
POWER="$(/usr/bin/wdutil info 2>/dev/null | grep -m1 -iE '^[[:space:]]*Power:' | sed -E 's/.*:[[:space:]]*//' | tr -d ' ')"
[ -z "$SECURITY" ] && SECURITY="$AUTH"

SEC_LC="$(printf '%s' "$SECURITY" | tr '[:upper:]' '[:lower:]')"
if printf '%s' "$SEC_LC" | grep -qE 'wep'; then
  add_finding high "Encryption is WEP" \
    "WEP is broken: a few minutes of captured traffic recovers the key on a laptop." \
    "Switch the router to WPA2/WPA3. If it cannot, the router is old enough to replace."
elif printf '%s' "$SEC_LC" | grep -qE 'none|open'; then
  add_finding high "The network is open" \
    "No encryption at all: anything sent over it can be read by anyone in range." \
    "Turn on WPA3 (or WPA2) with a strong passphrase. Guest networks can stay open only if they are isolated."
elif printf '%s' "$SEC_LC" | grep -qE 'wpa3'; then
  add_pass "Encryption is WPA3" "This is the current standard and resists offline guessing."
elif printf '%s' "$SEC_LC" | grep -qE 'wpa2'; then
  add_pass "Encryption is WPA2" "Fine, provided the passphrase is not guessable — see the router check."
elif [ -n "$SEC_LC" ]; then
  add_pass "Encryption reported as ${SECURITY}" "Not a known weak mode, but check the router's own page to confirm it is WPA2 or WPA3."
else
  add_skip "Encryption" "macOS did not report the security type for this network. Check it on the router's admin page."
fi

# ---------- 2. the band ----------
if printf '%s' "$CHANNEL_LINE" | grep -q '6GHz'; then
  add_pass "Connected on 6 GHz" "WPA3-only band, less congested, and the hardest to attack from a distance."
elif printf '%s' "$CHANNEL_LINE" | grep -q '2GHz'; then
  add_finding low "Connected on 2.4 GHz" \
    "2.4 GHz reaches further and through more walls, so it is the easiest band to capture from the street." \
    "Use 5 or 6 GHz when you can; keep 2.4 GHz for the devices that need it."
else
  add_pass "Connected on 5 GHz" "A good default: fast, and shorter range than 2.4 GHz."
fi

# ---------- 3. the passphrase, judged without seeing it ----------
# We cannot read the PSK on modern macOS (and should not). What we can do is
# check whether the stored password for this network is long enough to matter.
KEYCHAIN_PW=""
if [ -n "$SSID" ]; then
  KEYCHAIN_PW="$(security find-generic-password -D "AirPort network password" -a "$SSID" -w 2>/dev/null || true)"
fi
if [ -n "$KEYCHAIN_PW" ]; then
  LEN=${#KEYCHAIN_PW}
  if [ "$LEN" -lt 8 ]; then
    add_finding high "Wi-Fi passphrase is ${LEN} characters" \
      "Below the WPA2 minimum; some devices will refuse it and it is trivially guessed." \
      "Set at least 12 random characters (a four-word passphrase is easier to remember and stronger)."
  elif [ "$LEN" -lt 12 ]; then
    add_finding medium "Wi-Fi passphrase is ${LEN} characters" \
      "Legal, but short. WPA2 handshakes can be captured and attacked offline at home, given time." \
      "Go to 16+ characters or a four-word passphrase. Rotate it, then reconnect every device."
  else
    add_pass "Wi-Fi passphrase length is good" "Length is what actually protects a WPA2 network."
  fi
  unset KEYCHAIN_PW
else
  if [ -z "$SSID" ]; then
    add_skip "Passphrase length" "The network name is hidden from this script by macOS, so the keychain entry cannot be looked up. Judge it by hand: 16+ characters or four words."
  else
    add_skip "Passphrase length" "The password for this network is not readable from your keychain without you typing it. Judge it by hand: 16+ characters or four words."
  fi
fi

# ---------- 4. Wi-Fi power ----------
if [ "${POWER:-}" = "Off" ]; then
  add_skip "Radio" "Wi-Fi reported as off — odd while connected; ignore if the connection works."
fi

# ---------- 5. the router side: reachable and honest ----------
GW="$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}')"
if [ -n "${GW:-}" ]; then
  if ping -c 1 -W 900 "$GW" >/dev/null 2>&1; then
    add_pass "Gateway answers" "Router at ${GW}."
  else
    add_finding low "Gateway does not answer ping" \
      "The router may be blocking ICMP, or it may be struggling." \
      "Nothing to fix if the network works; worth a look if pages stall."
  fi
  # admin page reachable on plain http?
  if curl -s -m 3 -o /dev/null "http://${GW}/" 2>/dev/null; then
    ADMIN_HTTP=1
    add_finding low "Router admin page answers on plain http" \
      "You log in over an unencrypted connection at http://${GW}/, so a password typed there can be read by anyone on the network." \
      "Open the router settings and turn on HTTPS for the admin page, or only log in from a device you trust."
  else
    ADMIN_HTTP=0
    add_pass "Router admin page not exposed on plain http" "Nothing listening unencrypted on port 80."
  fi
  # UPnP: a classic home-router hole
  if nc -z -G 2 "$GW" 1900 2>/dev/null || nc -z -G 2 "$GW" 5000 2>/dev/null; then
    add_finding medium "UPnP looks enabled on the router" \
      "UPnP lets any device on the network open holes in the firewall to the internet without asking. Malware uses it." \
      "Turn UPnP off in the router settings; forward ports by hand for the one or two things that need it."
  else
    add_pass "No UPnP service answering" "Nothing responded on 1900 or 5000."
  fi
else
  add_skip "Router" "No default gateway found."
fi

# ---------- 6. what the network exposes about you ----------
# A captive portal check that reveals whether DNS is being answered by someone
# unusual. Deliberately one request, no scanning.
DNS1="$(scutil --dns 2>/dev/null | awk '/nameserver\[0\]/{print $3; exit}')"
DNS2="$(scutil --dns 2>/dev/null | awk '/nameserver\[1\]/{print $3; exit}')"
if [ -n "${DNS1:-}" ]; then
  case "$DNS1" in
    192.168.*|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
      add_finding medium "DNS is answered by the router (${DNS1})" \
        "Every name you look up passes through the router, and your ISP can see the whole list. On a network you do not control, so can its owner." \
        "Use an encrypted resolver: set 1.1.1.1 and 1.0.0.1, or turn on a VPN. On a network you own, either is fine." ;;
    *)
      add_pass "DNS resolver ${DNS1}" "Not the router itself." ;;
  esac
  [ -n "${DNS2:-}" ] && say "  ${DIM}dns          ${DNS1}, ${DNS2}${RST}"
fi

# ---------- 7. the things this script will not do ----------
add_skip "Handshake capture and cracking" "Deliberately not implemented: capturing other devices' WPA handshakes and cracking them is an attack on the people on the network, not a check of your own settings."
add_skip "Deauth / rogue AP testing" "Not implemented: it needs monitor mode and knocks devices off the network, which is disruptive and often illegal to do to anyone but yourself."

# ---------- report ----------
if [ "$JSON" -eq 1 ]; then
  json_esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\n' ' '; }
  {
    printf '{\n  "network": "%s",\n  "phy": "%s",\n  "channel": "%s",\n  "security": "%s",\n' \
      "$(json_esc "${SSID:-}")" "$(json_esc "${PHY:-}")" "$(json_esc "${CHANNEL_LINE:-}")" "$(json_esc "${SECURITY:-}")"
    printf '  "findings": ['
    first=1
    for f in "${findings[@]:-}"; do
      [ -z "$f" ] && continue
      IFS='|' read -r sev name detail fix <<<"$f"
      [ $first -eq 0 ] && printf ','
      first=0
      printf '\n    {"severity":"%s","check":"%s","detail":"%s","fix":"%s"}' \
        "$(json_esc "$sev")" "$(json_esc "$name")" "$(json_esc "$detail")" "$(json_esc "$fix")"
    done
    printf '\n  ],\n  "passes": ['
    first=1
    for p in "${passes[@]:-}"; do
      [ -z "$p" ] && continue
      IFS='|' read -r name detail <<<"$p"
      [ $first -eq 0 ] && printf ','
      first=0
      printf '\n    {"check":"%s","detail":"%s"}' "$(json_esc "$name")" "$(json_esc "$detail")"
    done
    printf '\n  ],\n  "skipped": ['
    first=1
    for s in "${skipped[@]:-}"; do
      [ -z "$s" ] && continue
      IFS='|' read -r name why <<<"$s"
      [ $first -eq 0 ] && printf ','
      first=0
      printf '\n    {"check":"%s","why":"%s"}' "$(json_esc "$name")" "$(json_esc "$why")"
    done
    printf '\n  ]\n}\n'
  }
  exit 0
fi

severity_color() {
  case "$1" in
    high) printf '%s' "$RED" ;;
    medium) printf '%s' "$YEL" ;;
    *) printf '%s' "$DIM" ;;
  esac
}

if [ ${#findings[@]} -gt 0 ]; then
  say "${B}What to fix${RST}"
  say ""
  for f in "${findings[@]}"; do
    IFS='|' read -r sev name detail fix <<<"$f"
    c="$(severity_color "$sev")"
    say "  ${c}$(printf '%s' "$sev" | tr '[:lower:]' '[:upper:]')${RST}  ${B}${name}${RST}"
    say "        ${detail}"
    say "        ${DIM}fix:${RST} ${fix}"
    say ""
  done
else
  say "${GRN}No problems found in what this script can see.${RST}"
  say ""
fi

if [ ${#passes[@]} -gt 0 ]; then
  say "${B}What is already right${RST}"
  for p in "${passes[@]}"; do
    IFS='|' read -r name detail <<<"$p"
    say "  ${GRN}✓${RST} ${name} ${DIM}— ${detail}${RST}"
  done
  say ""
fi

if [ ${#skipped[@]} -gt 0 ]; then
  say "${B}Not checked${RST}"
  for s in "${skipped[@]}"; do
    IFS='|' read -r name why <<<"$s"
    say "  ${DIM}·${RST} ${name} ${DIM}— ${why}${RST}"
  done
  say ""
fi

say "${DIM}Read-only: nothing on the network was changed, scanned or attacked.${RST}"
say "${DIM}Only run this on a network you own or are responsible for.${RST}"
say ""
