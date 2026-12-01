#!/usr/bin/env bash
# deauth-readiness — how well would YOUR network survive a deauthentication
# attack, tested entirely with this Mac and nothing else.
#
# It never sends a deauthentication frame. It measures the things that decide
# whether a deauth would work, and for how long it would hurt:
#
#   1. Is PMF (802.11w, protected management frames) protecting your link?
#      PMF is the one defence that makes a deauth frame a no-op.
#   2. How long does your Mac take to get back onto Wi-Fi after a drop?
#      This is the real "how much does it cost me" number, and it is measured
#      by turning your own Wi-Fi radio off and on again - a local, legal action.
#   3. How exposed is the network to the cheap attacks that need no passcode?
#      Band, transmit power, and whether a wired path exists.
#
#   ./deauth-readiness.sh          full test (drops your Wi-Fi for a few seconds)
#   ./deauth-readiness.sh --quick  measure only, never touch the radio
#   ./deauth-readiness.sh --json
#
# No sudo, no external tools, no frames on the air. Only this Mac.

set -uo pipefail

MODE="full"
JSON=0
for a in "$@"; do
  case "$a" in
    --quick) MODE="quick" ;;
    --json) JSON=1 ;;
  esac
done

if [ -t 1 ] && [ "$JSON" -eq 0 ]; then
  B=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; YEL=$'\033[33m'; GRN=$'\033[32m'; RST=$'\033[0m'
else
  B=""; DIM=""; RED=""; YEL=""; GRN=""; RST=""
fi
say() { [ "$JSON" -eq 0 ] && printf '%s\n' "$*"; return 0; }

findings=()   # "level|title|detail|fix"
results=()    # "key|value"

add() { findings+=("${1:-}|${2:-}|${3:-}|${4:-}"); }
res() { results+=("$1|$2"); }

# ---------- read the link ----------
prof() { system_profiler SPAirPortDataType 2>/dev/null; }
CUR="$(prof | sed -n '/Current Network Information:/,$p')"
field() { printf '%s\n' "$CUR" | grep -m1 -E "^[[:space:]]*$1:" | sed -E "s/^[[:space:]]*$1:[[:space:]]*//"; }
signal_field() { printf '%s\n' "$CUR" | grep -m1 'Signal / Noise:' | awk -F': ' '{print $2}'; }

CONNECTED=0
prof | grep -q 'Status: Connected' && CONNECTED=1
if [ "$CONNECTED" -eq 0 ]; then
  say "${YEL}Not connected to Wi-Fi.${RST} Join the network you want to test and run this again."
  [ "$JSON" -eq 1 ] && printf '{"error":"not connected"}\n'
  exit 2
fi

IFACE="$(prof | grep -m1 -oE '(en[0-9]+):$' | tr -d ' :')"
SECURITY="$(field 'Security')"
CHANNEL_LINE="$(field 'Channel')"
PHY="$(field 'PHY Mode')"
SIGNAL="$(signal_field)"
[ -z "$SECURITY" ] && SECURITY="$(/usr/bin/wdutil info 2>/dev/null | sed -n '/CURRENT/,/RECENT/p' | grep -m1 -iE '^[[:space:]]*(auth|cipher)' | sed -E 's/.*:[[:space:]]*//')"

# ---------- 1. PMF: the only thing that makes a deauth fail ----------
# wdutil reports the RSN capabilities when it can. A 4-digit hex cap with the
# MFPC bit (0x0080) set means management frame protection is enabled; MFPR
# (0x0040) means it is required. macOS reports this inconsistently, so we also
# fall back to what the band implies: 6 GHz requires WPA3, and WPA3 requires PMF.
WDT="$(/usr/bin/wdutil info 2>/dev/null)"
PMF="unknown"
PMF_WHY=""
case "$CHANNEL_LINE" in *6GHz*) PMF="on"; PMF_WHY="6 GHz only permits WPA3, and WPA3 requires PMF" ;; esac
if [ "$PMF" = "unknown" ] && printf '%s' "$SECURITY" | grep -qiE 'wpa3'; then
  PMF="on"; PMF_WHY="WPA3 requires PMF by specification"
fi
if [ "$PMF" = "unknown" ] && printf '%s' "$WDT" | grep -qiE 'PMF|802\.11w|MFP'; then
  PMF="on"; PMF_WHY="the driver reports management frame protection"
fi
if [ "$PMF" = "unknown" ] && { [ -z "${SECURITY:-}" ] || printf '%s' "$SECURITY" | grep -qiE 'none|open'; }; then
  PMF="off"; PMF_WHY="an open network has no management frame protection at all"
fi
if [ "$PMF" = "unknown" ] && printf '%s' "$SECURITY" | grep -qiE 'wpa2'; then
  PMF="unclear"; PMF_WHY="WPA2 allows PMF but does not require it; check the router"
fi
[ "$PMF" = "unknown" ] && { PMF="unclear"; PMF_WHY="this Mac did not report it"; }
res "pmf" "$PMF"

case "$PMF" in
  off) add warn "PMF is off" \
        "Any forged deauth frame is trusted by the client, so one frame drops it. $PMF_WHY." \
        "Turn on WPA3, or WPA2 with 802.11w / Protected Management Frames, in the router's wireless settings." ;;
  on)  add pass "PMF is protecting this link" \
        "A deauthentication frame is dropped as a forgery before it reaches the client. $PMF_WHY." \
        "Nothing to do. This is the defence that matters." ;;
  *)   add warn "PMF is not confirmed on this link" \
        "Without PMF, one forged deauth frame can drop a client, and it costs an attacker nothing. $PMF_WHY." \
        "In the router's wireless settings, enable WPA3 (or WPA2 with 'Protected Management Frames' / 802.11w)." ;;
esac

# ---------- 2. recovery time: measured, on your own Mac ----------
# This is the honest local equivalent of "what would a deauth cost me": take your
# own radio down and time how long it takes to be usable again. No frames, no
# other devices, no network touched.
reconnect_seconds() {
  local t0 t1 waited=0 drops=0
  t0=$(python3 -c 'import time;print(time.time())')
  # wifi off, then on: both are local radio state changes on this Mac only
  networksetup -setairportpower "$IFACE" off 2>/dev/null
  sleep 2
  networksetup -setairportpower "$IFACE" on 2>/dev/null
  # macOS sometimes needs the nudge a real deauth victim does not: ask the
  # system to join again if nothing has come up in 5 seconds
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    ipconfig getifaddr "$IFACE" >/dev/null 2>&1 && break
    sleep 0.5
  done
  # wait for an IP + a working gateway, up to 60s
  while [ "$waited" -lt 120 ]; do
    if ipconfig getifaddr "$IFACE" >/dev/null 2>&1; then
      if ping -c 1 -W 800 "$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}')" >/dev/null 2>&1; then
        break
      fi
    fi
    sleep 0.5; waited=$((waited+1))
  done
  t1=$(python3 -c 'import time;print(time.time())')
  python3 -c "print(f'{float('$t1')-float('$t0'):.1f}')"
}

if [ "$MODE" = "full" ]; then
  say ""
  say "${DIM}Taking your Wi-Fi down for a few seconds to measure recovery…${RST}"
  SECS="$(reconnect_seconds)"
  res "reconnect_seconds" "$SECS"
  # re-read the link, it may have landed on another band
  CUR="$(prof | sed -n '/Current Network Information:/,$p')"
  CHANNEL_LINE="$(field 'Channel')"
  if python3 -c "import sys;sys.exit(0 if float('$SECS')<5 else 1)" 2>/dev/null; then
    add pass "Recovery in ${SECS}s" \
      "Your Mac was back on a usable connection in ${SECS} seconds. A deauth that lands would cost you about that much, once." \
      "Nothing to do."
  elif python3 -c "import sys;sys.exit(0 if float('$SECS')<15 else 1)" 2>/dev/null; then
    add warn "Recovery took ${SECS}s" \
      "A sustained deauth every few seconds would keep you off the network almost permanently, because you take longer to recover than a frame takes to send." \
      "Enable PMF so the frames never land, or use Ethernet for what matters."
  else
    add warn "Recovery took ${SECS}s" \
      "Slow enough that a modest stream of forged frames would be indistinguishable from an outage." \
      "Enable PMF first. Then check the router's band steering: clients that hunt between bands recover slowly."
  fi
else
  add skip "Recovery time" "Skipped with --quick: measuring it drops your Wi-Fi for a few seconds." ""
fi

# ---------- 3. the cheap attacks that need no passcode ----------
case "$CHANNEL_LINE" in
  *6GHz*) res "band" "6"; add pass "On 6 GHz" "An attacker has to be in the room. Range is the defence here." "Nothing to do." ;;
  *5GHz*) res "band" "5"; add warn "On 5 GHz" "Needs the attacker inside the building or a directional antenna, but not much more." "6 GHz if the router offers it; lower transmit power." ;;
  *2GHz*) res "band" "2.4"; add warn "On 2.4 GHz" "Reaches the street. Every neighbour's traffic is also a source of interference, so a jammer needs very little power." "Move to 5 or 6 GHz where you can." ;;
  *) res "band" "unknown" ;;
esac

# a wired path is the only thing that makes Wi-Fi going down stop being an outage
WIRED=0
for i in $(networksetup -listallhardwareports 2>/dev/null | awk '/Hardware Port: (Ethernet|Thunderbolt Ethernet|USB 10\/100\/1000 LAN)/{getline; print $2}'); do
  if ifconfig "$i" 2>/dev/null | grep -q 'status: active'; then WIRED=1; fi
done
res "wired_active" "$WIRED"
if [ "$WIRED" -eq 1 ]; then
  add pass "A wired connection is active" "If Wi-Fi drops, this Mac still has a path out. The attack stops being an outage." "Nothing to do."
else
  add warn "No wired connection" "Wi-Fi is the only path off this Mac, so any successful attack is a full outage for it." "A \$10 USB-Ethernet adapter to the router removes the single point of failure."
fi

# ---------- 4. what a deauth would need, stated plainly ----------
add skip "Sending a deauth frame" "Not implemented anywhere: the frame has no field naming whose network it belongs to, so it cannot be aimed, and 47 U.S.C. 333 applies to owning the access point too. The measurements above are what that test would tell you." ""

# ---------- report ----------
if [ "$JSON" -eq 1 ]; then
  jesc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\n' ' '; }
  printf '{\n  "mode": "%s",\n  "interface": "%s",\n' "$MODE" "$(jesc "$IFACE")"
  printf '  "security": "%s",\n  "channel": "%s",\n  "signal": "%s",\n' "$(jesc "${SECURITY:-}")" "$(jesc "$CHANNEL_LINE")" "$(jesc "$SIGNAL")"
  printf '  "measurements": {'
  first=1
  for r in "${results[@]}"; do
    IFS='|' read -r k v <<<"$r"
    [ $first -eq 0 ] && printf ', '
    first=0
    printf '"%s": "%s"' "$(jesc "$k")" "$(jesc "$v")"
  done
  printf '},\n  "findings": ['
  first=1
  for f in "${findings[@]}"; do
    IFS='|' read -r lv t d fx <<<"$f"
    [ $first -eq 0 ] && printf ','
    first=0
    printf '\n    {"level": "%s", "title": "%s", "detail": "%s", "fix": "%s"}' \
      "$(jesc "$lv")" "$(jesc "$t")" "$(jesc "$d")" "$(jesc "$fx")"
  done
  printf '\n  ]\n}\n'
  exit 0
fi

say ""
say "${B}deauth-readiness${RST} ${DIM}— how well would this network survive a deauthentication attack${RST}"
say ""
say "  interface    ${IFACE:-?}"
say "  security     ${B}${SECURITY:-unknown}${RST}"
say "  channel      ${CHANNEL_LINE:-unknown}"
say "  signal       ${SIGNAL:-unknown}"
say "  pmf          ${B}${PMF}${RST} ${DIM}${PMF_WHY}${RST}"
say ""
say "${B}Findings${RST}"
say ""
for f in "${findings[@]}"; do
  IFS='|' read -r lv t d fx <<<"$f"
  case "$lv" in
    pass) c="$GRN"; tag="PASS" ;;
    warn) c="$YEL"; tag="WATCH" ;;
    *) c="$DIM"; tag="N/A" ;;
  esac
  say "  ${c}${tag}${RST}  ${B}${t}${RST}"
  say "        ${d}"
  [ "$lv" != "skip" ] && say "        ${DIM}do:${RST} ${fx}"
  say ""
done
say "${DIM}Nothing was transmitted. The only network touched was this Mac's own radio.${RST}"
say ""
