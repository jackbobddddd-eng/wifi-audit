#!/usr/bin/env bash
# wifi-resilience — what would it take to knock your Wi-Fi over, and what holds?
#
# Read-only. Nothing is transmitted, nothing is attacked, nothing is changed.
# The "cost" numbers are modelled from the properties of your own network, not
# measured by breaking anything.
#
#   ./wifi-resilience.sh          human-readable cost model
#   ./wifi-resilience.sh --json   the same numbers as JSON
#
# The passphrase check needs the passcode for this network to be in your keychain
# — which is what "only if you have the passcode" honestly means. It is never
# printed, only scored.

set -uo pipefail

JSON=0
[ "${1:-}" = "--json" ] && JSON=1

if [ -t 1 ] && [ "$JSON" -eq 0 ]; then
  B=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; YEL=$'\033[33m'; GRN=$'\033[32m'; RST=$'\033[0m'
else
  B=""; DIM=""; RED=""; YEL=""; GRN=""; RST=""
fi
say() { [ "$JSON" -eq 0 ] && printf '%s\n' "$*"; return 0; }

rows=()   # "attack|gate|cost|verdict|fix"
notes=()

# ---------- facts ----------
PROF="$(system_profiler SPAirPortDataType 2>/dev/null)"
CUR="$(printf '%s\n' "$PROF" | sed -n '/Current Network Information:/,$p')"
# values may contain slashes ("-47 dBm / -95 dBm"), so cut rather than sed
field() { printf '%s\n' "$CUR" | grep -m1 -E "^[[:space:]]*$1:" | sed -E "s/^[[:space:]]*$1:[[:space:]]*//" ; }
signal_field() { printf '%s\n' "$CUR" | grep -m1 'Signal / Noise:' | awk -F': ' '{print $2}'; }

CONNECTED=0
printf '%s\n' "$PROF" | grep -q 'Status: Connected' && CONNECTED=1
if [ "$CONNECTED" -eq 0 ]; then
  say "${YEL}Not connected to Wi-Fi.${RST} Join the network you want to measure and run this again."
  [ "$JSON" -eq 1 ] && printf '{"error":"not connected"}\n'
  exit 2
fi

SSID_RAW="$(printf '%s\n' "$CUR" | grep -m1 -E '^[[:space:]]{12}[^ ].*:$' | sed -E 's/^[[:space:]]*//; s/:$//')"
case "$SSID_RAW" in "<redacted>"|"") SSID=""; SSID_HIDDEN=1 ;; *) SSID="$SSID_RAW"; SSID_HIDDEN=0 ;; esac
SECURITY="$(field 'Security')"
CHANNEL_LINE="$(field 'Channel')"
SIGNAL="$(signal_field)"
PHY="$(field 'PHY Mode')"
[ -z "$SECURITY" ] && SECURITY="$(/usr/bin/wdutil info 2>/dev/null | sed -n '/CURRENT/,/RECENT/p' | grep -m1 -iE '^[[:space:]]*(auth|cipher)' | sed -E 's/.*:[[:space:]]*//')"

# ---------- 1. the passphrase: the only attack a passcode gates ----------
PW=""
if [ -n "$SSID" ]; then
  PW="$(security find-generic-password -D "AirPort network password" -a "$SSID" -w 2>/dev/null || true)"
fi

# Score without ever printing the password.
# Entropy estimate: length * log2(pool), with a discount for the patterns that
# actually show up in human passphrases (words, dates, keyboard runs, repeats).
score_passphrase() {
  local p="$1"
  local len=${#p} pool=0 cls=0
  printf '%s' "$p" | grep -q '[a-z]' && { pool=$((pool+26)); cls=$((cls+1)); }
  printf '%s' "$p" | grep -q '[A-Z]' && { pool=$((pool+26)); cls=$((cls+1)); }
  printf '%s' "$p" | grep -q '[0-9]' && { pool=$((pool+10)); cls=$((cls+1)); }
  printf '%s' "$p" | grep -q '[^a-zA-Z0-9]' && { pool=$((pool+33)); cls=$((cls+1)); }
  [ "$pool" -eq 0 ] && pool=26
  # log2 via awk
  local bits
  bits="$(awk -v l="$len" -v p="$pool" 'BEGIN{ printf "%.1f", l * (log(p)/log(2)) }')"
  # pattern discounts
  local discount=1.0 reason=""
  case "$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]')" in
    password*|*password*|123456*|*123456*|qwerty*|*qwerty*|letmein*|welcome*|admin*|iloveyou*|abc123*)
      discount=0.15; reason="it contains a well-known passphrase" ;;
  esac
  if printf '%s' "$p" | grep -qE '^(19|20)[0-9]{2}$|(19|20)[0-9]{2}'; then
    discount=$(awk -v d="$discount" 'BEGIN{print (d<0.5?d:0.5)}'); reason="${reason:+$reason; }it contains a year"
  fi
  if printf '%s' "$p" | grep -qE '(.)\1{2,}'; then
    discount=$(awk -v d="$discount" 'BEGIN{print d*0.6}'); reason="${reason:+$reason; }it repeats a character"
  fi
  if printf '%s' "$p" | grep -qE '^(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef)'; then
    discount=$(awk -v d="$discount" 'BEGIN{print d*0.5}'); reason="${reason:+$reason; }it starts with a sequence"
  fi
  local eff
  eff="$(awk -v b="$bits" -v d="$discount" 'BEGIN{ printf "%.1f", b * d }')"
  # seconds to crack at 1e11 guesses/sec (one modern GPU against WPA2)
  local secs
  secs="$(awk -v e="$eff" 'BEGIN{ printf "%.3e", (2^e)/2/1e11 }')"
  printf '%s|%s|%s|%s|%s\n' "$len" "$cls" "$eff" "$secs" "$reason"
}

human_time() { # seconds -> words
  awk -v s="$1" 'BEGIN{
    if (s < 1)                 { printf "under a second"; exit }
    if (s < 60)                { printf "%.0f seconds", s; exit }
    if (s < 3600)              { printf "%.0f minutes", s/60; exit }
    if (s < 86400)             { printf "%.1f hours", s/3600; exit }
    if (s < 31557600)          { printf "%.1f days", s/86400; exit }
    y = s/31557600
    if (y < 1000)              { printf "%.0f years", y; exit }
    if (y < 1e6)               { printf "%.0f thousand years", y/1000; exit }
    if (y < 1e9)               { printf "%.0f million years", y/1e6; exit }
    printf "longer than the sun has left"
  }'
}

PW_STATE="none"
if [ -n "$PW" ]; then
  IFS='|' read -r PW_LEN PW_CLASSES PW_BITS PW_SECS PW_REASON <<<"$(score_passphrase "$PW")"
  PW_STATE="scored"
  unset PW
fi

# ---------- 2. the radio: jamming is not gated by any passcode ----------
case "$CHANNEL_LINE" in
  *6GHz*) BAND=6 ;;
  *2GHz*) BAND=24 ;;
  *5GHz*) BAND=5 ;;
  *) BAND=unknown ;;
esac

# Signal strength as a rough proxy for how far the network leaks
RSSI="$(printf '%s' "$SIGNAL" | sed -n 's/.*\(-[0-9][0-9]*\) dBm.*/\1/p')"
REACH="unknown"
if [ -n "${RSSI:-}" ]; then
  if [ "$RSSI" -gt -50 ]; then REACH="very close to the router"; 
  elif [ "$RSSI" -gt -65 ]; then REACH="strong — the network likely reaches outside the room";
  else REACH="moderate"; fi
fi

# ---------- 3. the router: flooding is not gated by any passcode ----------
GW="$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}')"
ADMIN_HTTP=0; UPNP=0
if [ -n "${GW:-}" ]; then
  curl -s -m 3 -o /dev/null "http://${GW}/" 2>/dev/null && ADMIN_HTTP=1
  if nc -z -G 2 "$GW" 1900 2>/dev/null || nc -z -G 2 "$GW" 5000 2>/dev/null; then UPNP=1; fi
fi

# ---------- the cost model ----------
# A jamming attempt: one cheap board, no credential, works against any network.
JAM_COST="minutes, ~\$15 of hardware, no passcode needed"
JAM_GATE="no"
JAM_VERDICT=""
JAM_FIX=""
case "$BAND" in
  24) JAM_VERDICT="exposed — 2.4 GHz reaches the street and every neighbour's noise adds to it"
      JAM_FIX="move to 5 or 6 GHz, and lower the transmit power" ;;
  5)  JAM_VERDICT="moderate — 5 GHz needs the attacker inside the building or a directional antenna"
      JAM_FIX="6 GHz is better still; keep a wired path for the desktop" ;;
  6)  JAM_VERDICT="hard — 6 GHz barely leaves the room"
      JAM_FIX="nothing to do; this is the good case" ;;
  *)  JAM_VERDICT="unknown — channel could not be read"
      JAM_FIX="check the band on the router's page" ;;
esac
rows+=("Jam the radio|no|${JAM_COST}|${JAM_VERDICT}|${JAM_FIX}")

FLOOD_VERDICT="moderate — most home routers fall over before the passcode check matters"
if [ "$UPNP" -eq 1 ] && [ "$ADMIN_HTTP" -eq 1 ]; then
  FLOOD_VERDICT="exposed — UPnP and a plain-http admin page mean a full default feature set"
elif [ "$UPNP" -eq 1 ] || [ "$ADMIN_HTTP" -eq 1 ]; then
  FLOOD_VERDICT="moderate — one extra default service is running"
else
  FLOOD_VERDICT="low — the router is not running the usual extras"
fi
rows+=("Flood the router|no|minutes of scripted connections, no passcode needed|${FLOOD_VERDICT}|turn UPnP off, put the admin page on https, cap clients per band")

if [ "$PW_STATE" = "scored" ]; then
  if awk -v s="$PW_SECS" 'BEGIN{exit !(s < 3600)}'; then
    CRACK_VERDICT="${RED}cheap — $(human_time "$PW_SECS") on one GPU${RST}"
    CRACK_FIX="16+ random characters, or a four-word passphrase"
  elif awk -v s="$PW_SECS" 'BEGIN{exit !(s < 31557600)}'; then
    CRACK_VERDICT="possible — $(human_time "$PW_SECS") on one GPU"
    CRACK_FIX="16+ random characters; rotate it once"
  else
    CRACK_VERDICT="${GRN}not worth trying — $(human_time "$PW_SECS") on one GPU${RST}"
    CRACK_FIX="nothing; this is what a strong passphrase buys"
  fi
  rows+=("Capture and crack the passphrase|yes|$(human_time "$PW_SECS") on one GPU|${CRACK_VERDICT}|${CRACK_FIX}")
else
  rows+=("Capture and crack the passphrase|yes|not scored — no passcode in the keychain|not checked|join this network with its passcode once, or judge it by hand")
fi

# what a good passphrase buys, for comparison
GOOD_BITS="$(awk 'BEGIN{ printf "%.1f", 16*(log(74)/log(2)) }')"
GOOD_SECS="$(awk -v e="$GOOD_BITS" 'BEGIN{ printf "%.3e", (2^e)/2/1e11 }')"

# ---------- output ----------
if [ "$JSON" -eq 1 ]; then
  jesc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\n' ' '; }
  printf '{\n'
  printf '  "network": "%s",\n' "$(jesc "${SSID:-}")"
  printf '  "band": "%s",\n  "security": "%s",\n  "reach": "%s",\n' "$(jesc "$BAND")" "$(jesc "${SECURITY:-}")" "$(jesc "$REACH")"
  if [ "$PW_STATE" = "scored" ]; then
    printf '  "passphrase": {"length": %s, "classes": %s, "effective_bits": %s, "seconds_to_crack": "%s", "note": "%s"},\n' \
      "$PW_LEN" "$PW_CLASSES" "$PW_BITS" "$PW_SECS" "$(jesc "${PW_REASON:-no obvious pattern}")"
  else
    printf '  "passphrase": null,\n'
  fi
  printf '  "baseline_good_passphrase": {"length": 16, "effective_bits": %s, "seconds_to_crack": "%s"},\n' "$GOOD_BITS" "$GOOD_SECS"
  printf '  "attacks": [\n'
  first=1
  for r in "${rows[@]}"; do
    IFS='|' read -r a g c v f <<<"$r"
    [ $first -eq 0 ] && printf ',\n'
    first=0
    printf '    {"attack": "%s", "needs_passcode": "%s", "cost": "%s", "verdict": "%s", "fix": "%s"}' \
      "$(jesc "$a")" "$g" "$(jesc "$c")" "$(jesc "$(printf '%s' "$v" | sed 's/\x1b\[[0-9;]*m//g')")" "$(jesc "$f")"
  done
  printf '\n  ]\n}\n'
  exit 0
fi

say ""
say "${B}wifi-resilience${RST} ${DIM}— what it would take to knock this network over${RST}"
say ""
if [ "$SSID_HIDDEN" -eq 1 ]; then
  say "  network      ${B}(name hidden by macOS)${RST}"
else
  say "  network      ${B}${SSID}${RST}"
fi
say "  band         ${B}${BAND}${RST}  ${DIM}(${CHANNEL_LINE:-unknown})${RST}"
say "  security     ${B}${SECURITY:-unknown}${RST}"
say "  signal       ${SIGNAL:-unknown} ${DIM}— ${REACH}${RST}"
say ""

say "${B}Three ways in, and which of them your passcode stops${RST}"
say ""
for r in "${rows[@]}"; do
  IFS='|' read -r a g c v f <<<"$r"
  if [ "$g" = "yes" ]; then gate="${GRN}passcode stops it${RST}"; else gate="${RED}passcode does not stop it${RST}"; fi
  say "  ${B}${a}${RST}  ${DIM}— ${gate}${RST}"
  say "      cost to an attacker   ${c}"
  say "      your exposure         ${v}"
  say "      what to do            ${f}"
  say ""
done

if [ "$PW_STATE" = "scored" ]; then
  say "${B}Your passphrase${RST} ${DIM}(scored, never printed)${RST}"
  say ""
  say "  length        ${PW_LEN} characters, ${PW_CLASSES} character classes"
  say "  entropy       ~${PW_BITS} bits after discounting patterns ${DIM}(${PW_REASON:-no obvious pattern})${RST}"
  say "  survives      ${B}$(human_time "$PW_SECS")${RST} of offline guessing on one GPU"
  say "  for scale     a 16-character random passphrase: $(human_time "$GOOD_SECS")"
  say ""
  say "  ${DIM}Offline guessing means: an attacker records one handshake and takes it home.${RST}"
  say "  ${DIM}The passcode is the only thing standing between that recording and your network.${RST}"
  say ""
else
  say "${B}Your passphrase${RST}"
  say ""
  if [ "$SSID_HIDDEN" -eq 1 ]; then
    say "  ${DIM}Not scored: macOS hides this network's name from the script, so the keychain${RST}"
    say "  ${DIM}entry cannot be looked up. That check needs the passcode you already have —${RST}"
    say "  ${DIM}join the network once with it and run this again.${RST}"
  else
    say "  ${DIM}Not scored: the password for this network is not in your keychain. That check${RST}"
    say "  ${DIM}only runs with the passcode you already hold, and never prints it.${RST}"
  fi
  say ""
fi

say "${B}If the goal is a network that survives${RST}"
say "  1. A 16+ character random passphrase. Turns the cracking attack from minutes"
say "     into never. Free, and the single biggest win."
say "  2. WPA3, or WPA2 with PMF. Removes the offline handshake attack on WPA3-only networks."
say "  3. 5 or 6 GHz only. Shrinks the radius a jammer has to be inside of."
say "  4. Lower transmit power, more small access points. Quieter and harder to drown out."
say "  5. A wired path for the things that matter. Then Wi-Fi going down stops being an outage."
say ""

say "${DIM}Nothing here transmits, jams, deauthenticates or cracks. The cost figures are modelled${RST}"
say "${DIM}from your own network's properties. Building a jammer is illegal: 47 U.S.C. §333.${RST}"
say ""
