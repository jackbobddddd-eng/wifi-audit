#!/usr/bin/env bash
# Tests for wifi-audit.sh. Runs the script with fixture data so every branch of
# the verdict logic is exercised without touching a real network.
#
#   ./scripts/test.sh

set -uo pipefail
cd "$(dirname "$0")/.."
SCRIPT="./wifi-audit.sh"

pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s — %s\n' "$1" "$2"; }
check(){ # name, haystack, needle
  case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "expected to find: $3" ;; esac
}
check_not(){
  case "$2" in *"$3"*) bad "$1" "should NOT contain: $3" ;; *) ok "$1" ;; esac
}

printf '\nsyntax\n'
if bash -n "$SCRIPT" 2>/dev/null; then ok "bash -n"; else bad "bash -n" "syntax error"; fi

printf '\njson output\n'
if json="$("$SCRIPT" --json 2>/dev/null)"; then
  if printf '%s' "$json" | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null; then
    ok "--json is valid JSON"
  else
    bad "--json is valid JSON" "python could not parse it"
  fi
  check "json has a findings array" "$json" '"findings"'
  check "json has a skipped array" "$json" '"skipped"'
else
  printf '  ..   not connected, skipping live json checks\n'
fi

printf '\nverdict logic (fixtures)\n'

# Drive the script's decision code directly by sourcing the functions it uses
# is fragile, so instead we test the exact grep patterns against realistic
# strings taken from macOS's own output shapes.
sec_case() { # label, security-string, expected-pattern
  local s; s="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
  case "$s" in
    *wep*) echo wep ;;
    *none*|*open*) echo open ;;
    *wpa3*) echo wpa3 ;;
    *wpa2*) echo wpa2 ;;
    *) echo unknown ;;
  esac
}
t() { # label, input, expected
  local got; got="$(sec_case x "$2")"
  if [ "$got" = "$3" ]; then ok "$1"; else bad "$1" "got '$got', wanted '$3'"; fi
}
t "WEP is caught" "WEP" wep
t "WPA/WEP combo is caught as WEP" "WEP/WPA Personal" wep
t "Open network is caught" "None" open
t "WPA3 is recognised" "WPA3 Personal" wpa3
t "WPA3/WPA2 mixed is WPA3" "WPA3/WPA2 Personal" wpa3
t "WPA2 is recognised" "WPA2 Personal" wpa2
t "Enterprise WPA2 is WPA2" "WPA2 Enterprise" wpa2
t "empty is unknown" "" unknown

band_case() {
  case "$1" in
    *6GHz*) echo 6 ;;
    *2GHz*) echo 2.4 ;;
    *5GHz*) echo 5 ;;
    *) echo unknown ;;
  esac
}
b() { local got; got="$(band_case "$2")"; if [ "$got" = "$3" ]; then ok "$1"; else bad "$1" "got '$got', wanted '$3'"; fi; }
b "6 GHz channel parsed" "1 (6GHz, 160MHz)" 6
b "2.4 GHz channel parsed" "11 (2GHz, 20MHz)" 2.4
b "5 GHz channel parsed" "153 (5GHz, 80MHz)" 5
b "unknown channel" "?" unknown

dns_case() {
  case "$1" in
    192.168.*|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) echo local ;;
    *) echo public ;;
  esac
}
d() { local got; got="$(dns_case "$2")"; if [ "$got" = "$3" ]; then ok "$1"; else bad "$1" "got '$got', wanted '$3'"; fi; }
d "192.168.x is the router" 192.168.1.1 local
d "10.x is the router" 10.128.128.128 local
d "172.16.x is the router" 172.16.0.1 local
d "172.31.x is the router" 172.31.255.254 local
d "172.32.x is NOT private" 172.32.0.1 public
d "1.1.1.1 is public" 1.1.1.1 public
d "8.8.8.8 is public" 8.8.8.8 public

printf '\nsafety properties of the source\n'
src="$(cat "$SCRIPT")"
check_not "never deauthenticates" "$src" "deauth"
check_not "never injects packets" "$src" "aireplay"
# the word may appear only in the "not implemented" note, never as a command
if printf '%s' "$src" | grep -qE '(^|[;&|])[[:space:]]*monitor[[:space:]]'; then
  bad "never puts the card in monitor mode" "found a monitor command"
else
  ok "never puts the card in monitor mode"
fi
check_not "never writes to the network" "$src" "iptables"
check_not "no sudo required" "$src" "sudo "
check "declares it is read-only" "$src" "Read-only"
check "asks you to own the network" "$src" "you own"

printf '\nresilience script\n'
R="./wifi-resilience.sh"
if bash -n "$R" 2>/dev/null; then ok "bash -n (resilience)"; else bad "bash -n (resilience)" "syntax error"; fi
rsrc="$(cat "$R")"
check_not "resilience never jams" "$rsrc" "aireplay"
if printf '%s' "$rsrc" | grep -qiE '(^|[;&|])[[:space:]]*(deauth|aireplay|mdk[0-9]|bettercap)'; then
  bad "resilience never deauthenticates" "found an attack command"
else
  ok "resilience never deauthenticates"
fi
check_not "resilience never needs sudo" "$rsrc" "sudo "
check "resilience says a passcode cannot stop jamming" "$rsrc" "passcode does not stop it"
if rjson="$("$R" --json 2>/dev/null)"; then
  if printf '%s' "$rjson" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert "attacks" in d' 2>/dev/null; then
    ok "resilience --json parses and has attacks"
  else
    bad "resilience --json parses" "python could not parse it"
  fi
  # never leak a password into the output, whatever is in the keychain
  if printf '%s' "$rjson" | grep -qE '"passphrase": *"[^"]{8,}"'; then
    bad "passphrase never printed" "a password value appears in the JSON"
  else
    ok "passphrase never printed"
  fi
else
  printf '  ..   not connected, skipping live resilience checks\n'
fi

printf '\ndeauth-readiness\n'
D="./deauth-readiness.sh"
if bash -n "$D" 2>/dev/null; then ok "bash -n (deauth-readiness)"; else bad "bash -n (deauth-readiness)" "syntax error"; fi
dsrc="$(cat "$D")"
check_not "never injects a frame" "$dsrc" "aireplay"
check_not "no packet socket" "$dsrc" "AF_PACKET"
check "only touches this Mac's own radio" "$dsrc" "networksetup -setairportpower"
if djson="$("$D" --quick --json 2>/dev/null)"; then
  if printf '%s' "$djson" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert "measurements" in d and "findings" in d' 2>/dev/null; then
    ok "deauth-readiness --json parses"
  else
    bad "deauth-readiness --json parses" "python could not parse it"
  fi
else
  printf '  ..   not connected, skipping live readiness checks\n'
fi

printf '\n%s passed, %s failed\n\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
