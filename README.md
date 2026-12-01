# wifi-audit

> Measuring what it would take to knock your Wi-Fi over, and what would hold?
> See **[README-resilience.md](README-resilience.md)** and `./wifi-resilience.sh`.
>
> Testing deauth resilience with only this Mac: **`./deauth-readiness.sh`**.
> Background on why there is no injector, and the bench plan that would be
> legitimate: **[DECISION-deauth.md](DECISION-deauth.md)**, **[BENCH-TEST.md](BENCH-TEST.md)**.
>
> Capturing and reading the traffic on your own network: **`./link-sniff.py`**,
> explained in **[SNIFFING.md](SNIFFING.md)**.

A read-only security review of the Wi-Fi network you are connected to, on macOS.
No dependencies, no `sudo`, no install — one shell script.

```
./wifi-audit.sh          # read it
./wifi-audit.sh --json   # the same findings as JSON
```

It looks at your network and tells you which of it is a problem, in plain words,
with the fix next to each finding.

## What it checks

| Check | What it decides |
|---|---|
| Encryption | WEP (broken), open (no encryption), WPA2, WPA3 |
| Band | 6 GHz / 5 GHz / 2.4 GHz, and how far the signal reaches because of it |
| Passphrase | length, if the keychain lets it be read — never the value |
| Gateway | whether the router answers, and whether its admin page is on plain `http` |
| UPnP | whether the router exposes it, which lets any device on the network open firewall holes |
| DNS | whether every lookup is answered by the router, and who can therefore see your browsing |

Each check produces one of three verdicts: **what to fix** (with a severity), **what
is already right**, or **not checked** — with the reason. The last line is honest
about the things it could not see rather than guessing.

Example output:

```
What to fix

  HIGH  The network is open
        No encryption at all: anything sent over it can be read by anyone in range.
        fix: Turn on WPA3 (or WPA2) with a strong passphrase.

  MEDIUM  DNS is answered by the router (192.168.1.1)
        Every name you look up passes through the router, and your ISP can see the whole list.
        fix: Use an encrypted resolver, or a VPN.
```

## What it deliberately does not do

- **No handshake capture or cracking.** Capturing another device's WPA handshake
  and attacking it is an attack on the people on the network, not a check of your
  own settings.
- **No deauthentication or rogue access point testing.** Those need monitor mode
  and knock devices offline. On a network you own that is disruptive; on one you
  do not, it is usually illegal.
- **No port scanning of other devices.** Only the gateway is contacted, on two
  well-known ports, to answer "is UPnP on".

There is no `sudo` in the script and nothing in it writes to the network. The test
suite asserts that, so a later edit cannot quietly add an attack step.

## Why it reads `system_profiler`

The old `airport` utility was removed in macOS 14.4, and `/usr/bin/wdutil` is
limited by SIP on current systems. `system_profiler SPAirPortDataType` is the one
read that still works everywhere, so the script parses that and falls back to
`wdutil` for the cipher when `system_profiler` is silent.

Note: on current macOS the SSID is often shown as `<redacted>` inside
`system_profiler` output. The script says so instead of inventing a name, and
skips the keychain check, which needs the exact network name.

## Test

```bash
./scripts/test.sh
```

30 checks: `bash -n`, that `--json` parses, the WEP/WPA2/WPA3/open and band and
private-IP verdict tables against fixtures, and assertions that the source
contains no deauth, no packet injection, no monitor-mode command, no `sudo` and no
writes to the network.

## Run it only on a network you own

Running a security review against a network you do not control is, depending on
where you are, a crime regardless of how gentle the checks are. Your own network,
or one you administer with permission.
