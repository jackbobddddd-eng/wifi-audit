# wifi-resilience — what would it take to knock your Wi-Fi over, and what would hold

This tool answers the question you actually asked — *how much does it take to
block my Wi-Fi?* — from the side that matters: **your side**. It tells you which
weaknesses in your own setup would be cheap for an attacker to exploit and, for
each one, what to change so that the same attempt costs them far more.

It is the same shape as `wifi-audit`: read-only, no `sudo`, no dependencies, no
attack code. What it adds is a **cost model** — a ranked estimate of how many
minutes and how much equipment each weakness buys an attacker, and what each fix
buys you.

```
./wifi-resilience.sh          # the cost model for the network you are on
./wifi-resilience.sh --json   # the same numbers as JSON
```

## The honest version of the question

There are three ways to take a Wi-Fi network down. Only one of them is about the
password.

| Approach | Does the passcode stop it? | Rough cost to an attacker | What stops it |
|---|---|---|---|
| **Jam the radio** — noise on your channel at higher power | **No.** Nothing to authenticate against. | ~$15 for a board, minutes to build, illegal to use | 5/6 GHz, lower transmit power, wired fallback |
| **Flood the router** — exhaust its association or DHCP table with connection attempts | **No.** The passcode is checked *after* the table is touched. | minutes of scripted connections | client limits, MAC filtering, router CPU headroom, a decent router |
| **Capture and crack the passphrase** — record a handshake, guess offline | **Yes.** This is the only one the passcode defends. | 16+ random characters: effectively never. `summer2024`: minutes. | passphrase length and randomness |

That table is why "only if you have the passcode" cannot gate the first two. A
passcode is an authentication check; jamming and flooding happen before or beside
authentication. Any tool that claims otherwise is selling something.

So this tool does the thing that is real: it **checks your passphrase strength**
(the one attack a passcode does defend), **estimates the other two from what it can
see**, and reports the cost of each in the same units so you can compare them.

## What it measures

**Passphrase attack cost.** The script reads the stored password for this network
from your keychain *only if it can*, without printing it, and scores it: length,
character classes, whether it is in the pattern of a common passphrase, and how it
would fall to an offline attack on a captured WPA2 handshake. It reports an
estimated time-to-crack on a single GPU, and what the same attack would cost
against a 16-character random passphrase. The number is the whole point: it turns
"use a strong password" into "this one buys you 40 seconds, that one buys you
centuries".

**Jamming exposure.** From the band and channel you are on, and how far your
network reaches, it reports how easy the network is to reach from outside the
building — 2.4 GHz reaching the street is the usual finding — and what the fix
costs you (coverage, not money).

**Flood exposure.** Whether the router answers on plain `http` and whether UPnP is
exposed are both proxies for a router that will fall over early, because both mean
it is running a full feature set with default settings.

**What is already holding.** The things that make the cheap attacks expensive:
WPA3, 6 GHz, a long passphrase, a router that does not answer anything it does not
need to.

## The passcode gate

The passphrase-strength check runs only when the password for **this** network is
in your keychain, which on macOS means the device has joined it with that
passcode. That is the honest form of "only if you have the passcode": the tool
cannot check a passphrase it was never given, and it does not guess.

If the password is not readable, that check reports **not checked** with the
reason, rather than a fake number.

## What this deliberately does not do

- **No jammer.** No transmission of any kind. Building one is illegal in the US
  under 47 U.S.C. §333 and everywhere else under equivalent law.
- **No deauthentication, no flooding, no association requests.**
- **No handshake capture and no cracking.** The cost is *modelled* from the
  passphrase's properties, not measured by attacking it.
- **No scanning of other networks.**

The test suite asserts the source contains no transmission, no deauth, no monitor
mode and no `sudo`.

## Run it

```bash
chmod +x wifi-resilience.sh
./wifi-resilience.sh
./scripts/test.sh
```

Requires macOS. Reads `system_profiler`, `scutil --dns`, `security` (for the
keychain entry) and `nc`/`curl` against the gateway only.

## If your actual goal is a network that survives

In order of how much each one buys you:

1. **A 16+ character random passphrase.** Turns the cracking attack from minutes
   into never. Free.
2. **WPA3**, or WPA2 with PMF where offered. Removes the offline handshake attack
   entirely on WPA3-only networks.
3. **5 or 6 GHz only.** Cuts the range a jammer needs to be inside of.
4. **Lower transmit power and fewer, better-placed access points.** A weaker signal
   is a smaller target; a mesh of three small radios is harder to jam than one loud
   one.
5. **A wired connection for the things that matter** — the desktop, the TV, the
   work laptop. Wi-Fi going down then stops being an outage.
6. **A router that is not running UPnP and not answering on `http`.** Fewer
   services, fewer ways to fall over.

## Licence

MIT.
