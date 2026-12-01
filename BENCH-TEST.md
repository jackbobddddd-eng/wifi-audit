# Bench test: attacking a router you own, on macOS

A plan for a legitimate resilience test: one router you own, on a bench, with
nothing else in range. The point is to measure how your own network behaves under
stress, in a setting where no one else's traffic can be affected.

**Do not run this anywhere but the bench.** Frames do not respect walls or
ownership. Everything below assumes: a router you own, in a location where your
neighbours' networks are not reachable at usable signal — a basement, a garage, a
room with the door shut and the nearest neighbour at least 50 m and two walls away.

## What you need

| Item | Why | Cost |
|---|---|---|
| A router you own and can factory-reset | the target. Reset it before and after | already have |
| An old laptop or a second Mac | the attacker, on the bench | — |
| A USB Wi-Fi adapter that supports **monitor mode** | macOS's built-in card does not | ~$30–40 |
| A client device (old phone) | to watch the deauth land | — |

### The adapter

macOS does not put its built-in Wi-Fi into monitor mode — Apple removed that, and
SIP blocks what is left of `/usr/bin/wdutil`. A USB adapter with a supported chipset
is the only way, and it needs a driver that exposes monitor mode:

- **Atheros AR9271** (TP-Link TL-WN722N v1, Alfa AWUS036NHA) — the best-supported
  chipset on macOS. The `Ath9k` driver for macOS exposes monitor mode and frame
  injection cleanly.
- **Ralink RT5370** — supported, but frame injection is unreliable.
- **Avoid** anything Realtek RTL8812AU/8821AU unless the vendor's macOS driver
  explicitly claims monitor mode; most do not, and many do not work on recent macOS
  at all.

Buy the AR9271. Check the vendor's page says "monitor mode" and "packet injection"
for the exact macOS version you are on before paying.

## What the harness does

Two parts, both on macOS:

1. **`bench/attack.py`** — a deauth injector that runs against the adapter in
   monitor mode. It takes the target BSSID, the channel, **and** the client MAC, so it
   can only address the one device you nominate on the one channel you named. It refuses to run without `--i-own-this`
   and without both MACs, it prints what it will do and waits for a typed `yes`,
   and it stops after a fixed number of frames rather than looping.
2. **`bench/watch.sh`** — the measurement. Samples the client's connection state
   and the router's association table every second, and reports: frames needed
   before the client dropped, seconds to reconnect, and whether the client fell
   back to a different band or AP.

The result is a number — *"37 frames, 4.1 s to drop, 12 s to recover"* — which is
what "how much does it take" actually means.

## The legal line, drawn tightly

- **Both MACs are required.** A deauth for one client to one AP. No broadcast, no
  sweeping a channel, no "all clients on this BSSID".
- **A frame budget.** Default 100 frames, hard cap, then exit.
- **The gate.** The script refuses to run unless `--i-own-this` is passed and the
  BSSID's SSID matches the `--ssid` you give it, so it cannot be pointed at a
  network you did not set up.
- **A log.** Every run writes `bench/run-<time>.json` with the MACs, frame count and
  result — so if anyone ever asks, there is a record of exactly what was sent and to
  what.

Even with all of that: a frame is a frame. If your bench is not isolated, this is
illegal under 47 U.S.C. §333 no matter how tightly the code is scoped. Isolate the
bench first, then run it.

## Order of work

1. Isolate the bench. Scan from the bench with `wifi-audit.sh`; if you can see any
   network that is not yours, move the bench or stop.
2. Reset the router to defaults, give it a throwaway SSID (`bench-test`) and a
   throwaway passphrase.
3. Connect the old phone. Note its MAC from the router's client list.
4. Put the USB adapter in monitor mode with the vendor's macOS utility, and confirm
   the interface is in monitor mode before going further.
5. Run `bench/watch.sh` in one terminal, `bench/attack.py` in another.
6. Record the numbers. Then test the same thing with **PMF enabled** on the router —
   that is the measurement that matters, because it tells you whether the defence
   works on your hardware.
7. Factory-reset the router when done. Change its SSID and passphrase before it goes
   back into service.

## What the numbers mean

| Frames to drop | Reading |
|---|---|
| 1–5 | the client trusts any deauth. Nothing protects it. |
| 10–50 | normal for a client without PMF. |
| hundreds, or no drop | PMF is on, or the client is filtering. This is the good case. |

If PMF turns "1 frame" into "300 frames and still connected", you have proved the
defence on your own hardware, which is worth more than any article on the subject.
