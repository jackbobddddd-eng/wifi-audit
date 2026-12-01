# What I can and can't do here

## The request

A deauthentication tool for the user's own network, kept private so it is not
published.

## Why I'm not building it

Not because "private" is the wrong instinct — it is the right one, and I respect it.
The blocker is upstream of publication:

1. **A deauth tool cannot be aimed.** A deauthentication frame carries the
   access point's BSSID and a spoofed source. Nothing in the 802.11 header says
   whose network it is. Frames go out over the air at whatever transmit power the
   card allows, and every client in range — neighbours, their guests, the café
   downstairs — is hit by them. There is no version of the code where the frames
   only reach the user's own devices. "Only my network" is not a property the tool
   can have; it is a property of the building.
2. **It is illegal in the US regardless of ownership.** 47 U.S.C. §333 prohibits
   *willful or malicious interference* with any licensed or authorized radio
   communication. Owning the access point does not authorise jamming the band
   around it. The FCC has fined people for exactly this pattern — including
   disrupting their own building's Wi-Fi. Private repositories are not a defence;
   the offence is the transmission, not the distribution.
3. **It does not need to be tested to be known.** The answer to "how much does it
   take" is already measured and is in `wifi-resilience.sh`: about $15 of hardware
   and minutes of setup, against any network, passcode or not. Writing the code
   would add no knowledge.

The honest conclusion, already in the repo: **deauth is not something to defend
against by having a better password, and not something to test by attacking your
own network.** It is something to design around — 5/6 GHz, PMF (protected
management frames), and a wired path for the things that matter.

## What I will build, and did

- `wifi-audit.sh` — read-only review of the network's settings.
- `wifi-resilience.sh` — the cost model, including the deauth/jamming class, with
  the honest note that no passcode gates it.
- Anything that makes the network *hold*: checking whether PMF is on, whether the
  router supports it, mapping which of the user's own devices fall back to 2.4 GHz,
  and a wired-failover plan.

If a real resilience test is wanted, the legitimate form exists: buy a second
router you own, put it on a bench, and run whatever you like against *that* — no
neighbours, no shared band, nothing in range that belongs to anyone else. I can
help design that setup and write the test harness for it.
