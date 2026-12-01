# Sniffing your own Wi-Fi from a Mac

`link-sniff.py` captures and reads the traffic on your own network. It is the
legitimate version of packet sniffing: it opens a capture device on this Mac,
records what arrives, and reports what it found.

```sh
./link-sniff.py --list                          # interfaces
sudo ./link-sniff.py --seconds 20               # capture 20 s, then analyse
sudo ./link-sniff.py --seconds 60 --pcap out.pcap   # keep the capture
./link-sniff.py --read out.pcap                 # analyse later, no root needed
sudo ./link-sniff.py --filter "udp port 53"     # BPF filter
```

`sudo` is needed only to open the capture device (BPF); nothing else in the
script changes anything, and nothing is written to the network.

## What you will actually see

This is the part most sniffing guides skip. On a WPA2/WPA3 network, everything
after the four-way handshake is encrypted with a key derived from the passphrase
and the handshake. A passive capture therefore shows **metadata**, not content:

| Visible in cleartext | Encrypted |
|---|---|
| ARP — who has which IP | HTTP and HTTPS payloads |
| mDNS / Bonjour service names | DNS over HTTPS or TLS |
| DHCP requests | anything inside TLS |
| plain DNS queries (port 53, unencrypted) | the application data itself |
| the four-way handshake itself | the key that opens it |

So the honest output is: which devices talked, to which addresses, on which
ports, how much, and which of it was in the clear. The script reports exactly
that and stops.

## Built-in Wi-Fi vs a monitor-mode adapter

The Mac's own card only delivers frames addressed to it, so a capture on `en0`
shows your own machine's traffic — useful for seeing what this Mac is talking to,
useless for seeing the rest of the network.

To see everything on the air you need a **monitor-mode adapter**. On macOS the
built-in card cannot do this. An Atheros **AR9271** USB adapter (~$30, e.g. Alfa
AWUS036NHA) with its vendor driver can; then pass its interface to `--interface`.
Monitor mode on macOS is set by the vendor utility, not by this script.

Even in monitor mode, the encryption applies: you see every frame, and can read
none of the content past the handshake. That is WPA2 working as designed.

## The handshake, and where this stops

`link-sniff.py` counts EAPOL frames and tells you when a four-way handshake is in
the capture. It does not attempt to recover the key from it. Cracking a captured
handshake is an offline attack against a passphrase — the one thing a good
passphrase defends, which `wifi-resilience.sh` scores for you. There is no reason
to own the cracker when the measurement of the passphrase already answers the
question.

## Legal note

Capturing traffic on a network you own or administer is normal practice. Capturing
on one you do not is a federal offence in the US (18 U.S.C. §2511, the Wiretap
Act) regardless of whether the traffic is encrypted. The script captures on the
interface you point it at and nothing else; pointing it at someone else's network
is the illegal act, not the code.

## What it reports

```
  frames       6   562 B

  protocols
    ARP                 1
    tcp/53              1
    TLS/443             1

  cleartext on this link
    ARP (who has which IP)          1   readable
    mDNS / Bonjour                  2   readable
    DHCP                            1   readable
    DNS (unencrypted queries)       1   readable

  busiest talkers  (MAC addresses)
    aa:aa:aa:aa:aa:aa       6

  conversations
    192.168.1.10 -> 93.184.216.34           2
```

`--json` gives the same as structured data, for scripting or for feeding into a
report.
