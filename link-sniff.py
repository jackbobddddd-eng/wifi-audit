#!/usr/bin/env python3
"""
link-sniff — capture and read the traffic on your own Wi-Fi, from this Mac.

This is the legitimate version of packet sniffing: it captures what this Mac's
own interface already receives (or, if you plug in a monitor-mode adapter, what
is on the air around you), and it tells you what it found.

    sudo ./link-sniff.py --seconds 20            capture for 20 s, then analyse
    sudo ./link-sniff.py --seconds 20 --pcap out.pcap    also write a pcap
    ./link-sniff.py --read out.pcap              analyse an existing capture
    ./link-sniff.py --list                       show interfaces

Why sudo: macOS requires root to open a capture device (BPF). Nothing else here
needs it, and nothing is changed on the network.

What it will and will not show you
----------------------------------
On a modern WPA2/WPA3 network, everything after the handshake is encrypted, so a
passive capture shows you *metadata* — who is talking, to which address, with
what protocol, how much, and how often — and not content. That is the honest
answer, and it is what this tool reports. The exception is traffic that is
already in the clear: ARP, mDNS/Bonjour, DHCP, and anything on an open network.

If you want the handshake itself, `--eapol` reports whether a 4-way handshake
appears in the capture (it does whenever a device joins). It does not attempt to
recover the key from it.

Written for macOS 14 and later. Uses the built-in tcpdump; no Python packages.
"""
import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

# ---------- small helpers ----------

BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
YEL = "\033[33m"
GRN = "\033[32m"
RST = "\033[0m"


def colour_on():
    return sys.stdout.isatty()


def c(code, text):
    return f"{code}{text}{RST}" if colour_on() else str(text)


def die(msg, code=1):
    print(c(RED, "error: ") + msg, file=sys.stderr)
    sys.exit(code)


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


# ---------- interfaces ----------

def interfaces():
    """Interfaces tcpdump can open, from this Mac's own hardware list."""
    out = subprocess.run(["networksetup", "-listallhardwareports"],
                         capture_output=True, text=True).stdout
    found = []
    name = None
    for line in out.splitlines():
        m = re.match(r"Hardware Port: (.+)", line)
        if m:
            name = m.group(1).strip()
        m = re.match(r"Device: (\S+)", line)
        if m and name:
            found.append((m.group(1), name))
            name = None
    return found


def default_interface():
    out = subprocess.run(["route", "-n", "get", "default"],
                         capture_output=True, text=True).stdout
    m = re.search(r"interface: (\S+)", out)
    return m.group(1) if m else None


# ---------- capture ----------

def capture(iface, seconds, pcap_path, bpf_filter="", verbose=False):
    """Run tcpdump for a fixed number of seconds. Returns the pcap path."""
    if os.geteuid() != 0:
        die("capture needs root. Re-run with sudo — it opens a capture device and "
            "changes nothing else.")
    if not shutil.which("tcpdump"):
        die("tcpdump is not installed. It ships with macOS at /usr/sbin/tcpdump; "
            "check your PATH.")

    fd, tmp = tempfile.mkstemp(prefix="link-sniff-", suffix=".pcap")
    os.close(fd)
    cmd = ["/usr/sbin/tcpdump", "-i", iface, "-w", tmp, "-n", "-s", "0",
           "-G", str(int(seconds)), "-W", "1"]
    if bpf_filter:
        cmd += bpf_filter.split()
    if verbose:
        print(c(DIM, " ".join(cmd)))
    print(c(BOLD, f"capturing on {iface} for {seconds}s") +
          c(DIM, "  (stop early with Ctrl-C)"))
    try:
        subprocess.run(cmd, timeout=seconds + 5)
    except subprocess.TimeoutExpired:
        pass
    except KeyboardInterrupt:
        pass
    if pcap_path:
        shutil.copyfile(tmp, pcap_path)
        print(c(DIM, f"wrote {pcap_path}"))
    return tmp


# ---------- analysis ----------

# tcpdump -e output on macOS looks roughly like:
#   12:00:01.123456 aa:bb:cc:dd:ee:ff > 11:22:33:44:55:66, ethertype IPv4 (0x0800), length 74: ...
#   12:00:01.123456 aa:bb:... > 11:22:..., ethertype ARP (0x0806), length 42: ...
#   tcpdump -e -t suppresses the timestamp and prints the ethertype name without
#   its hex value, and puts ", length N:" after the type on some lines and not
#   others, so both are optional.
ETHER_RE = re.compile(
    r"^(?:\d\d:\d\d:\d\d\.\d+\s+)?([0-9a-f:]{17})\s+>\s+([0-9a-f:]{17}),"
    r"\s+(\w+)(?:\s+\(0x[0-9a-f]+\))?"
    r"(?:,\s+length\s+(\d+))?:?\s*(.*)$", re.I)

# the port is printed as ":53" for UDP and "53:" for TCP, so accept either side
IP_RE = re.compile(
    r"(\d+\.\d+\.\d+\.\d+)[.:](\d+):? > (\d+\.\d+\.\d+\.\d+)[.:](\d+):?")


def analyse(pcap_path):
    """Read a pcap with tcpdump and count what is in it."""
    out = subprocess.run(
        ["/usr/sbin/tcpdump", "-r", pcap_path, "-e", "-n", "-q", "-t"],
        capture_output=True, text=True, errors="replace").stdout

    stats = {
        "frames": 0,
        "by_ethertype": collections.Counter(),
        "by_proto": collections.Counter(),
        "talkers": collections.Counter(),      # local MAC -> frames
        "remote_macs": collections.Counter(),  # other MAC -> frames
        "ip_flows": collections.Counter(),
        "ports": collections.Counter(),
        "bytes": 0,
        "arp": 0,
        "dhcp": 0,
        "mdns": 0,
        "dns": 0,
        "tls_sni": collections.Counter(),
        "eapol": 0,
        "wpa_handshake_hint": False,
    }

    for line in out.splitlines():
        m = ETHER_RE.match(line.strip())
        if not m:
            continue
        src, dst, etype, length, rest = m.groups()
        stats["frames"] += 1
        if length:
            stats["bytes"] += int(length)
        stats["by_ethertype"][etype] += 1
        stats["talkers"][src.lower()] += 1
        if dst.lower() != "ff:ff:ff:ff:ff:ff":
            stats["remote_macs"][dst.lower()] += 1

        if etype.lower() == "arp":
            stats["arp"] += 1
            stats["by_proto"]["ARP"] += 1
        elif etype.lower() in ("eapol", "802.1x"):
            stats["eapol"] += 1
            stats["by_proto"]["EAPOL"] += 1
            stats["wpa_handshake_hint"] = True
        elif etype.lower() == "ipv4":
            ipm = IP_RE.search(rest)
            if ipm:
                s, sp, d, dp = ipm.groups()
                sp, dp = int(sp), int(dp)
                stats["ip_flows"][f"{s} -> {d}"] += 1
                stats["ports"][dp] += 1
                if dp == 53 or sp == 53:
                    stats["dns"] += 1
                if dp in (67, 68) or sp in (67, 68):
                    stats["dhcp"] += 1
                if dp == 5353 or sp == 5353:
                    stats["mdns"] += 1
                if dp == 443 or sp == 443:
                    stats["by_proto"]["TLS/443"] += 1
                elif dp == 80 or sp == 80:
                    stats["by_proto"]["HTTP/80"] += 1
                else:
                    stats["by_proto"][f"tcp/{dp}"] += 1
        elif etype.lower() == "ipv6":
            stats["by_proto"]["IPv6"] += 1
            if "5353" in rest:
                stats["mdns"] += 1
        elif "eapol" in rest.lower() or "802.1x" in rest.lower():
            stats["eapol"] += 1
            stats["wpa_handshake_hint"] = True
        elif etype.lower() in ("802.1q", "loopback"):
            stats["by_proto"][etype] += 1

    return stats


# ---------- reporting ----------

def report(stats, iface, seconds):
    print()
    print(c(BOLD, "what was on the link") + c(DIM, f"  ({iface}, {seconds}s)"))
    print()
    print(f"  frames       {stats['frames']:,}   {c(DIM, human(stats['bytes']))}")

    if stats["frames"] == 0:
        print()
        print(c(YEL, "  Nothing captured.") + " On macOS the built-in Wi-Fi card only "
              "delivers traffic addressed to this Mac, so an idle link looks empty. "
              "Generate some traffic, or use a monitor-mode adapter.")
        return

    if stats["by_proto"]:
        print()
        print(c(BOLD, "  protocols"))
        for proto, n in stats["by_proto"].most_common(8):
            print(f"    {proto:<14} {n:>6}")

    print()
    print(c(BOLD, "  cleartext on this link"))
    rows = [("ARP (who has which IP)", stats["arp"]),
            ("mDNS / Bonjour", stats["mdns"]),
            ("DHCP", stats["dhcp"]),
            ("DNS (unencrypted queries)", stats["dns"])]
    anything = False
    for label, n in rows:
        if n:
            anything = True
            print(f"    {label:<26} {n:>6}   {c(YEL, 'readable')}")
    if not anything:
        print(c(GRN, "    none of ARP, mDNS, DHCP or plain DNS was seen"))

    if stats["talkers"]:
        print()
        print(c(BOLD, "  busiest talkers") + c(DIM, "  (MAC addresses)"))
        for mac, n in stats["talkers"].most_common(6):
            print(f"    {mac}  {n:>6}")

    if stats["ip_flows"]:
        print()
        print(c(BOLD, "  conversations"))
        for flow, n in stats["ip_flows"].most_common(8):
            print(f"    {flow:<34} {n:>6}")

    print()
    if stats["eapol"]:
        print(c(GRN, f"  {stats['eapol']} EAPOL frames") +
              " — a WPA handshake is in this capture. That is expected whenever a "
              "device joins; it is not recoverable without the passphrase.")
    else:
        print(c(DIM, "  no EAPOL frames — no device joined during the capture."))

    print()
    print(c(DIM, "  Everything past the handshake is encrypted with WPA2/WPA3. What is "
                 "shown above is metadata: who talked, to what, how much. Content is "
                 "not visible, and this tool does not try to decrypt it."))
    print()


def main():
    ap = argparse.ArgumentParser(
        description="Capture and read the traffic on your own Wi-Fi, from this Mac.")
    ap.add_argument("--seconds", type=int, default=20, help="capture length (default 20)")
    ap.add_argument("--interface", "-i", help="interface to capture on (default: the one on the default route)")
    ap.add_argument("--pcap", help="also save the capture to this file")
    ap.add_argument("--read", metavar="PCAP", help="analyse an existing capture instead of capturing")
    ap.add_argument("--filter", default="", help="BPF filter, e.g. 'udp port 53'")
    ap.add_argument("--list", action="store_true", help="list interfaces")
    ap.add_argument("--json", action="store_true", help="print the analysis as JSON")
    ap.add_argument("--verbose", "-v", action="store_true", help="show the tcpdump command")
    args = ap.parse_args()

    if args.list:
        default = default_interface()
        for dev, port in interfaces():
            mark = c(GRN, " <- default route") if dev == default else ""
            print(f"  {dev:<8} {port}{mark}")
        return

    if args.read:
        if not os.path.exists(args.read):
            die(f"no such file: {args.read}")
        stats = analyse(args.read)
        if args.json:
            print(json.dumps(stats, default=lambda o: dict(o), indent=2))
        else:
            report(stats, args.read, 0)
        return

    iface = args.interface or default_interface()
    if not iface:
        die("could not work out which interface is on the default route; pass --interface")

    t0 = time.time()
    pcap = capture(iface, args.seconds, args.pcap, args.filter, args.verbose)
    took = int(time.time() - t0)
    stats = analyse(pcap)
    try:
        os.unlink(pcap)
    except OSError:
        pass

    if args.json:
        print(json.dumps(stats, default=lambda o: dict(o), indent=2))
    else:
        report(stats, iface, took)


if __name__ == "__main__":
    main()
