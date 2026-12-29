#!/usr/bin/env python3
"""
svsidiscover: AMX SVSI N-Series discovery tool.

Discovers AMX SVSI N-Series devices (encoders, decoders) continuously in the
background and logs them as they are discovered (+), change (~) or are
disconnected (-, no longer seen). Press Enter to list the devices currently
responding. With --timestamps, each live event line starts with the date and
time. With --log, every event is also written, with a timestamp, to a log
file. --columns chooses the columns shown; lines wider than the window are cut
at its edge unless --wrap.

Can also be imported as a module (Discovery, list_once).

Two sources, both read-only, as N-Able uses them:

  Announcements (local networks): N-Series devices send discovery packets to
            their discoveryIP:discoveryPort, 239.254.12.16:50019 by default,
            every discoveryIntervalSec (10 s by default), as long as
            enableDiscoveryPackets is on. The tool joins that multicast group
            on every interface and listens.

  getStatus (--target addresses, and announcing devices whose announcement
            doesn't carry their status): a UDP datagram to port 50001:
              getStatus\\r
            The reply, from port 50001 to the port the request came from, is
            key:value fields separated by \\r, the first being the device type
            and serial number:
              SVSI_TXGEN2:N2612S15601302819\\rNAME:...\\rMAC:...\\rIP:...\\r...
            (SVSI_TXGEN2 for an encoder, SVSI_RXGEN2 for a decoder.)

TCP port 50002 (the control port, one connection at a time) is never used,
so control systems holding it are not affected.

When a network interface connects, disconnects or changes address, the
announcement listener is re-opened for the network as it is then.

Usage:
  python3 svsidiscover.py                 # discover continuously
  python3 svsidiscover.py --list          # discover and list once, then exit
  python3 svsidiscover.py --target 172.16.3.1-254,172.16.2.12   # also other subnets/units
  python3 svsidiscover.py --target 172.16.3.0/24 --interval 30  # larger systems
  python3 svsidiscover.py --target 172.16.3.0/24 --no-local     # remote site only
  python3 svsidiscover.py --columns ip,name,model,stream        # fewer columns, for a narrow window
  python3 svsidiscover.py --log                 # also write a log file, under logs/ here
  python3 svsidiscover.py --install       # then type svsidiscover in any terminal
"""

import argparse
import ctypes
import ctypes.util
import ipaddress
import logging
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

try:
    import readline  # macOS/Linux: lets log lines restore the input being typed
except ImportError:
    readline = None

# getStatus over UDP, as N-Able sends it.
STATUS_PORT = 50001
STATUS_REQUEST = b"getStatus\r"

# Pacing for large --target ranges: pause briefly after every SEND_BURST requests.
SEND_BURST = 64
SEND_PAUSE_S = 0.002

# Discovery announcements (factory defaults: discoveryIP, discoveryPort,
# discoveryIntervalSec in getStatus).
ANNOUNCE_GROUP = "239.254.12.16"
ANNOUNCE_PORT = 50019
ANNOUNCE_INTERVAL_S = 10

# Background discovery: default pause between rounds (--interval; a round is
# one getStatus to every address that needs one) and rounds run in --list mode
# before listing. A device is reported disconnected once it has missed
# EXPIRE_ROUNDS rounds, and, for an announcing device, EXPIRE_ROUNDS of its
# announcement intervals, plus EXPIRE_GRACE_S.
DISCOVERY_INTERVAL_S = 10
LIST_ROUNDS = 2
EXPIRE_ROUNDS = 3
EXPIRE_GRACE_S = 2

# Upper limit on --target addresses, to catch typos like 10.0.0.0/8.
MAX_TARGETS = 65536

# Fields reported as changes ("~" notices).
WATCHED_FIELDS = ("NAME", "model", "type", "MAC", "serial", "firmware", "IPMODE", "STREAM", "PLAYMODE")

LOG_DIR = Path(__file__).parent / "logs"


# ----------------------------------------------------------------------
# Network interfaces
# ----------------------------------------------------------------------


class _Ifaddrs(ctypes.Structure):
    pass


_Ifaddrs._fields_ = [
    ("next", ctypes.POINTER(_Ifaddrs)),
    ("name", ctypes.c_char_p),
    ("flags", ctypes.c_uint),
    ("addr", ctypes.c_void_p),
    ("netmask", ctypes.c_void_p),
    ("broadaddr", ctypes.c_void_p),
    ("data", ctypes.c_void_p),
]

IFF_UP, IFF_LOOPBACK = 0x1, 0x8


def _sockaddr_ipv4(pointer, any_family=False):
    """IPv4 address in a struct sockaddr, or None for other families."""
    raw = ctypes.string_at(pointer, 8)
    if sys.platform.startswith("linux"):
        family, data = raw[0], raw[4:8]  # 2-byte sa_family
    else:
        # BSD/macOS: 1-byte sa_len, 1-byte sa_family. Netmasks may have no
        # family and a shortened sa_len (trailing zero bytes left out).
        family, data = raw[1], raw[4:max(4, min(raw[0], 8))].ljust(4, b"\0")
    return socket.inet_ntoa(data) if any_family or family == socket.AF_INET else None


def local_interfaces():
    """[(name, address, network or None), ...] for every IPv4 interface that
    is up, excluding loopback."""
    if sys.platform == "win32":
        # No getifaddrs; the host name resolves to every adapter's address.
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        addresses = dict.fromkeys(i[4][0] for i in infos)
        return [(None, a, None) for a in addresses if not a.startswith("127.")]

    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    head = ctypes.POINTER(_Ifaddrs)()
    if libc.getifaddrs(ctypes.byref(head)) != 0:
        raise OSError(ctypes.get_errno(), "getifaddrs failed")
    try:
        interfaces, node = [], head
        while node:
            ifa = node.contents
            node = ifa.next
            if not ifa.addr or not ifa.flags & IFF_UP or ifa.flags & IFF_LOOPBACK:
                continue
            address = _sockaddr_ipv4(ifa.addr)
            if address:
                network = None
                if ifa.netmask:
                    netmask = _sockaddr_ipv4(ifa.netmask, any_family=True)
                    network = ipaddress.IPv4Interface(f"{address}/{netmask}").network
                interfaces.append((ifa.name.decode(errors="replace"), address, network))
        return interfaces
    finally:
        libc.freeifaddrs(head)


def describe_interface(name, address, network):
    """e.g. "172.20.10.5 on en0 (172.20.10.0/28)"."""
    text = address + (f" on {name}" if name else "")
    if network is not None and network.prefixlen < 32:
        text += f" ({network})"
    return text


def listen_interfaces():
    """local_interfaces(), or just the default interface if they can't be
    listed; none if there is no network at all."""
    try:
        interfaces = local_interfaces()
    except (OSError, AttributeError, ValueError) as exc:
        logging.warning("Cannot list network interfaces (%s); listening on the default one", exc)
        return [(None, "0.0.0.0", None)]
    if not interfaces:
        logging.info("No network interface to listen on")
    return interfaces


def network_state():
    """What the announcement listener depends on: the local interfaces and
    their addresses. Compared every round to notice interfaces connecting,
    disconnecting or changing address. None if they can't be listed."""
    try:
        return frozenset(local_interfaces())
    except (OSError, AttributeError, ValueError):
        return None


# ----------------------------------------------------------------------
# SVSI status
# ----------------------------------------------------------------------


def parse_status(data):
    """A getStatus reply or discovery announcement as a dict, or None if it
    isn't one (no SVSI_<type>:<serial> field).

    Fields are kept under their own keys (NAME, MAC, IP, SWVER, ...), plus:
      type    the device type from the SVSI_ field ("Encoder" for TXGEN2,
              "Decoder" for RXGEN2, otherwise the type itself)
      serial  the serial number from that field
      model   the model from the serial number's prefix (e.g. N2612S from
              N2612S15601302819), unless the device reports one itself
      firmware  rel (the release version) where the device reports it,
                otherwise SWVER
    """
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    info = {}
    for line in re.split(r"[\r\n]+", text):
        key, sep, value = line.partition(":")
        key = key.strip()
        if not sep or not key or " " in key:
            continue
        value = value.strip()
        if key.startswith("SVSI_") and "tag" not in info:
            info["tag"] = key
            info["serial"] = value
        else:
            info.setdefault(key, value)
    if "tag" not in info:
        return None

    kind = info["tag"][len("SVSI_"):]
    if kind.startswith("TX"):
        info["type"] = "Encoder"
    elif kind.startswith("RX"):
        info["type"] = "Decoder"
    else:
        info["type"] = kind
    reported = info.get("MODEL") or info.get("model")
    match = re.match(r"[A-Za-z]+\d+[A-Za-z]*", info["serial"])
    info["model"] = reported or (match.group(0) if match else "")
    info["firmware"] = info.get("rel") or info.get("SWVER") or ""
    return info


def open_announce_listener(interfaces):
    """A UDP socket on the discovery port, joined to the announcement group on
    every interface. Other listeners (N-Able) receive the announcements too."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        sock.bind(("", ANNOUNCE_PORT))
    except OSError as exc:
        sock.close()
        raise RuntimeError(f"Cannot listen on UDP port {ANNOUNCE_PORT} ({exc})") from exc

    joined = []
    for name, address, network in interfaces:
        membership = struct.pack("4s4s", socket.inet_aton(ANNOUNCE_GROUP), socket.inet_aton(address))
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            joined.append((name, address, network))
            logging.info("Listening for announcements on %s", address)
        except OSError as exc:
            logging.warning("Cannot join %s on %s: %s", ANNOUNCE_GROUP, address, exc)
    if not joined:
        sock.close()
        raise RuntimeError(f"Cannot join multicast group {ANNOUNCE_GROUP} on any network interface")
    return sock, joined


# ----------------------------------------------------------------------
# Discovery
# ----------------------------------------------------------------------


class Discovery:
    """Listens for announcements and sends getStatus to --target addresses
    in rounds, pausing between them, and tracks the devices found.

    Each device keeps the number it was first given, so numbers never shift
    while someone is typing one. on_event(kind, number, info, changes) is
    called with kind "+" (discovered), "~" (changed) or "-" (disconnected).
    on_network() is called after the announcement listener was re-opened
    because the network changed (self.interfaces is then current).

    With local=True, announcements are listened for on every local interface.
    """

    def __init__(self, targets=(), on_event=None, interval_s=DISCOVERY_INTERVAL_S, local=True, on_network=None):
        self.targets = list(dict.fromkeys(targets))  # --target addresses
        self.local = local
        self.interfaces = []           # interfaces listened on, once started
        self.interval_s = interval_s   # pause between the end of one round and the next
        self.on_event = on_event or (lambda *args: None)
        self.on_network = on_network or (lambda: None)
        self.lock = threading.Lock()
        self.devices = {}       # ip -> merged status
        self.seen_time = {}     # ip -> monotonic time last seen
        self.seen_round = {}    # ip -> round last seen in
        self.numbers = {}       # ip -> number (kept when a device goes away)
        self.announcing = {}    # ip -> True if its announcements carry its status, False if not
        self.rounds = 0         # rounds completed (sent and paused after)
        self._status_sock = None  # sends getStatus and receives the replies
        self._sock = None       # the announcement listener, if open
        self._sock_lock = threading.Lock()
        self._network = None    # network_state() when last bound
        self._stop = threading.Event()

    def start(self):
        # Bound to any address on a port of its own: replies come back to it
        # whichever interface reached the device, before and after network
        # changes.
        self._status_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._status_sock.bind(("", 0))
        threading.Thread(target=self._receive_status, daemon=True).start()
        if self.local:
            self._network = network_state()
            try:
                self._bind(initial=True)
            except RuntimeError:
                self._status_sock.close()
                raise
        threading.Thread(target=self._poll, daemon=True).start()

    def _bind(self, initial=False):
        """Open the announcement listener for the network as it is now,
        replacing any open one (the new one joins the group before the old one
        closes, so no announcement is missed). Re-run when the network changes.

        A listener that can't be opened stops start() (initial=True); later it
        is logged, and tried again when the network next changes. With no
        network at all there is nothing to listen on until one connects.
        """
        interfaces = listen_interfaces()
        sock, joined = None, []
        if interfaces:
            try:
                sock, joined = open_announce_listener(interfaces)
            except RuntimeError as exc:
                if initial:
                    raise
                logging.warning("%s", exc)
        with self._sock_lock:
            old, self._sock = self._sock, sock
            if sock is not None:
                if self._stop.is_set():
                    sock.close()
                else:
                    threading.Thread(target=self._receive, args=(sock,), daemon=True).start()
        if old is not None:
            old.close()
        self.interfaces = joined

    def stop(self):
        self._stop.set()
        if self._status_sock is not None:
            self._status_sock.close()
        with self._sock_lock:
            if self._sock is not None:
                self._sock.close()

    def snapshot(self):
        """[(number, info), ...] of current devices, in number order."""
        with self.lock:
            rows = [(self.numbers[ip], dict(info)) for ip, info in self.devices.items()]
        return sorted(rows, key=lambda row: row[0])

    def find_mac(self, mac):
        for _, info in self.snapshot():
            if (info.get("MAC") or "").upper() == mac.upper():
                return info
        return None

    def _receive(self, sock):
        while not self._stop.is_set():
            try:
                data, (addr, _) = sock.recvfrom(65535)
            except OSError:
                return  # socket closed: by stop(), or replaced by _bind()
            info = parse_status(data)
            logging.debug("Announcement <- %s: %r", addr, data)
            if info is not None and info.get("NAME") is not None:
                with self.lock:
                    self.announcing[addr] = True
                self._update(addr, info)
            else:
                # Not a full status: note the device, and getStatus it each
                # round (and now, to show it without waiting).
                with self.lock:
                    first = addr not in self.announcing
                    self.announcing.setdefault(addr, False)
                if first:
                    logging.info("Announcement from %s without status: asking it with getStatus", addr)
                    self._send_status(addr)
                elif addr in self.devices:
                    self._update(addr, {})

    def _receive_status(self):
        while not self._stop.is_set():
            try:
                data, (addr, _) = self._status_sock.recvfrom(65535)
            except OSError:
                return  # socket closed by stop()
            info = parse_status(data)
            if info is None:
                logging.debug("getStatus %s: not an N-Series reply: %r", addr, data[:80])
            else:
                self._update(addr, info)

    def _send_status(self, ip):
        try:
            self._status_sock.sendto(STATUS_REQUEST, (ip, STATUS_PORT))
        except OSError as exc:
            # Common for unused addresses in a range ("host is down").
            logging.debug("getStatus to %s failed: %s", ip, exc)

    def _poll(self):
        while not self._stop.is_set():
            if self.local:
                network = network_state()
                if network != self._network:
                    self._network = network
                    logging.info("Network changed: re-opening the announcement listener")
                    self._bind()
                    self.on_network()
            # Devices whose announcements carry their status aren't asked:
            # they are seen with every announcement.
            with self.lock:
                extra = [ip for ip, full in self.announcing.items() if not full]
                skip = {ip for ip, full in self.announcing.items() if full}
            for sent, ip in enumerate(ip for ip in dict.fromkeys(self.targets + extra) if ip not in skip):
                if self._stop.is_set():
                    return
                if sent and sent % SEND_BURST == 0:
                    time.sleep(SEND_PAUSE_S)
                self._send_status(ip)
            # Pause after the whole round has been sent; replies arrive meanwhile.
            self._stop.wait(self.interval_s)
            if self._stop.is_set():
                return
            self.rounds += 1
            self._expire()

    def _update(self, ip, info):
        # A field that was missing or empty and is now filled in counts as a
        # change, as does a changed value; a reply that leaves a field out
        # changes nothing. Nothing is reported once stopped: replies still
        # arriving when the user quits are dropped quietly.
        with self.lock:
            if self._stop.is_set():
                return
            self.seen_time[ip] = time.monotonic()
            self.seen_round[ip] = self.rounds
            new = ip not in self.devices
            old = self.devices.setdefault(ip, {"ip": ip})
            changes = {
                k: (old.get(k), info[k])
                for k in WATCHED_FIELDS
                if k in info and (old.get(k) or "") != (info[k] or "")
            }
            old.update(info)
            old["ip"] = ip
            number = self.numbers.setdefault(ip, len(self.numbers) + 1)
            if new:
                event = ("+", number, dict(old), None)
            elif changes:
                event = ("~", number, dict(old), changes)
            else:
                event = None

        if event:
            # The log file keeps the full row, timestamped by the logger.
            logging.info("Discovery %s%s", format_line(*event[:3]), f"  changes: {event[3]}" if event[3] else "")
            self.on_event(*event)

    def _expire(self):
        now = time.monotonic()
        gone = []
        with self.lock:
            if self._stop.is_set():
                return
            for ip, info in list(self.devices.items()):
                if ip in self.announcing:
                    try:
                        announce_s = float(info.get("discoveryIntervalSec") or ANNOUNCE_INTERVAL_S)
                    except ValueError:
                        announce_s = ANNOUNCE_INTERVAL_S
                else:
                    announce_s = 0
                missed_time = now - self.seen_time[ip] > EXPIRE_ROUNDS * announce_s + EXPIRE_GRACE_S
                missed_rounds = self.rounds - self.seen_round[ip] >= EXPIRE_ROUNDS
                if missed_time and missed_rounds:
                    del self.devices[ip], self.seen_time[ip], self.seen_round[ip]
                    self.announcing.pop(ip, None)  # polled again only if it announces again
                    gone.append((self.numbers[ip], info))

        for number, info in gone:
            logging.info("Discovery %s", format_line("-", number, info))
            self.on_event("-", number, info, None)


# ----------------------------------------------------------------------
# Console output
# ----------------------------------------------------------------------


class Console:
    """Prints discovery log lines on their own line, even while input is pending.

    With readline (macOS/Linux) the line being typed is restored underneath;
    without it (Windows) the log line simply starts on a new line.
    Lines are held back until set_quiet(False), so devices discovered while
    the header is being printed come after it.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.prompt = None  # set while input() is pending
        self.quiet = True
        self.held = []
        self.closed = False  # set on quit: nothing more is printed

    def notice(self, line):
        with self.lock:
            if self.closed:
                return
            if self.quiet:
                self.held.append(line)
            elif self.prompt is None or not (sys.stdin.isatty() and sys.stdout.isatty()):
                print(line, flush=True)
            else:
                typed = readline.get_line_buffer() if readline is not None else ""
                sys.stdout.write(f"\r{line}\n{self.prompt}{typed}")
                sys.stdout.flush()

    def input(self, prompt=""):
        with self.lock:
            self.prompt = prompt
        try:
            return input(prompt)
        finally:
            with self.lock:
                self.prompt = None

    def set_quiet(self, quiet):
        with self.lock:
            self.quiet = quiet
            if not quiet:
                for line in self.held:
                    print(line)
                self.held.clear()


# The device columns, in their default order: the name --columns takes, then
# the heading, the width and the info field shown. A longer value isn't cut:
# it pushes the rest of its line along (N-Series names can be up to 255
# characters).
COLUMNS = {
    "ip": ("IP Address", 15, "ip"),
    "name": ("Name", 31, "NAME"),
    "model": ("Model", 10, "model"),
    "type": ("Type", 8, "type"),
    "mac": ("MAC Address", 17, "MAC"),
    "serial": ("Serial Number", 18, "serial"),
    "firmware": ("Firmware", 12, "firmware"),
    "ipmode": ("IP Mode", 8, "IPMODE"),
    "stream": ("Stream", 6, "STREAM"),
    "playmode": ("Play Mode", 9, "PLAYMODE"),
}
# On screen Type and IP Mode are left out unless --columns asks for them, to
# save width; the log file has every column.
SCREEN_COLUMNS = tuple(c for c in COLUMNS if c not in ("type", "ipmode"))


def _row(mark, number, values, columns):
    cells = [f"{mark} {number:>3} "]
    cells += [f"{value:<{COLUMNS[c][1]}}" for c, value in zip(columns, values)]
    return " ".join(cells).rstrip()


def format_header(columns=tuple(COLUMNS)):
    """The heading line for format_line()'s columns."""
    return _row(" ", "#", [COLUMNS[c][0] for c in columns], columns)


# The heading of the log file's lines (every column). With --timestamps,
# TIME_HEADER goes in front (see format_event).
LOG_HEADER = format_header()


def format_line(mark, number, d, columns=tuple(COLUMNS)):
    """One output line: + (discovered) / ~ (changed) / - (disconnected), then the
    device's columns (all by default; see COLUMNS). Missing or empty fields
    show as "-". Firmware is rel, else SWVER, IP Mode is IPMODE (DHCP, Static
    or Auto IP), Stream is STREAM (the stream an encoder sends, or a decoder
    receives), Play Mode is PLAYMODE (e.g. live or local).
    """
    values = [d.get(COLUMNS[c][2]) or "-" for c in columns]
    return _row(mark, number, values, columns)


def fit(line, wrap=False):
    """line cut at the terminal's width, so it doesn't wrap, ending in "…"
    where it was cut. Unchanged with wrap, or when output isn't a terminal."""
    if wrap or not sys.stdout.isatty():
        return line
    width = shutil.get_terminal_size().columns - 1  # a full line wraps on some consoles
    return line if len(line) <= width else line[:width - 1] + "…"


# --timestamps: live event lines start with the date and time, in the log
# file's format; the header and listed rows get a matching column.
TIME_WIDTH = len("2026-12-11 23:10:32,123")
TIME_HEADER = f"{'Time':<{TIME_WIDTH}} "
TIME_BLANK = " " * len(TIME_HEADER)


def timestamp():
    """The current time as the log file shows it."""
    now = datetime.now()
    return f"{now:%Y-%m-%d %H:%M:%S},{now.microsecond // 1000:03d}"


def format_event(kind, number, info, changes, timestamps=False, columns=tuple(COLUMNS)):
    line = format_line(kind, number, info, columns)
    return f"{timestamp()} {line}" if timestamps else line


def print_list(rows, timestamps=False, columns=SCREEN_COLUMNS, wrap=False):
    """Current devices, without a +/- mark."""
    time_header, time_blank = (TIME_HEADER, TIME_BLANK) if timestamps else ("", "")
    print("\n" + fit(time_header + format_header(columns), wrap))
    for number, d in rows:
        print(fit(time_blank + format_line(" ", number, d, columns), wrap))


# ----------------------------------------------------------------------
# Entry points
# ----------------------------------------------------------------------


def expand_addresses(spec):
    """Expand one --target value into IPv4 addresses.

    Accepts comma-separated entries of:
      172.16.2.12                  single address
      172.16.3.1-254               last-octet range
      172.16.3.1-172.16.4.254      full range
      172.16.3.0/24                subnet (host addresses only)
    """
    addresses = []
    for entry in filter(None, (e.strip() for e in spec.split(","))):
        try:
            if "/" in entry:
                addresses += [str(ip) for ip in ipaddress.IPv4Network(entry, strict=False).hosts()]
            elif "-" in entry:
                start_text, end_text = entry.split("-", 1)
                start = ipaddress.IPv4Address(start_text)
                if "." not in end_text:  # last-octet range, e.g. 172.16.3.1-254
                    end_text = start_text.rsplit(".", 1)[0] + "." + end_text
                end = ipaddress.IPv4Address(end_text)
                if end < start:
                    raise ValueError("range end is before its start")
                addresses += [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
            else:
                addresses.append(str(ipaddress.IPv4Address(entry)))
        except ValueError as exc:
            raise ValueError(f"Invalid --target {entry!r}: {exc}") from None
    return addresses


def scope_lines(discovery, target_specs=()):
    """What is being discovered: local interfaces, --target addresses, interval."""
    if discovery.local:
        local = ", ".join(describe_interface(*i) for i in discovery.interfaces) or "no network connection"
        local = f"announcements to {ANNOUNCE_GROUP}:{ANNOUNCE_PORT} on {local}"
    else:
        local = "off (--no-local)"
    lines = ["Discovering AMX SVSI by HARMAN devices...", f"  Local:     {local}"]
    if target_specs:
        count = len(discovery.targets)
        lines.append(
            f"  Targets:   {', '.join(target_specs)} ({count:,} address{'es' if count != 1 else ''}, "
            f"getStatus on UDP {STATUS_PORT})"
        )
    lines.append(f"  Interval:  {discovery.interval_s:g}s between rounds")
    return lines


def interactive(targets=(), interval_s=DISCOVERY_INTERVAL_S, target_specs=(), local=True, timestamps=False,
                columns=SCREEN_COLUMNS, wrap=False):
    """Discover in the background, logging devices as they are discovered (+),
    change (~) or are disconnected (-). Enter lists the devices currently
    responding. With timestamps, each event line starts with the time.
    columns are the device columns shown; long lines are cut at the window
    edge unless wrap. Returns on Ctrl+C; returns 1 at once if discovery can't start.
    """
    console = Console()

    def network_changed():
        line = "Network changed: " + scope_lines(discovery)[1].strip()
        console.notice(f"{timestamp()} {line}" if timestamps else line)

    discovery = Discovery(
        targets,
        on_event=lambda *event: console.notice(fit(format_event(*event, timestamps, columns), wrap)),
        interval_s=interval_s,
        local=local,
        on_network=network_changed,
    )

    try:
        discovery.start()
    except (OSError, RuntimeError) as exc:
        logging.exception("Discovery failed to start")
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1

    try:
        with console.lock:
            print("\n".join(scope_lines(discovery, target_specs)))
            print("Enter to list devices, Ctrl+C to quit")
            print_list([], timestamps, columns, wrap)
            sys.stdout.flush()
        console.set_quiet(False)  # prints anything discovered meanwhile

        while True:
            console.input()
            with console.lock:
                print_list(discovery.snapshot(), timestamps, columns, wrap)

    except (KeyboardInterrupt, EOFError):
        # Stop first, so no device line can follow "Quit.".
        discovery.stop()
        with console.lock:
            console.closed = True
        logging.info("Discovery quit by user")
        print("\nQuit.")
    finally:
        discovery.stop()


def discover_once(targets=(), interval_s=DISCOVERY_INTERVAL_S, local=True, on_start=None, until=None):
    """Discover for LIST_ROUNDS rounds, or until until(discovery) is true, and
    return the devices found: [(number, info), ...]. on_start(discovery) is
    called once discovery has started."""
    discovery = Discovery(targets, interval_s=interval_s, local=local)
    discovery.start()
    try:
        if on_start:
            on_start(discovery)
        while discovery.rounds < LIST_ROUNDS and not (until and until(discovery)):
            time.sleep(0.1)
        return discovery.snapshot()
    finally:
        discovery.stop()


def list_once(targets=(), interval_s=DISCOVERY_INTERVAL_S, target_specs=(), local=True, columns=SCREEN_COLUMNS,
              wrap=False):
    """--list: print what is being discovered, then the devices found. Returns them."""
    rows = discover_once(
        targets, interval_s, local,
        on_start=lambda discovery: print("\n".join(scope_lines(discovery, target_specs)), flush=True),
    )
    print_list(rows, columns=columns, wrap=wrap)
    return rows


class LogFileHandler(logging.FileHandler):
    """A log file that survives its volume becoming unavailable (e.g. a network
    or removable drive): records that can't be written are dropped without
    an error, the file is reopened with the next record, and a warning then
    says from when records are missing. Closing it at exit never raises."""

    def __init__(self, path):
        super().__init__(path, encoding="utf-8", delay=True)
        self.unavailable = None  # when writing first failed, until it works again

    def emit(self, record):
        try:
            super().emit(record)  # write errors go to handleError; opening errors raise
        except Exception:
            self.handleError(record)
            return
        if self.unavailable is not None and self.stream is not None:
            since, self.unavailable = self.unavailable, None
            self.emit(logging.makeLogRecord({
                "levelno": logging.WARNING, "levelname": "WARNING",
                "msg": f"Log file was unavailable from {since:%Y-%m-%d %H:%M:%S}: records until now are missing",
            }))

    def handleError(self, record):
        if self.unavailable is None:
            self.unavailable = datetime.now()
        stream, self.stream = self.stream, None  # reopened by the next record
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass

    def close(self):
        try:
            super().close()
        except (OSError, KeyboardInterrupt):  # unavailable, or Ctrl+C while a write hangs
            pass


def setup_logging(name="svsidiscover", log_dir=LOG_DIR):
    """Log to a new file in log_dir (default logs/ next to this script). Returns its path."""
    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{name}-{datetime.now():%Y%m%d-%H%M%S}.log"
    handler = LogFileHandler(log_file)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    return log_file


# ----------------------------------------------------------------------
# --install / --uninstall: run the tool by name from any terminal
# ----------------------------------------------------------------------


def bin_dir():
    """Where --install puts the command: $XDG_BIN_HOME if set, else
    ~/.local/bin (%USERPROFILE%\\.local\\bin on Windows), as pipx and uv do."""
    return Path(os.environ.get("XDG_BIN_HOME") or Path.home() / ".local" / "bin")


def _on_path(folder):
    def norm(path):
        return os.path.normcase(os.path.normpath(os.path.expandvars(os.path.expanduser(path))))
    return norm(str(folder)) in {norm(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p}


def _command_file(script, folder):
    """The command --install makes, and whether a file there is one it made:
    a .cmd file on Windows, a link to the script elsewhere."""
    if sys.platform == "win32":
        command = folder / f"{script.stem}.cmd"
        ours = command.is_file() and command.read_text(errors="replace").startswith(f"@rem {script.name} --install")
    else:
        command = folder / script.stem
        ours = command.is_symlink() and Path(os.readlink(command)).name == script.name
    return command, ours


def _add_to_user_path(folder):
    """Windows: add folder to the user's PATH (HKCU\\Environment), for
    terminals opened from now on."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0,
                        winreg.KEY_READ | winreg.KEY_WRITE) as key:
        try:
            value, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            value, kind = "", winreg.REG_EXPAND_SZ
        entries = [e for e in value.split(";") if e]
        winreg.SetValueEx(key, "Path", 0, kind, ";".join(entries + [str(folder)]))
    # Tell Explorer, so terminals it starts get the new PATH.
    result = ctypes.c_ulong()
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result))


def install():
    """--install: make the tool a command, run by its name (and completed by
    Tab) in any terminal. The command runs this script where it is now: after
    moving it, run --install again."""
    script = Path(__file__).resolve()
    folder = bin_dir()
    command, ours = _command_file(script, folder)
    if (command.exists() or command.is_symlink()) and not ours:
        print(f"{command} already exists and wasn't made by --install: left as it is")
        return 1
    folder.mkdir(parents=True, exist_ok=True)
    if command.is_symlink() or command.exists():
        command.unlink()
    if sys.platform == "win32":
        # The py launcher runs the newest Python 3; without it, the Python
        # running this. (Ctrl+C in a .cmd command asks "Terminate batch job
        # (Y/N)?" once the tool has quit: either answer is fine.)
        python = "py -3" if shutil.which("py") else f'"{sys.executable}"'
        command.write_text(f'@rem {script.name} --install\r\n@{python} "{script}" %*\r\n', encoding="oem")
    else:
        script.chmod(script.stat().st_mode | 0o111)  # e.g. lost when downloaded as a zip
        command.symlink_to(script)
    print(f"Installed {script.stem}: {command} runs {script}")

    if _on_path(folder):
        print(f"Open a new terminal and type {script.stem}.")
    elif sys.platform == "win32":
        _add_to_user_path(folder)
        print(f"Added {folder} to your PATH. Open a new terminal and type {script.stem}.")
    else:
        startup = {"zsh": "~/.zshrc", "bash": "~/.bash_profile" if sys.platform == "darwin" else "~/.bashrc"}
        shell = Path(os.environ.get("SHELL", "")).name
        shown = str(folder).replace(str(Path.home()), "$HOME", 1)
        print(f"{folder} is not on your PATH yet. Add it, then open a new terminal and type {script.stem}:")
        print(f"  echo 'export PATH=\"{shown}:$PATH\"' >> {startup.get(shell, '<your shell startup file>')}")
    return 0


def uninstall():
    """--uninstall: remove the command --install made. PATH is left as it is."""
    script = Path(__file__).resolve()
    command, ours = _command_file(script, bin_dir())
    if not ours:
        print(f"{command}: no command made by --install")
        return 1
    command.unlink()
    print(f"Removed {command}")
    return 0


def tool_version():
    """(version, commit): the date of the last commit to this script as
    YYYY.M.D, moving with every change without being kept up by hand, and
    that commit's short hash. Outside a git checkout: the script's
    modification date, and no hash. git is only run in a checkout, as on
    macOS without the developer tools it asks to install them."""
    script = Path(__file__).resolve()
    day, commit = None, ""
    if (script.parent / ".git").exists():
        try:
            out = subprocess.run(
                ["git", "-C", str(script.parent), "log", "-1", "--format=%cs %h", "--", script.name],
                capture_output=True, text=True, timeout=5,
            ).stdout.split()
            if len(out) == 2:
                day, commit = datetime.strptime(out[0], "%Y-%m-%d"), out[1]
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    if day is None:
        day = datetime.fromtimestamp(script.stat().st_mtime)
    return f"{day.year}.{day.month}.{day.day}", commit


def main():
    p = argparse.ArgumentParser(description="AMX SVSI N-Series discovery tool")
    p.add_argument(
        "--list", action="store_true",
        help=f"discover for {LIST_ROUNDS} rounds (about {LIST_ROUNDS * DISCOVERY_INTERVAL_S} s by default), "
             "list the N-Series devices found, then exit",
    )
    p.add_argument(
        "--target",
        action="append",
        default=[],
        metavar="ADDRS",
        help=f"addresses to ask for their status with getStatus on UDP {STATUS_PORT}, besides listening for "
             "announcements on the local networks: an IP (172.16.2.12), a range "
             "(172.16.3.1-254 or 172.16.3.1-172.16.4.254) or a subnet (172.16.3.0/24). "
             "Comma-separated and/or repeatable.",
    )
    p.add_argument(
        "--no-local",
        action="store_true",
        help="don't listen for announcements on the local networks; only poll the --target addresses",
    )
    p.add_argument(
        "--interval",
        type=float,
        default=DISCOVERY_INTERVAL_S,
        metavar="SECONDS",
        help=f"pause in seconds after each round of getStatus requests (default {DISCOVERY_INTERVAL_S}); "
             f"devices are reported disconnected after {EXPIRE_ROUNDS} rounds without a reply",
    )
    p.add_argument(
        "--timestamps",
        action="store_true",
        help="start each live event line (+, ~, -) with the date and time, as in the log file",
    )
    p.add_argument(
        "--columns",
        default=",".join(SCREEN_COLUMNS),
        metavar="LIST",
        help=f"the device columns to show, comma-separated, in that order: any of {', '.join(COLUMNS)} "
             f"(default: all but type and ipmode). The log file always has every column.",
    )
    p.add_argument(
        "--wrap",
        action="store_true",
        help="let lines wider than the window wrap, instead of cutting them at its edge",
    )
    p.add_argument(
        "--log",
        nargs="?",
        const=Path(__file__).resolve().parent / "logs",  # the script's own folder, also when run through a link
        metavar="DIR",
        help="also write a log file, with every event and what discovery did, in DIR "
             "(default: logs/ next to svsidiscover.py); without --log nothing is written",
    )
    p.add_argument(
        "--install",
        action="store_true",
        help=f"make svsidiscover a command you can run by name from any terminal: adds it to {bin_dir()}, "
             "then exits",
    )
    p.add_argument("--uninstall", action="store_true", help="remove the command --install made, then exit")
    version, commit = tool_version()
    p.add_argument("--version", action="version",
                   version=f"%(prog)s {version}" + (f" (commit {commit})" if commit else ""))
    args = p.parse_args()

    if args.install:
        return install()
    if args.uninstall:
        return uninstall()

    if args.list and args.timestamps:
        p.error("--timestamps applies to live output, not --list")
    if args.interval < 1:
        p.error("--interval must be at least 1 second")
    columns = tuple(filter(None, (c.strip().lower() for c in args.columns.split(","))))
    unknown = [c for c in columns if c not in COLUMNS]
    if unknown or not columns:
        p.error(f"--columns: unknown {', '.join(unknown) or 'empty list'}; choose from {', '.join(COLUMNS)}")

    try:
        targets = list(dict.fromkeys(a for spec in args.target for a in expand_addresses(spec)))
    except ValueError as exc:
        p.error(str(exc))
    if len(targets) > MAX_TARGETS:
        p.error(f"--target expands to {len(targets):,} addresses (limit {MAX_TARGETS:,})")
    if args.no_local and not targets:
        p.error("--no-local needs --target")

    local = not args.no_local
    if args.log:
        log_file = setup_logging(log_dir=args.log)
    else:
        log_file = None
        logging.getLogger().addHandler(logging.NullHandler())  # nothing logged, not even to the screen
    logging.info(
        "Discovery: %s%d target addresses, interval %gs",
        "announcements + " if local else "", len(targets), args.interval,
    )

    if args.list:
        list_once(targets, args.interval, args.target, local, columns=columns, wrap=args.wrap)
    else:
        status = interactive(targets, interval_s=args.interval, target_specs=args.target, local=local,
                             timestamps=args.timestamps, columns=columns, wrap=args.wrap)
        if status:
            return status  # failed to start
    if log_file:
        print(f"Log: {log_file}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nQuit.")
        sys.exit(0)
    except Exception as exc:
        logging.exception("Failed")
        print(f"\nERROR: {exc}", file=sys.stderr)
        sys.exit(1)
