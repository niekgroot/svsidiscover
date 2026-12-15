#!/usr/bin/env python3
"""
svsidiscover: AMX SVSI N-Series discovery tool.

Discovers AMX SVSI N-Series devices (encoders, decoders) continuously in the
background and logs them as they are discovered (+), change (~) or are
disconnected (-, no longer seen). Press Enter to list the devices currently
responding. With --timestamps, each live event line starts with the date and
time, as in the log file. Every event is also written, with a timestamp, to a
log file under logs/.

Can also be imported as a module (Discovery, list_once).

Two sources, both read-only:

  Announcements (local networks): N-Series devices send discovery packets to
            their discoveryIP:discoveryPort, 239.254.12.16:50019 by default,
            every discoveryIntervalSec (10 s by default), as long as
            enableDiscoveryPackets is on. This is how N-Able finds them. The
            tool joins that multicast group on every interface and listens.
            Nothing is sent.

  getStatus (--target addresses): the N-Series Direct Control API on
            TCP 50002:
              getStatus\\r
            The reply is key:value fields separated by \\r, the first being
            the device type and serial number:
              SVSI_TXGEN2:N2612S15601302819\\rNAME:...\\rMAC:...\\rIP:...\\r...
            (SVSI_TXGEN2 for an encoder, SVSI_RXGEN2 for a decoder.)

Port 50002 accepts one connection at a time and refuses others until it is
closed, so a control system that keeps a connection open blocks getStatus.
To keep out of its way, getStatus is only used for --target addresses and
for announcing devices whose announcement doesn't carry their status; each
connection is closed as soon as the reply has arrived. A known device that
refuses the connection is shown as "port busy", and reported disconnected if
it keeps refusing for EXPIRE_ROUNDS rounds.

Usage:
  python3 svsidiscover.py                 # discover continuously
  python3 svsidiscover.py --list          # discover and list once, then exit
  python3 svsidiscover.py --target 172.16.3.1-254,172.16.2.12   # also other subnets/units
  python3 svsidiscover.py --target 172.16.3.0/24 --interval 30  # larger systems
  python3 svsidiscover.py --target 172.16.3.0/24 --no-local     # remote site only
"""

import argparse
import ctypes
import ctypes.util
import ipaddress
import logging
import re
import socket
import struct
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

try:
    import readline  # macOS/Linux: lets log lines restore the input being typed
except ImportError:
    readline = None

# Direct Control API.
API_PORT = 50002
STATUS_REQUEST = b"getStatus\r"
CONNECT_TIMEOUT_S = 2   # per --target address; unused addresses in a range time out
REPLY_TIMEOUT_S = 3     # for the first bytes of the reply
REPLY_IDLE_S = 0.3      # the reply has no end marker: done once the device goes quiet
POLL_WORKERS = 64       # getStatus connections in parallel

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
WATCHED_FIELDS = ("NAME", "model", "type", "MAC", "serial", "firmware", "IPMODE", "STREAM", "busy")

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


def get_status(ip):
    """getStatus over TCP 50002: the parsed reply, or None if the device
    answered with something that isn't one. Raises OSError if it can't be
    reached, ConnectionRefusedError if the port refused (busy, or not an
    N-Series device)."""
    with socket.create_connection((ip, API_PORT), timeout=CONNECT_TIMEOUT_S) as sock:
        sock.sendall(STATUS_REQUEST)
        sock.settimeout(REPLY_TIMEOUT_S)
        chunks = []
        while True:
            try:
                chunk = sock.recv(65535)
            except socket.timeout:
                if chunks:
                    break  # quiet: the reply is complete
                raise
            if not chunk:
                break
            chunks.append(chunk)
            sock.settimeout(REPLY_IDLE_S)
    if not chunks:
        raise ConnectionError("connection closed without a reply")
    return parse_status(b"".join(chunks))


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
    """Listens for announcements and polls --target addresses with getStatus
    in rounds, pausing between them, and tracks the devices found.

    Each device keeps the number it was first given, so numbers never shift
    while someone is typing one. on_event(kind, number, info, changes) is
    called with kind "+" (discovered), "~" (changed) or "-" (disconnected).

    With local=True, announcements are listened for on every local interface.
    """

    def __init__(self, targets=(), on_event=None, interval_s=DISCOVERY_INTERVAL_S, local=True):
        self.targets = list(dict.fromkeys(targets))  # --target addresses
        self.local = local
        self.interfaces = []           # interfaces listened on, once started
        self.interval_s = interval_s   # pause between the end of one round and the next
        self.on_event = on_event or (lambda *args: None)
        self.lock = threading.Lock()
        self.devices = {}       # ip -> merged status
        self.seen_time = {}     # ip -> monotonic time last seen
        self.seen_round = {}    # ip -> round last seen in
        self.numbers = {}       # ip -> number (kept when a device goes away)
        self.announcing = {}    # ip -> True if its announcements carry its status, False if not
        self.rounds = 0         # rounds completed (polled and paused after)
        self._sock = None
        self._stop = threading.Event()

    def start(self):
        if self.local:
            try:
                interfaces = local_interfaces()
            except (OSError, AttributeError, ValueError) as exc:
                logging.warning("Cannot list network interfaces (%s); listening on the default one", exc)
                interfaces = []
            if not interfaces:
                interfaces = [(None, "0.0.0.0", None)]
            self._sock, self.interfaces = open_announce_listener(interfaces)
            threading.Thread(target=self._receive, daemon=True).start()
        threading.Thread(target=self._poll, daemon=True).start()

    def stop(self):
        self._stop.set()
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

    def _receive(self):
        while not self._stop.is_set():
            try:
                data, (addr, _) = self._sock.recvfrom(65535)
            except OSError:
                return  # socket closed by stop()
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
                    logging.info("Announcement from %s without status: polling it with getStatus", addr)
                    threading.Thread(target=self._poll_one, args=(addr,), daemon=True).start()
                elif addr in self.devices:
                    self._update(addr, {})

    def _poll(self):
        while not self._stop.is_set():
            # Devices whose announcements carry their status aren't polled,
            # to leave port 50002 free for control systems.
            with self.lock:
                extra = [ip for ip, full in self.announcing.items() if not full]
                skip = {ip for ip, full in self.announcing.items() if full}
            addresses = [ip for ip in dict.fromkeys(self.targets + extra) if ip not in skip]
            self._poll_round(addresses)
            self._stop.wait(self.interval_s)
            if self._stop.is_set():
                return
            self.rounds += 1
            self._expire()

    def _poll_round(self, addresses):
        """getStatus every address, POLL_WORKERS at a time, and wait for all.
        The workers are daemon threads (not a ThreadPoolExecutor, whose threads
        Python waits for at exit), so quitting doesn't wait for connections
        still timing out."""
        pending = iter(addresses)
        pending_lock = threading.Lock()

        def work():
            while not self._stop.is_set():
                with pending_lock:
                    ip = next(pending, None)
                if ip is None:
                    return
                self._poll_one(ip)

        workers = [threading.Thread(target=work, daemon=True) for _ in range(min(POLL_WORKERS, len(addresses)))]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()

    def _poll_one(self, ip):
        if self._stop.is_set():
            return
        try:
            info = get_status(ip)
        except ConnectionRefusedError:
            # A known device refusing has its port taken by another
            # connection (or has stopped serving it): shown as busy, but not
            # counted as seen, so it is reported disconnected if this lasts.
            # For an unknown address this means nothing.
            with self.lock:
                known = ip in self.devices
            if known:
                self._update(ip, {"busy": True}, seen=False)
            return
        except (OSError, ValueError) as exc:
            logging.debug("getStatus %s failed: %s", ip, exc)
            return
        if info is None:
            logging.debug("getStatus %s: not an N-Series reply", ip)
            return
        info["busy"] = False
        self._update(ip, info)

    def _update(self, ip, info, seen=True):
        # A field that was missing or empty and is now filled in counts as a
        # change, as does a changed value; a reply that leaves a field out
        # changes nothing. Nothing is reported once stopped: polls still in
        # flight when the user quits finish quietly.
        with self.lock:
            if self._stop.is_set():
                return
            if seen:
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


# Same layout as format_line(): mark, number, then the device columns. Name
# is cut at 31 characters (N-Series names can be up to 255). The last column
# (notes, see format_line) has no heading.
LOG_HEADER = (
    f"{' '} {'#':>3}  {'IP Address':<15} "
    f"{'Name':<31} {'Model':<10} {'Type':<8} {'MAC Address':<17} {'Serial Number':<18} "
    f"{'Firmware':<12} {'IP Mode':<8} Stream"
)


def format_line(mark, number, d):
    """One output line: + (discovered) / ~ (changed) / - (disconnected), then the
    device. Missing or empty fields show as "-". Firmware is rel, else SWVER, IP Mode is
    IPMODE (DHCP, Static or Auto IP), Stream is STREAM (the stream an encoder
    sends, or a decoder receives). The last column holds notes: "port busy"
    when the device refused getStatus because port 50002 was in use.
    """
    def field(key):
        return d.get(key) or "-"

    notes = "port busy" if d.get("busy") else ""
    return (
        f"{mark} {number:>3}  {field('ip'):<15} "
        f"{field('NAME'):<31.31} {field('model'):<10.10} {field('type'):<8.8} "
        f"{field('MAC'):<17} {field('serial'):<18.18} {field('firmware'):<12.12} "
        f"{field('IPMODE'):<8.8} {field('STREAM'):<6} {notes}"
    ).rstrip()


# --timestamps: live event lines start with the date and time, in the log
# file's format; the header and listed rows get a matching column.
TIME_WIDTH = len("2026-12-11 23:10:32,123")
TIME_HEADER = f"{'Time':<{TIME_WIDTH}} "
TIME_BLANK = " " * len(TIME_HEADER)


def timestamp():
    """The current time as the log file shows it."""
    now = datetime.now()
    return f"{now:%Y-%m-%d %H:%M:%S},{now.microsecond // 1000:03d}"


def format_event(kind, number, info, changes, timestamps=False):
    line = format_line(kind, number, info)
    return f"{timestamp()} {line}" if timestamps else line


def print_list(rows, timestamps=False):
    """Current devices, without a +/- mark."""
    print(f"\n{TIME_HEADER if timestamps else ''}{LOG_HEADER}")
    for number, d in rows:
        print(f"{TIME_BLANK if timestamps else ''}{format_line(' ', number, d)}")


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
        local = ", ".join(describe_interface(*i) for i in discovery.interfaces)
        local = f"announcements to {ANNOUNCE_GROUP}:{ANNOUNCE_PORT} on {local}"
    else:
        local = "off (--no-local)"
    lines = ["Discovering AMX SVSI by HARMAN devices...", f"  Local:     {local}"]
    if target_specs:
        count = len(discovery.targets)
        lines.append(
            f"  Targets:   {', '.join(target_specs)} ({count:,} address{'es' if count != 1 else ''}, "
            f"getStatus on TCP {API_PORT})"
        )
    lines.append(f"  Interval:  {discovery.interval_s:g}s between rounds")
    return lines


def interactive(targets=(), interval_s=DISCOVERY_INTERVAL_S, target_specs=(), local=True, timestamps=False):
    """Discover in the background, logging devices as they are discovered (+),
    change (~) or are disconnected (-). Enter lists the devices currently
    responding. Returns on Ctrl+C.
    """
    console = Console()
    discovery = Discovery(
        targets,
        on_event=lambda *event: console.notice(format_event(*event, timestamps=timestamps)),
        interval_s=interval_s,
        local=local,
    )

    try:
        discovery.start()
    except (OSError, RuntimeError) as exc:
        logging.exception("Discovery failed to start")
        print(f"\nERROR: {exc}")
        return

    try:
        with console.lock:
            print("\n".join(scope_lines(discovery, target_specs)))
            print("Enter to list devices, Ctrl+C to quit")
            print_list([], timestamps)
            sys.stdout.flush()
        console.set_quiet(False)  # prints anything discovered meanwhile

        while True:
            console.input()
            with console.lock:
                print_list(discovery.snapshot(), timestamps)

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


def list_once(targets=(), interval_s=DISCOVERY_INTERVAL_S, target_specs=(), local=True):
    """--list: print what is being discovered, then the devices found. Returns them."""
    rows = discover_once(
        targets, interval_s, local,
        on_start=lambda discovery: print("\n".join(scope_lines(discovery, target_specs)), flush=True),
    )
    print_list(rows)
    return rows


def setup_logging(name="svsidiscover"):
    LOG_DIR.mkdir(exist_ok=True)
    log_file = LOG_DIR / f"{name}-{datetime.now():%Y%m%d-%H%M%S}.log"
    logging.basicConfig(
        filename=log_file,
        encoding="utf-8",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    return log_file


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
        help=f"addresses to ask for their status with getStatus on TCP {API_PORT}, besides listening for "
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
    args = p.parse_args()

    if args.list and args.timestamps:
        p.error("--timestamps applies to live output, not --list")
    if args.interval < 1:
        p.error("--interval must be at least 1 second")

    try:
        targets = list(dict.fromkeys(a for spec in args.target for a in expand_addresses(spec)))
    except ValueError as exc:
        p.error(str(exc))
    if len(targets) > MAX_TARGETS:
        p.error(f"--target expands to {len(targets):,} addresses (limit {MAX_TARGETS:,})")
    if args.no_local and not targets:
        p.error("--no-local needs --target")

    local = not args.no_local
    log_file = setup_logging()
    logging.info(
        "Discovery: %s%d target addresses, interval %gs",
        "announcements + " if local else "", len(targets), args.interval,
    )

    if args.list:
        list_once(targets, args.interval, args.target, local)
        return 0

    interactive(targets, interval_s=args.interval, target_specs=args.target, local=local,
                timestamps=args.timestamps)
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
