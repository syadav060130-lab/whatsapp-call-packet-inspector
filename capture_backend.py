#!/usr/bin/env python3
"""
capture_backend.py -- Pure-Python capture/analysis engine, no UI code.
------------------------------------------------------------------------
This module contains every piece of network/forensic logic used by the
Call Packet Inspector: interface discovery, STUN decoding, app/process
detection, IP geolocation + reverse DNS, call-session grouping, Direct
vs Relayed (TURN) classification, and PDF/pcap export. It has ZERO
dependency on any UI toolkit (no Tkinter, no pywebview) -- app.py wraps
this in a pywebview JS bridge; a future CLI or web-server frontend could
reuse it unchanged.

Requirements: scapy, psutil, (optional) fpdf2 for PDF export.
"""

import threading
import queue
import struct
import time
import hashlib
import urllib.request
import json
import ipaddress
import socket
import webbrowser
import tempfile
import os
from datetime import datetime, timezone
from collections import Counter

try:
    from scapy.all import sniff, wrpcap, IP, IPv6, UDP, TCP, ICMP, Ether, get_if_list, get_if_addr
except ImportError:
    raise SystemExit("scapy is required. Install it with: pip install scapy")

try:
    from scapy.arch.windows import get_windows_if_list
    IS_WINDOWS = True
except ImportError:
    IS_WINDOWS = False

try:
    import psutil
except ImportError:
    raise SystemExit("psutil is required. Install it with: pip install psutil")

try:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos
    HAS_PDF = True
except ImportError:
    HAS_PDF = False


STUN_MAGIC_COOKIE_INT = 0x2112A442
STUN_MAGIC_COOKIE_BYTES = struct.pack("!I", STUN_MAGIC_COOKIE_INT)

# ---------------------------------------------------------------------
# App selector: each app maps to a case-insensitive substring matched
# against running processes' name AND executable path.
# ---------------------------------------------------------------------
APP_PROCESS_HINTS = {
    "WhatsApp": "whatsapp",
    "Telegram": "telegram",
    "Messenger": "messenger",
}
APP_CHOICES = ["Auto (any of the below)"] + list(APP_PROCESS_HINTS.keys())

# ---------------------------------------------------------------------
# Display behaviour (Wireshark-style). By default, every captured
# packet is still retained in full (see SnifferApp), but the table only
# ever DISPLAYS decoded STUN traffic tied to your own IP -- this is the
# one always-on baseline view. On top of that there is exactly one
# additional toggle: narrow the view further to Binding Success
# Response messages only (the packets that reveal your call's actual
# public IP via XOR-MAPPED-ADDRESS).
# ---------------------------------------------------------------------

def get_interface_choices():
    """
    Return (choices, error_reason). choices is a list of (display_label,
    scapy_iface_value) pairs. error_reason is None on success, or a short
    string describing what went wrong -- this used to be silently
    swallowed (bare except: pass), which meant an empty interface list
    gave zero clue why, even to us debugging it. Now the real exception
    is captured and surfaced all the way to the UI.
    """
    if IS_WINDOWS:
        try:
            entries = get_windows_if_list()
            choices = []
            for e in entries:
                name = e.get("name") or e.get("description") or e.get("guid")
                if name:
                    choices.append((name, name))
            if choices:
                return choices, None
            return _fallback_interfaces("get_windows_if_list() returned no usable adapters")
        except Exception as e:
            return _fallback_interfaces(f"get_windows_if_list() failed: {e}")
    return _fallback_interfaces(None)


def _fallback_interfaces(primary_error):
    try:
        choices = [(iface, iface) for iface in get_if_list()]
        if choices:
            return choices, None
        reason = (primary_error + "; " if primary_error else "") + \
                 "scapy get_if_list() also returned nothing -- Npcap may not be installed " \
                 "correctly, or this process needs to run as Administrator."
        return [], reason
    except Exception as e:
        reason = (primary_error + "; " if primary_error else "") + f"get_if_list() failed: {e}"
        return [], reason


def is_valid_ipv4(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or not (0 <= int(p) <= 255):
            return False
    return True


# ---- STUN message type table (RFC 5389 / 8489, common values) ----
STUN_MESSAGE_TYPES = {
    0x0001: "Binding Request",
    0x0101: "Binding Success Response",
    0x0111: "Binding Error Response",
    0x0002: "Shared Secret Request",
    0x0102: "Shared Secret Response",
    0x0112: "Shared Secret Error Response",
    0x0003: "Allocate Request",          # TURN
    0x0103: "Allocate Success Response",
    0x0113: "Allocate Error Response",
    0x0004: "Refresh Request",
    0x0104: "Refresh Success Response",
    0x0114: "Refresh Error Response",
    0x0006: "Send Indication",
    0x0007: "Data Indication",
    0x0008: "CreatePermission Request",
    0x0108: "CreatePermission Success Response",
    0x0118: "CreatePermission Error Response",
    0x0009: "ChannelBind Request",
    0x0109: "ChannelBind Success Response",
    0x0119: "ChannelBind Error Response",
}

STUN_ATTR_TYPES = {
    0x0001: "MAPPED-ADDRESS",
    0x0006: "USERNAME",
    0x0008: "MESSAGE-INTEGRITY",
    0x0009: "ERROR-CODE",
    0x000A: "UNKNOWN-ATTRIBUTES",
    0x000D: "LIFETIME",
    0x0012: "XOR-PEER-ADDRESS",
    0x0013: "DATA",
    0x0014: "REALM",
    0x0015: "NONCE",
    0x0016: "XOR-RELAYED-ADDRESS",
    0x0020: "XOR-MAPPED-ADDRESS",
    0x0024: "PRIORITY",
    0x0025: "USE-CANDIDATE",
    0x8022: "SOFTWARE",
    0x8023: "ALTERNATE-SERVER",
    0x8028: "FINGERPRINT",
    0x8029: "ICE-CONTROLLED",
    0x802A: "ICE-CONTROLLING",
    0x802B: "RESPONSE-ORIGIN",
    0x802C: "OTHER-ADDRESS",
}


def parse_addr_attr(value: bytes, xor: bool, transaction_id: bytes):
    """Decode MAPPED-ADDRESS / XOR-MAPPED-ADDRESS attribute value."""
    if len(value) < 8:
        return None
    family = value[1]
    port = struct.unpack("!H", value[2:4])[0]
    addr_bytes = value[4:8] if family == 0x01 else value[4:20]

    if xor:
        port ^= (STUN_MAGIC_COOKIE_INT >> 16)
        if family == 0x01:
            xor_key = STUN_MAGIC_COOKIE_BYTES
        else:
            xor_key = STUN_MAGIC_COOKIE_BYTES + transaction_id
        addr_bytes = bytes(b ^ k for b, k in zip(addr_bytes, xor_key))

    if family == 0x01:
        ip = ".".join(str(b) for b in addr_bytes)
    else:
        ip = ":".join(f"{addr_bytes[i]:02x}{addr_bytes[i+1]:02x}" for i in range(0, 16, 2))
    return ip, port


def decode_stun(payload: bytes):
    """Full STUN header + attribute decode, Wireshark-style. None if not STUN."""
    if len(payload) < 20:
        return None
    msg_type_raw, msg_len = struct.unpack("!HH", payload[0:4])
    cookie = payload[4:8]
    if cookie != STUN_MAGIC_COOKIE_BYTES:
        return None
    transaction_id = payload[8:20]

    info = {
        "msg_type_raw": msg_type_raw,
        "msg_type": STUN_MESSAGE_TYPES.get(msg_type_raw, f"Unknown (0x{msg_type_raw:04x})"),
        "msg_len": msg_len,
        "transaction_id": transaction_id.hex(),
        "attributes": [],
    }

    offset = 20
    end = min(20 + msg_len, len(payload))
    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", payload[offset:offset + 4])
        val_start = offset + 4
        val_end = val_start + attr_len
        if val_end > len(payload):
            break
        value = payload[val_start:val_end]
        name = STUN_ATTR_TYPES.get(attr_type, f"Unknown (0x{attr_type:04x})")

        parsed_val = None
        if attr_type in (0x0001, 0x0020):
            addr = parse_addr_attr(value, xor=(attr_type == 0x0020), transaction_id=transaction_id)
            if addr:
                parsed_val = f"{addr[0]}:{addr[1]}"
        elif attr_type in (0x8022, 0x0006, 0x0014, 0x0015):
            try:
                parsed_val = value.decode("utf-8", errors="replace")
            except Exception:
                parsed_val = value.hex()
        else:
            parsed_val = value.hex()

        info["attributes"].append({"type": name, "raw_type": attr_type, "length": attr_len, "value": parsed_val})
        offset = val_end + ((4 - (attr_len % 4)) % 4)

    return info


def find_app_processes(name_hint: str):
    """Return list of (pid, name, exe_path) for any process matching the hint substring."""
    matches = []
    hint = name_hint.lower()
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        name = (proc.info.get("name") or "")
        exe = (proc.info.get("exe") or "")
        if hint in name.lower() or hint in exe.lower():
            matches.append((proc.info["pid"], name, exe))
    return matches


def find_app_processes_multi(hints):
    matches = []
    seen_pids = set()
    for hint in hints:
        for m in find_app_processes(hint):
            if m[0] not in seen_pids:
                matches.append(m)
                seen_pids.add(m[0])
    return matches


def find_app_local_ports(hints):
    """
    Query all system-wide connections once (more reliable than asking each
    process individually -- UWP/Store apps run in an AppContainer sandbox
    and often return an empty list when queried via Process.net_connections()
    directly, even when running as Administrator).
    """
    ports = set()
    matches = find_app_processes_multi(hints)
    if not matches:
        return ports, False

    target_pids = {pid for pid, _, _ in matches}
    try:
        all_conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return ports, True

    for conn in all_conns:
        if conn.pid in target_pids and conn.laddr:
            ports.add(conn.laddr.port)
    return ports, True


def classify_packet(pkt, app_ports):
    """
    Parse every captured packet into a plain dict. This is the single
    source of truth stored for the whole session -- filters never affect
    what gets classified/stored, only what gets displayed afterward.
    """
    if IP in pkt:
        ip_layer = pkt[IP]
    elif IPv6 in pkt:
        ip_layer = pkt[IPv6]
    else:
        return None  # non-IP frame (e.g. ARP) -- not relevant to call tracing

    src, dst, length = ip_layer.src, ip_layer.dst, len(pkt)
    proto, sport, dport, tag, stun_info = "OTHER", None, None, "", None
    tcp_flags = ""

    if UDP in pkt:
        proto = "UDP"
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
        payload = bytes(pkt[UDP].payload)
        stun_info = decode_stun(payload)
        if stun_info:
            tag = f"STUN: {stun_info['msg_type']}"
        elif len(payload) > 12 and (payload[0] >> 6) == 2:
            tag = "RTP?(possible voice)"
    elif TCP in pkt:
        proto = "TCP"
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
        tcp_flags = str(pkt[TCP].flags)
    elif ICMP in pkt:
        proto = "ICMP"
        tag = f"ICMP type {pkt[ICMP].type}"

    is_app_match = sport in app_ports or dport in app_ports

    return {
        "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "epoch": time.time(),
        "utc_iso": datetime.now(timezone.utc).isoformat(),
        "proto": proto,
        "src": src, "sport": sport if sport is not None else "",
        "dst": dst, "dport": dport if dport is not None else "",
        "length": length,
        "tag": tag,
        "tcp_flags": tcp_flags,
        "app_match": is_app_match,
        "stun": stun_info,
        "raw": pkt,
    }


def packet_matches_display(info, binding_only, app_choice, my_ip, app_found, app_ports):
    """
    Central display logic. Always evaluated against the fully-retained
    packet record (nothing is ever dropped from the underlying capture --
    see SnifferApp._ingest_packet). Baseline view: any STUN message tied
    to your own IP. The one toggle narrows that further to Binding
    Success Response messages only.
    """
    app_selected = not app_choice.startswith("Auto")
    no_reliable_ports = (not app_found) or (len(app_ports) == 0)

    def app_ok():
        if not app_selected:
            return True
        return info["app_match"] or no_reliable_ports

    if not info["stun"]:
        return False
    if binding_only and info["stun"]["msg_type_raw"] != 0x0101:
        return False
    if not app_ok():
        return False
    if my_ip and info["src"] != my_ip and info["dst"] != my_ip:
        return False
    return True


# ---------------------------------------------------------------------
# IP geolocation / ownership / hostname lookup ("who does this IP
# belong to, and where"). Runs entirely in background threads so the
# GUI never freezes. Geolocation+ISP comes from ip-api.com's free JSON
# endpoint (no API key needed, includes lat/lon for the map feature);
# hostname comes from a reverse-DNS (PTR) lookup via the OS resolver.
# Results are cached so the same IP is never looked up twice in one
# session, and private/local IPs (192.168.x, 10.x, etc.) are skipped
# since a public geolocation/DNS service can't say anything meaningful
# about them.
# ---------------------------------------------------------------------
IP_GEO_API = ("http://ip-api.com/json/{ip}"
              "?fields=status,message,country,regionName,city,isp,org,as,lat,lon,query")


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved)
    except ValueError:
        return False


def lookup_hostname(ip: str, timeout=3):
    """Reverse-DNS (PTR) lookup. Returns the hostname string, or None if
    there's no PTR record (very common -- not an error, just no data)."""
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def lookup_ip_details(ip: str, timeout=5):
    """
    Blocking network call (geolocation + reverse DNS combined) -- always
    run this inside a background thread, never on the GUI thread.
    Returns a dict with country/region/city/isp/org/as/lat/lon/hostname,
    or a dict with an 'error' key on failure.
    """
    try:
        url = IP_GEO_API.format(ip=ip)
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") != "success":
            return {"error": data.get("message", "lookup failed")}
    except Exception as e:
        return {"error": str(e)}
    data["hostname"] = lookup_hostname(ip, timeout=timeout)
    return data


def format_geo_summary(geo: dict) -> str:
    if not geo:
        return "Looking up..."
    if "error" in geo:
        return f"(lookup failed: {geo['error']})"
    city = geo.get("city", "")
    region = geo.get("regionName", "")
    country = geo.get("country", "")
    isp = geo.get("isp", "")
    location = ", ".join(p for p in (city, region, country) if p)
    summary = f"{location} - {isp}" if isp else location
    if geo.get("hostname"):
        summary += f"  [{geo['hostname']}]"
    return summary


# ---------------------------------------------------------------------
# Direct (P2P) vs Relayed (TURN) call-type detection. A call is
# "relayed" if its media is forced through a TURN relay server rather
# than going directly between the two callers -- detectable by an
# Allocate Success Response carrying an XOR-RELAYED-ADDRESS attribute
# (the relay's own public IP:port, which becomes the visible endpoint
# for the whole call). No Allocate exchange at all usually means the
# call stayed direct/P2P (STUN only, for NAT discovery, not relaying).
# ---------------------------------------------------------------------
def find_relay_address(infos):
    """Scan a list of packet-info dicts for a TURN relay address. Returns
    the 'ip:port' string if found, else None."""
    for info in infos:
        stun = info.get("stun")
        if not stun or stun["msg_type_raw"] != 0x0103:  # Allocate Success Response
            continue
        for attr in stun["attributes"]:
            if attr["type"] == "XOR-RELAYED-ADDRESS":
                return attr["value"]
    return None


def classify_call_type(infos):
    """Return ('Relayed via TURN', relay_addr) or ('Direct / P2P', None)."""
    relay_addr = find_relay_address(infos)
    if relay_addr:
        return "Relayed via TURN", relay_addr
    return "Direct / P2P", None


# ---------------------------------------------------------------------
# Automatic call-session grouping. STUN traffic naturally clusters in
# time around each call (setup handshake, then periodic NAT-keepalive
# Binding traffic for the call's duration). A gap of GAP_SECONDS with
# no STUN activity at all is treated as "that call ended" and the next
# STUN packet starts a new session.
# ---------------------------------------------------------------------
CALL_SESSION_GAP_SECONDS = 15


def detect_call_sessions(all_infos, gap_seconds=CALL_SESSION_GAP_SECONDS):
    """
    Group all STUN packets (regardless of the current display toggle --
    this always looks at the FULL retained capture) into separate call
    sessions by time gaps. Returns a list of session dicts, oldest first.
    """
    stun_infos = sorted((i for i in all_infos if i.get("stun")), key=lambda i: i["epoch"])
    if not stun_infos:
        return []

    sessions = []
    current = [stun_infos[0]]
    for info in stun_infos[1:]:
        if info["epoch"] - current[-1]["epoch"] > gap_seconds:
            sessions.append(current)
            current = [info]
        else:
            current.append(info)
    sessions.append(current)

    result = []
    for idx, group in enumerate(sessions, start=1):
        start_epoch = group[0]["epoch"]
        end_epoch = group[-1]["epoch"]
        call_type, relay_addr = classify_call_type(group)
        dst_counts = Counter(i["dst"] for i in group)
        primary_dst = dst_counts.most_common(1)[0][0] if dst_counts else ""
        msg_type_counts = Counter(i["stun"]["msg_type"] for i in group)
        result.append({
            "index": idx,
            "start_epoch": start_epoch,
            "end_epoch": end_epoch,
            "start_dt": datetime.fromtimestamp(start_epoch),
            "end_dt": datetime.fromtimestamp(end_epoch),
            "duration": end_epoch - start_epoch,
            "packet_count": len(group),
            "call_type": call_type,
            "relay_addr": relay_addr,
            "primary_dst": primary_dst,
            "msg_type_counts": msg_type_counts,
            "infos": group,
        })
    return result


def is_public_ip_or_none(ip):
    return ip if is_public_ip(ip) else None


def to_json_safe(info):
    """Strip the non-serializable raw scapy packet before sending to JS."""
    d = {k: v for k, v in info.items() if k != "raw"}
    return d


class CaptureSession:
    """
    UI-agnostic capture/analysis engine. Owns the sniff thread, the full
    packet record, IP geolocation cache, and every export/report routine.
    A frontend (pywebview bridge, CLI, web server -- anything) just calls
    these methods and reads back plain dicts/lists; nothing here touches
    any UI toolkit.
    """

    def __init__(self, on_new_packet=None, on_geo_update=None, on_status=None):
        # Optional callbacks the frontend can hook to get live push
        # updates instead of polling. Each is called with plain,
        # JSON-safe data structures.
        self.on_new_packet = on_new_packet    # callback(info_json_safe)
        self.on_geo_update = on_geo_update    # callback(ip, geo_dict)
        self.on_status = on_status            # callback(status_dict)

        self.packet_queue = queue.Queue()
        self.all_infos = []
        self.captured_packets = []
        self.sniffing = False
        self.sniff_thread = None
        self.port_refresh_thread = None
        self.poll_thread = None

        self.app_ports = set()
        self.app_found = False
        self.raw_packet_count = 0
        self.my_ip = ""
        self.iface_label = ""
        self.app_choice = APP_CHOICES[0]
        self.capture_ready = False
        self.session_start = None
        self.session_end = None

        self.ip_geo_cache = {}
        self.ip_lookup_inflight = set()

        self._iface_choices = []
        self._iface_error = None
        self._refresh_iface_choices()

    # ---------------- interface / app helpers ----------------
    def _refresh_iface_choices(self):
        self._iface_choices, self._iface_error = get_interface_choices()
        return self._iface_choices

    def list_interfaces(self):
        # Re-query live every time instead of relying only on the
        # snapshot taken at __init__ -- Npcap can occasionally still be
        # initialising in the first moment after the app process starts,
        # which previously left the interface list permanently empty
        # with no way to recover short of restarting the whole app.
        self._refresh_iface_choices()
        return [label for label, _ in self._iface_choices]

    def get_interface_error(self):
        return self._iface_error

    def default_interface(self):
        labels = [label for label, _ in self._iface_choices]
        for label in labels:
            if any(k in label.lower() for k in ("wi-fi", "wifi", "wireless", "ethernet")):
                return label
        return labels[0] if labels else ""

    def _resolve_iface(self, label):
        for lbl, val in self._iface_choices:
            if lbl == label:
                return val
        return label

    def _current_app_hints(self):
        if self.app_choice.startswith("Auto"):
            return list(APP_PROCESS_HINTS.values())
        return [APP_PROCESS_HINTS.get(self.app_choice, self.app_choice.lower())]

    def autofill_my_ip(self, iface_label):
        try:
            ip = get_if_addr(self._resolve_iface(iface_label))
            if ip and ip != "0.0.0.0":
                self.my_ip = ip
                return ip
        except Exception:
            pass
        self.my_ip = ""
        return ""

    # ---------------- capture control ----------------
    def start(self, iface_label, app_choice):
        self.iface_label = iface_label
        self.app_choice = app_choice
        self.autofill_my_ip(iface_label)
        self.app_ports, self.app_found = find_app_local_ports(self._current_app_hints())

        self.sniffing = True
        self.capture_ready = False
        self.session_start = datetime.now()
        self.session_end = None
        self.raw_packet_count = 0

        self.port_refresh_thread = threading.Thread(target=self._refresh_ports_loop, daemon=True)
        self.port_refresh_thread.start()

        self.sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self.sniff_thread.start()

        self.poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self.poll_thread.start()

    def stop(self):
        self.sniffing = False
        self.session_end = datetime.now()

    def clear(self):
        self.all_infos.clear()
        self.captured_packets.clear()
        self.ip_geo_cache.clear()
        self.ip_lookup_inflight.clear()
        self.session_start = None
        self.session_end = None
        self.capture_ready = False

    def _refresh_ports_loop(self):
        # Skip this loop entirely in "Auto" mode -- app_ports/app_found
        # are never actually used for filtering when no specific app is
        # selected (see packet_matches_display's app_ok()), so scanning
        # every system process + every network connection every 2
        # seconds for nothing was pure wasted overhead, and a real
        # contributor to the UI feeling laggy over time (psutil.net_
        # connections() in particular can be a genuinely slow syscall).
        if self.app_choice.startswith("Auto"):
            return
        while self.sniffing:
            ports, found = find_app_local_ports(self._current_app_hints())
            self.app_ports = ports
            self.app_found = found
            time.sleep(3)

    def _sniff_loop(self):
        try:
            sniff(iface=self._resolve_iface(self.iface_label), filter=None,
                  prn=self._on_packet, stop_filter=lambda p: not self.sniffing, store=False)
        except Exception as e:
            self.packet_queue.put(("__error__", str(e)))

    def _on_packet(self, pkt):
        self.raw_packet_count += 1
        info = classify_packet(pkt, self.app_ports)
        if info:
            self.packet_queue.put(("packet", info))

    def _poll_loop(self):
        """Drains the capture queue continuously and fires callbacks --
        this replaces Tkinter's root.after() polling loop with a plain
        background thread, since there's no event loop to hook into
        here (pywebview's evaluate_js is thread-safe to call directly)."""
        while self.sniffing or not self.packet_queue.empty():
            try:
                kind, payload = self.packet_queue.get(timeout=0.2)
            except queue.Empty:
                continue
            if kind == "__error__":
                if self.on_status:
                    self.on_status({"error": payload})
                self.sniffing = False
                continue
            info = payload
            if not self.capture_ready:
                self.capture_ready = True
            self.all_infos.append(info)
            self.captured_packets.append(info["raw"])
            idx = len(self.all_infos) - 1
            is_stun = bool(info.get("stun"))
            if is_stun:
                self._ensure_geo_lookup(info["src"])
                self._ensure_geo_lookup(info["dst"])
            # Only push a JS bridge call for STUN packets -- the frontend
            # polls get_snapshot()/get_stats() for everything else, so
            # firing evaluate_js() for EVERY single captured packet
            # (including all the ordinary non-STUN background traffic on
            # a busy network) was pure overhead and a real source of the
            # UI feeling laggy the longer a capture ran.
            if is_stun and self.on_new_packet:
                row = to_json_safe(info)
                row["index"] = idx
                self.on_new_packet(row)

    # ---------------- filtering / snapshot ----------------
    def _matches(self, info, binding_only, search_query):
        if not packet_matches_display(info, binding_only, self.app_choice, self.my_ip,
                                       self.app_found, self.app_ports):
            return False
        if search_query:
            q = search_query.strip().lower()
            if q:
                parts = [info["time"], info["proto"], info["src"], str(info["sport"]),
                         info["dst"], str(info["dport"]), str(info["length"]), info["tag"]]
                for ip in (info["src"], info["dst"]):
                    geo = self.ip_geo_cache.get(ip)
                    if geo:
                        parts.append(format_geo_summary(geo))
                if q not in " ".join(parts).lower():
                    return False
        return True

    def get_snapshot(self, binding_only=False, search_query=""):
        out = []
        for idx, info in enumerate(self.all_infos):
            if self._matches(info, binding_only, search_query):
                row = to_json_safe(info)
                row["index"] = idx
                geo = self.ip_geo_cache.get(info["dst"]) or self.ip_geo_cache.get(info["src"])
                row["geo_text"] = format_geo_summary(geo) if geo else ("" if not info.get("stun") else "Looking up...")
                out.append(row)
        return out

    def get_stats(self):
        total = len(self.all_infos)
        stun_total = sum(1 for i in self.all_infos if i.get("stun"))
        proto_counts = Counter(i["proto"] for i in self.all_infos)
        stun_counts = Counter(i["stun"]["msg_type"] for i in self.all_infos if i.get("stun"))
        sessions = detect_call_sessions(self.all_infos)
        unique_ips = len({i["src"] for i in self.all_infos} | {i["dst"] for i in self.all_infos})
        start = self.session_start or datetime.now()
        end = self.session_end or datetime.now()
        duration = (end - start).total_seconds()
        return {
            "total_packets": total,
            "stun_packets": stun_total,
            "calls_detected": len(sessions),
            "unique_ips": unique_ips,
            "duration_sec": duration,
            "my_ip": self.my_ip,
            "capture_ready": self.capture_ready,
            "sniffing": self.sniffing,
            "raw_packet_count": self.raw_packet_count,
            "proto_counts": dict(proto_counts),
            "stun_counts": dict(stun_counts),
        }

    def get_call_sessions(self):
        sessions = detect_call_sessions(self.all_infos)
        out = []
        for s in sessions:
            geo = self.ip_geo_cache.get(s["primary_dst"])
            out.append({
                "index": s["index"],
                "start": s["start_dt"].strftime("%H:%M:%S"),
                "end": s["end_dt"].strftime("%H:%M:%S"),
                "duration": round(s["duration"], 1),
                "packet_count": s["packet_count"],
                "call_type": s["call_type"],
                "relay_addr": s["relay_addr"],
                "primary_dst": s["primary_dst"],
                "geo_text": format_geo_summary(geo) if geo else "",
                "start_epoch": s["start_epoch"],
                "end_epoch": s["end_epoch"],
            })
        return out

    # ---------------- IP geolocation (background) ----------------
    def _ensure_geo_lookup(self, ip):
        if not ip or not is_public_ip(ip):
            return
        if ip in self.ip_geo_cache or ip in self.ip_lookup_inflight:
            return
        self.ip_lookup_inflight.add(ip)
        threading.Thread(target=self._geo_worker, args=(ip,), daemon=True).start()

    def _geo_worker(self, ip):
        result = lookup_ip_details(ip)
        self.ip_geo_cache[ip] = result
        self.ip_lookup_inflight.discard(ip)
        if self.on_geo_update:
            self.on_geo_update(ip, result)

    def get_packet_detail(self, index):
        """index is the position in all_infos (as sent to the frontend)."""
        if index < 0 or index >= len(self.all_infos):
            return None
        info = self.all_infos[index]
        pkt = info["raw"]
        detail = to_json_safe(info)
        detail["hex_dump"] = self._hex_dump(bytes(pkt))
        if Ether in pkt:
            eth = pkt[Ether]
            detail["eth_src"] = eth.src
            detail["eth_dst"] = eth.dst
        for label, ip in (("src", info["src"]), ("dst", info["dst"])):
            geo = self.ip_geo_cache.get(ip)
            is_you = ip == self.my_ip
            detail[f"{label}_is_you"] = is_you
            detail[f"{label}_geo"] = geo if geo else None
            detail[f"{label}_public"] = is_public_ip(ip)
        return detail

    @staticmethod
    def _hex_dump(raw_bytes):
        lines = []
        for i in range(0, len(raw_bytes), 16):
            chunk = raw_bytes[i:i + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{i:04x}   {hex_part:<47}  {ascii_part}")
        return "\n".join(lines)

    # ---------------- export ----------------
    @staticmethod
    def _sha256_of_file(path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    def save_pcap_full(self, path):
        if not self.captured_packets:
            return {"ok": False, "error": "No packets captured yet."}
        wrpcap(path, self.captured_packets)
        return {"ok": True, "path": path, "count": len(self.captured_packets),
                "sha256": self._sha256_of_file(path)}

    def save_pcap_filtered(self, path, binding_only, search_query):
        pkts = [i["raw"] for i in self.all_infos if self._matches(i, binding_only, search_query)]
        if not pkts:
            return {"ok": False, "error": "No packets in the current view."}
        wrpcap(path, pkts)
        return {"ok": True, "path": path, "count": len(pkts),
                "sha256": self._sha256_of_file(path)}

    def get_session_report_text(self):
        if not self.all_infos:
            return "Nothing captured yet this session."
        stats = self.get_stats()
        sessions = detect_call_sessions(self.all_infos)
        pair_counts = Counter((i["src"], i["dst"]) for i in self.all_infos)
        start = self.session_start or datetime.now()
        end = self.session_end or datetime.now()

        lines = ["=== SESSION REPORT ===",
                 f"Interface: {self.iface_label}",
                 f"App filter: {self.app_choice}",
                 f"My IP: {self.my_ip or '(not detected)'}",
                 f"Start: {start.isoformat()}",
                 f"End:   {end.isoformat()}" + (" (still capturing)" if self.sniffing else ""),
                 f"Duration: {stats['duration_sec']:.1f} sec",
                 f"Total packets retained: {stats['total_packets']}",
                 "", f"Call sessions detected: {len(sessions)}"]
        for s in sessions:
            relay_note = f" via {s['relay_addr']}" if s["relay_addr"] else ""
            lines.append(f"    Call {s['index']}: {s['start_dt'].strftime('%H:%M:%S')} - "
                         f"{s['end_dt'].strftime('%H:%M:%S')} ({s['duration']:.0f}s, "
                         f"{s['packet_count']} pkts) -- {s['call_type']}{relay_note}")
        lines.append("")
        lines.append("Protocol breakdown:")
        for proto, count in Counter(stats["proto_counts"]).most_common():
            lines.append(f"    {proto}: {count}")
        if stats["stun_counts"]:
            lines.append("")
            lines.append("STUN message types seen:")
            for msg_type, count in Counter(stats["stun_counts"]).most_common():
                lines.append(f"    {msg_type}: {count}")
        lines.append("")
        lines.append(f"All IP pairs (source -> destination) by packet count, {len(pair_counts)} total:")
        for (src, dst), count in pair_counts.most_common():
            lines.append(f"    {src} -> {dst}: {count} packets")
        return "\n".join(lines)

    def export_pdf_report(self, path):
        if not HAS_PDF:
            return {"ok": False, "error": "fpdf2 not installed. Run: pip install fpdf2"}
        if not self.all_infos:
            return {"ok": False, "error": "Nothing captured yet."}

        sessions = detect_call_sessions(self.all_infos)
        stats = self.get_stats()
        start = self.session_start or datetime.now()
        end = self.session_end or datetime.now()

        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()
        pdf.set_font("helvetica", "B", 18)
        pdf.cell(0, 12, "Call Packet Inspection Report", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("helvetica", "", 10)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 6, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_text_color(0, 0, 0)
        pdf.ln(4)

        pdf.set_font("helvetica", "B", 13)
        pdf.cell(0, 8, "Session Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("helvetica", "", 10)
        summary_rows = [
            ("Interface", self.iface_label), ("My IP", self.my_ip or "(not detected)"),
            ("App filter", self.app_choice), ("Capture start", start.strftime("%Y-%m-%d %H:%M:%S")),
            ("Capture end", end.strftime("%Y-%m-%d %H:%M:%S") + (" (still capturing)" if self.sniffing else "")),
            ("Duration", f"{stats['duration_sec']:.1f} sec"),
            ("Total packets retained", str(stats["total_packets"])),
            ("Calls detected", str(len(sessions))),
        ]
        with pdf.table(col_widths=(50, 130), text_align=("LEFT", "LEFT")) as table:
            for label, value in summary_rows:
                row = table.row()
                row.cell(label)
                row.cell(str(value))
        pdf.ln(4)

        if sessions:
            pdf.set_font("helvetica", "B", 13)
            pdf.cell(0, 8, "Call Sessions (Direct vs Relayed)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("helvetica", "", 9)
            with pdf.table(col_widths=(12, 22, 22, 20, 20, 40, 40),
                           text_align=("CENTER", "CENTER", "CENTER", "CENTER", "CENTER", "LEFT", "LEFT")) as table:
                header = table.row()
                for h in ("#", "Start", "End", "Duration", "Packets", "Call Type", "Primary IP"):
                    header.cell(h)
                for s in sessions:
                    row = table.row()
                    row.cell(str(s["index"]))
                    row.cell(s["start_dt"].strftime("%H:%M:%S"))
                    row.cell(s["end_dt"].strftime("%H:%M:%S"))
                    row.cell(f"{s['duration']:.0f}s")
                    row.cell(str(s["packet_count"]))
                    row.cell(s["call_type"] + (f" ({s['relay_addr']})" if s["relay_addr"] else ""))
                    row.cell(s["primary_dst"])
            pdf.ln(4)

        pdf.set_font("helvetica", "B", 13)
        pdf.cell(0, 8, "Protocol Breakdown", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("helvetica", "", 10)
        with pdf.table(col_widths=(60, 60), text_align=("LEFT", "LEFT")) as table:
            for proto, count in Counter(stats["proto_counts"]).most_common():
                row = table.row()
                row.cell(proto)
                row.cell(str(count))
        pdf.ln(4)

        if stats["stun_counts"]:
            pdf.set_font("helvetica", "B", 13)
            pdf.cell(0, 8, "STUN Message Types", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("helvetica", "", 10)
            with pdf.table(col_widths=(90, 30), text_align=("LEFT", "LEFT")) as table:
                for msg_type, count in Counter(stats["stun_counts"]).most_common():
                    row = table.row()
                    row.cell(msg_type)
                    row.cell(str(count))
            pdf.ln(4)

        pdf.add_page()
        pdf.set_font("helvetica", "B", 13)
        pdf.cell(0, 8, "IP Ownership / Location / Hostname", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("helvetica", "", 8)
        if self.ip_geo_cache:
            with pdf.table(col_widths=(28, 45, 42, 45), text_align=("LEFT", "LEFT", "LEFT", "LEFT")) as table:
                header = table.row()
                for h in ("IP", "Location", "ISP / Org", "Hostname"):
                    header.cell(h)
                for ip, geo in sorted(self.ip_geo_cache.items()):
                    if not geo or "error" in geo:
                        continue
                    location = ", ".join(p for p in (geo.get("city", ""), geo.get("regionName", ""), geo.get("country", "")) if p)
                    isp = geo.get("isp") or geo.get("org") or ""
                    hostname = geo.get("hostname") or "-"
                    row = table.row()
                    row.cell(ip)
                    row.cell(location)
                    row.cell(isp)
                    row.cell(hostname)
        else:
            pdf.cell(0, 6, "No IPs looked up yet.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        pdf.output(path)
        return {"ok": True, "path": path}

    def get_map_points(self):
        """Points for an embedded Leaflet map in the dashboard (as opposed
        to build_map_html/show_map below, which open a separate browser
        tab -- kept for compatibility but no longer the primary path)."""
        points = []
        for ip, geo in self.ip_geo_cache.items():
            if not geo or "error" in geo:
                continue
            lat, lon = geo.get("lat"), geo.get("lon")
            if lat is None or lon is None:
                continue
            who = ("Your public IP" if ip == self.my_ip
                   else "Other endpoint (likely a call server, not necessarily the other caller)")
            points.append({"ip": ip, "lat": lat, "lon": lon, "who": who,
                            "summary": format_geo_summary(geo)})
        return points

    def build_map_html(self):
        points = []
        seen_coords = set()
        for ip, geo in self.ip_geo_cache.items():
            if not geo or "error" in geo:
                continue
            lat, lon = geo.get("lat"), geo.get("lon")
            if lat is None or lon is None:
                continue
            key = (round(lat, 4), round(lon, 4))
            who = "Your public IP" if ip == self.my_ip else "Other endpoint (likely a call server, not necessarily the other caller)"
            label = f"{ip}<br>{who}<br>{format_geo_summary(geo)}".replace("'", "\\'")
            points.append((lat, lon, label, key in seen_coords))
            seen_coords.add(key)
        if not points:
            return None

        markers_js = "\n".join(
            f"L.marker([{lat},{lon}]).addTo(map).bindPopup('{label}');"
            for lat, lon, label, _dup in points
        )
        avg_lat = sum(p[0] for p in points) / len(points)
        avg_lon = sum(p[1] for p in points) / len(points)
        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>Call IP Locations</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" />
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>html,body,#map{{height:100%;margin:0;}}</style>
</head><body>
<div id="map"></div>
<script>
var map = L.map('map').setView([{avg_lat},{avg_lon}], 3);
L.tileLayer('https://{{s}}.basemaps.cartocdn.com/light_all/{{z}}/{{x}}/{{y}}{{r}}.png', {{
    attribution: '&copy; OpenStreetMap contributors &copy; CARTO',
    subdomains: 'abcd',
    maxZoom: 19
}}).addTo(map);
{markers_js}
</script>
</body></html>"""
        tmp_dir = tempfile.gettempdir()
        path = os.path.join(tmp_dir, "call_ip_map.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return path

    def show_map(self):
        path = self.build_map_html()
        if path:
            webbrowser.open("file://" + path)
        return path

