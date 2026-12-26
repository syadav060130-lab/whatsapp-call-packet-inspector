#!/usr/bin/env python3
"""
app.py -- Entry point. Creates the pywebview window, loads the Velzon-
styled dashboard from web/index.html, and exposes a JS-callable API
(class Api) wrapping capture_backend.CaptureSession. Python pushes live
updates (new packets, geo lookups, status changes) into the page by
calling JS functions directly via window.evaluate_js() -- the frontend
never has to poll for new packets (it does lightly poll get_stats()
for the charts, since recomputing those on every single packet would
be wasteful).
"""

import os
import sys
import json
import webbrowser
from tkinter import filedialog, Tk

import webview

from capture_backend import CaptureSession

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    # Running as a PyInstaller --onefile exe: bundled data (the web/
    # folder) is unpacked into a temp dir at sys._MEIPASS, NOT next to
    # the exe itself -- this is the #1 cause of "file not found" for
    # the web assets in a frozen build if you get it wrong.
    BASE_DIR = sys._MEIPASS
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")


def _js(obj) -> str:
    """Safely embed a Python value as a JS expression via JSON."""
    return json.dumps(obj)


class Api:
    """
    Every public method becomes callable from JS as
    `pywebview.api.method_name(args...)` (returns a Promise). A hidden,
    never-shown Tk root drives native "Save As" file dialogs, since
    that's the most reliable cross-platform way to get a proper
    save-with-default-extension dialog alongside pywebview.
    """

    def __init__(self):
        self.session = CaptureSession(
            on_new_packet=self._on_new_packet,
            on_geo_update=self._on_geo_update,
            on_status=self._on_status,
        )
        self._window = None
        self._tk_root = None

    def attach_window(self, window):
        self._window = window

    def _run_js(self, code):
        if not self._window:
            return
        try:
            self._window.evaluate_js(code)
        except Exception:
            pass  # window may be mid-close; safe to ignore

    # ---- callbacks from CaptureSession (fire on background threads) ----
    def _on_new_packet(self, row):
        self._run_js(f"window.onEnginePacket && window.onEnginePacket({_js(row)})")

    def _on_geo_update(self, ip, geo):
        self._run_js(f"window.onEngineGeo && window.onEngineGeo({_js(ip)}, {_js(geo)})")

    def _on_status(self, status):
        self._run_js(f"window.onEngineStatus && window.onEngineStatus({_js(status)})")

    # ---- interfaces / IP ----
    def list_interfaces(self):
        labels = self.session.list_interfaces()
        return {
            "labels": labels,
            "default": self.session.default_interface(),
            "error": self.session.get_interface_error(),
        }

    def get_my_ip(self, iface_label):
        return {"my_ip": self.session.autofill_my_ip(iface_label)}

    # ---- capture control ----
    def start_capture(self, iface_label, app_choice):
        self.session.start(iface_label, app_choice)
        return {"ok": True, "my_ip": self.session.my_ip}

    def stop_capture(self):
        self.session.stop()
        return {"ok": True, "total_packets": len(self.session.all_infos)}

    def clear_all(self):
        self.session.clear()
        return {"ok": True}

    # ---- data for the frontend ----
    def get_snapshot(self, binding_only, search_query):
        return self.session.get_snapshot(binding_only, search_query)

    def get_stats(self):
        return self.session.get_stats()

    def get_call_sessions(self):
        return self.session.get_call_sessions()

    def get_packet_detail(self, index):
        return self.session.get_packet_detail(index)

    def get_map_points(self):
        return self.session.get_map_points()

    def open_ip_lookup(self, ip):
        """
        Different GeoIP providers routinely disagree on a city-level
        location for the same IP -- there's no single authoritative
        source, since exact physical-location attribution is provider-
        specific guesswork (especially for large mobile ISPs using
        carrier-grade NAT, where thousands of subscribers across a wide
        region share one public IP block registered to a single
        corporate/POP city). This opens the IP on ipinfo.io -- a
        different, independent provider -- so you can compare for
        yourself rather than taking any single source's word for it.
        """
        webbrowser.open(f"https://ipinfo.io/{ip}")
        return {"ok": True}

    # ---- file dialogs + export ----
    def _ensure_tk(self):
        if self._tk_root is None:
            self._tk_root = Tk()
            self._tk_root.withdraw()

    def _ask_save_path(self, default_ext, filetypes, title):
        self._ensure_tk()
        path = filedialog.asksaveasfilename(defaultextension=default_ext, filetypes=filetypes, title=title)
        return path or None

    def save_pcap_full(self):
        path = self._ask_save_path(".pcap", [("PCAP files", "*.pcap")], "Save FULL capture")
        if not path:
            return {"ok": False, "error": "cancelled"}
        return self.session.save_pcap_full(path)

    def save_pcap_filtered(self, binding_only, search_query):
        path = self._ask_save_path(".pcap", [("PCAP files", "*.pcap")], "Save FILTERED view")
        if not path:
            return {"ok": False, "error": "cancelled"}
        return self.session.save_pcap_filtered(path, binding_only, search_query)

    def get_session_report_text(self):
        return self.session.get_session_report_text()

    def save_session_report(self):
        path = self._ask_save_path(".txt", [("Text files", "*.txt")], "Save session report")
        if not path:
            return {"ok": False, "error": "cancelled"}
        text = self.session.get_session_report_text()
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return {"ok": True, "path": path, "text": text}

    def export_pdf_report(self):
        path = self._ask_save_path(".pdf", [("PDF files", "*.pdf")], "Save PDF report")
        if not path:
            return {"ok": False, "error": "cancelled"}
        return self.session.export_pdf_report(path)


def main():
    api = Api()
    window = webview.create_window(
        "Call Packet Inspector -- Forensic Edition",
        url=os.path.join(WEB_DIR, "index.html"),
        js_api=api,
        width=1440,
        height=880,
        min_size=(1150, 720),
        background_color="#f3f3f9",
    )
    api.attach_window(window)
    webview.start()


if __name__ == "__main__":
    main()
