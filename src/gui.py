import asyncio
import os
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk
from typing import Dict, List, Optional

# running `python src/gui.py` puts src/ on sys.path; the project root has to be
# there too so `config` and `src` packages resolve (same trick as src/cli.py)
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.settings import CAPTURE_TIMEOUT
from src.geo_format import map_link, place_text
from src.packet_capture import PacketCaptureEngine, select_best_interface


def _geo_line(ip: str, geo: Optional[Dict]) -> str:
    if not geo or "error" in geo:
        return ip
    place, coords = place_text(geo)
    line = f"{ip}  {place}{coords}".rstrip()
    link = map_link(geo)
    if link:
        line += f"\n      {link}"
    return line


class HunterGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("WhatsApp IP Hunter")
        self.root.geometry("1180x640")
        self.root.minsize(900, 480)

        self.interfaces: Dict[str, str] = {}
        self.worker: Optional[threading.Thread] = None
        self.engine: Optional[PacketCaptureEngine] = None
        self.stop_event = threading.Event()
        self._capture_end = 0.0
        self._closing = False

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.refresh_interfaces()
        self._tick()

    def _on_close(self):
        self._closing = True
        self.stop_event.set()
        if self.engine:
            self.engine.stop_capture()
        self.root.destroy()

    def _post(self, fn, *args):
        if self._closing:
            return
        try:
            self.root.after(0, fn, *args)
        except (RuntimeError, tk.TclError):
            pass

    def _build_ui(self):
        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")

        ttk.Label(top, text="Interface:").pack(side="left")
        self.iface_var = tk.StringVar()
        self.iface_box = ttk.Combobox(top, textvariable=self.iface_var, state="readonly", width=70)
        self.iface_box.pack(side="left", padx=(4, 6))

        ttk.Button(top, text="Refresh", command=self.refresh_interfaces, width=8).pack(side="left", padx=2)

        ttk.Label(top, text="Seconds:").pack(side="left", padx=(14, 2))
        self.seconds_var = tk.IntVar(value=CAPTURE_TIMEOUT)
        ttk.Spinbox(top, from_=5, to=300, width=5, textvariable=self.seconds_var).pack(side="left")

        self.start_btn = ttk.Button(top, text="Start Capture", command=self.start_capture, width=14)
        self.start_btn.pack(side="left", padx=(14, 2))
        self.stop_btn = ttk.Button(top, text="Stop", command=self.stop_capture, width=8, state="disabled")
        self.stop_btn.pack(side="left")

        self.status_var = tk.StringVar(value="Select an interface. Run as Administrator for Npcap capture.")
        ttk.Label(self.root, textvariable=self.status_var, padding=(8, 2)).pack(fill="x")

        blocks = ttk.Frame(self.root, padding=8)
        blocks.pack(fill="both", expand=True)
        for col in range(3):
            blocks.columnconfigure(col, weight=1, uniform="blocks")
        blocks.rowconfigure(0, weight=1)

        self.sender_text = self._make_block(blocks, 0, "SENDER (your side)", "blue")
        self.infra_text = self._make_block(blocks, 1, "META & OTHER INFRASTRUCTURE", "orange red")
        self.receiver_text = self._make_block(blocks, 2, "RECEIVER (target candidates)", "green")

    def _make_block(self, parent, col: int, title: str, color: str) -> tk.Text:
        frame = ttk.LabelFrame(parent, text=title, padding=4)
        frame.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 6, 0))
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        text = tk.Text(frame, wrap="word", state="disabled", font=("Consolas", 10))
        scroll = ttk.Scrollbar(frame, command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        text.tag_configure("head", foreground=color, font=("Consolas", 10, "bold"))
        return text

    def refresh_interfaces(self):
        try:
            self.interfaces = PacketCaptureEngine.get_available_interfaces()
        except Exception as e:
            self.status_var.set(f"Interface enumeration failed: {e}")
            return
        keys = list(self.interfaces.keys())
        self.iface_box["values"] = [f"{k}  -  {self.interfaces[k]}" for k in keys]
        best = select_best_interface(self.interfaces)
        if best in keys:
            self.iface_var.set(f"{best}  -  {self.interfaces[best]}")
        elif keys:
            self.iface_var.set(self.iface_box["values"][0])

    def _selected_interface(self) -> Optional[str]:
        value = self.iface_var.get()
        key = value.split("  -  ")[0].strip()
        return key if key in self.interfaces else None

    def start_capture(self):
        iface = self._selected_interface()
        if not iface:
            self.status_var.set("Pick a network interface first.")
            return
        try:
            seconds = max(5, int(self.seconds_var.get()))
        except (tk.TclError, ValueError):
            self.status_var.set("Seconds must be a whole number.")
            return

        self.stop_event.clear()
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.iface_box.config(state="disabled")
        for widget in (self.sender_text, self.infra_text, self.receiver_text):
            self._set_text(widget, ["capturing..."])

        self._capture_end = time.time() + seconds
        self.worker = threading.Thread(target=self._run_capture, args=(iface, seconds), daemon=True)
        self.worker.start()

    def stop_capture(self):
        self.stop_event.set()
        if self.engine:
            self.engine.stop_capture()

    def _run_capture(self, iface: str, seconds: int):
        try:
            engine = PacketCaptureEngine(iface)
            self.engine = engine
            engine.start_capture(duration=seconds)
            while engine.capture_thread and engine.capture_thread.is_alive():
                if self.stop_event.is_set():
                    engine.stop_capture()
                    break
                time.sleep(0.2)
            engine.stop_capture()

            breakdown = engine.get_role_breakdown()
            total = len(engine.packets)
            stun = len(engine.get_stun_packets())

            from src.ip_extractor import IPExtractor
            extractor = IPExtractor()
            candidates = (set(breakdown["receiver"]) | set(breakdown["sender"])
                          | set(breakdown["infrastructure"]))
            public_ips = [ip for ip in candidates
                          if extractor.classify_ip(ip) != "private"]
            geo = self._lookup_geo(public_ips)

            self._post(self._populate, breakdown, geo, total, stun, None)
        except Exception as e:
            self._post(self._populate, None, None, 0, 0, str(e))

    @staticmethod
    def _lookup_geo(ips: List[str]) -> Dict[str, Dict]:
        if not ips:
            return {}
        from src.geolocation import GeoLocationService

        async def run():
            svc = GeoLocationService()
            try:
                return await svc.lookup_bulk(ips[:20])
            finally:
                await svc.close()

        try:
            return asyncio.run(run())
        except Exception:
            return {}

    def _populate(self, breakdown, geo, total: int, stun: int, error):
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.iface_box.config(state="readonly")
        self.engine = None
        self._capture_end = 0.0

        if error:
            self.status_var.set(f"Capture failed: {error}")
            return

        geo = geo or {}
        self.status_var.set(
            f"Done. {total} packets captured, {stun} STUN. "
            f"Receiver candidates: {len(breakdown['receiver'])}. "
            "If empty, the call was relayed by Meta (privacy protection on) or ran on another adapter."
        )

        sender_lines = [_geo_line(ip, geo.get(ip)) for ip in breakdown["sender"]] or ["-"]
        infra_lines = []
        for ip in breakdown["infrastructure"]:
            res = geo.get(ip)
            if res and "error" not in res:
                place, _ = place_text(res)
                infra_lines.append(f"{ip}  ({place or 'location n/a'})")
            else:
                infra_lines.append(ip)
        infra_lines = infra_lines or ["-"]
        receiver_lines = [_geo_line(ip, geo.get(ip)) for ip in breakdown["receiver"]] or [
            "none found - peer IP not exposed in this capture"
        ]

        self._set_text(self.sender_text, ["Sender addresses", ""] + sender_lines)
        self._set_text(self.infra_text, ["Meta / corporate infrastructure", ""] + infra_lines)
        self._set_text(self.receiver_text, ["Receiver candidates", ""] + receiver_lines)

    @staticmethod
    def _set_text(widget: tk.Text, lines: List[str]):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        for i, line in enumerate(lines):
            widget.insert("end", line + "\n")
            if i == 0:
                widget.tag_add("head", f"{i + 1}.0", f"{i + 1}.end")
        widget.config(state="disabled")

    def _tick(self):
        if self._closing:
            return
        if self._capture_end:
            remaining = max(0, int(self._capture_end - time.time()))
            if remaining:
                self.status_var.set(f"Capturing... {remaining}s remaining. Place the call now.")
            else:
                self._capture_end = 0.0
        self.root.after(300, self._tick)


def launch():
    root = tk.Tk()
    try:
        ttk.Style().theme_use("clam")
    except tk.TclError:
        pass
    HunterGUI(root)
    root.mainloop()


if __name__ == "__main__":
    launch()
