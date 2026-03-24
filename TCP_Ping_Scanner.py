import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import socket
import time
import threading
import queue
import ipaddress
import tempfile
import os
import json
from pathlib import Path
from datetime import datetime
from typing import List, Optional

# ─────────────────────────── PALETTE ────────────────────────────
BG       = "#0f172a"
CARD     = "#1e293b"
INPUT_BG = "#0d1526"
BORDER   = "#334155"
TXT      = "#e2e8f0"
DIM      = "#94a3b8"
ACCENT   = "#3b82f6"
PURPLE   = "#8b5cf6"
GREEN    = "#22c55e"
ORANGE   = "#f97316"
RED      = "#ef4444"

DEFAULT_PORTS = "443, 8443, 2053, 2083, 2087, 2096, 80, 8080, 8880, 2052, 2082, 2086, 2095"


# ─────────────────────────── TCP TEST ────────────────────────────
def tcping(ip: str, port: int, timeout: float, attempts: int, stop_event: threading.Event) -> int:
    times = []
    for _ in range(attempts):
        if stop_event.is_set():
            return 9999

        t0 = time.time()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                times.append(int((time.time() - t0) * 1000))
        except Exception:
            pass

    return sum(times) // len(times) if times else 9999


# ─────────────────────────── HELPERS ─────────────────────────────
def parse_ports(raw: str) -> List[int]:
    ports = []
    seen = set()

    for token in raw.replace(",", " ").replace("\n", " ").split():
        try:
            p = int(token.strip())
            if 1 <= p <= 65535 and p not in seen:
                seen.add(p)
                ports.append(p)
        except ValueError:
            pass

    return ports


def apply_theme(root: tk.Tk):
    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure(".",
        background=BG, foreground=TXT,
        fieldbackground=INPUT_BG,
        troughcolor=BORDER, bordercolor=BORDER,
        font=("Consolas", 10),
    )
    s.configure("TFrame", background=BG)
    s.configure("TLabel", background=BG, foreground=TXT)
    s.configure("TSeparator", background=BORDER)
    s.configure("Horizontal.TProgressbar",
        troughcolor=BORDER, background=ACCENT, thickness=6, borderwidth=0)
    s.configure("Treeview",
        background="#141e30", foreground=TXT, fieldbackground="#141e30",
        rowheight=24, borderwidth=0, font=("Consolas", 10))
    s.configure("Treeview.Heading",
        background=CARD, foreground=DIM,
        font=("Consolas", 9, "bold"), relief="flat", borderwidth=0)
    s.map("Treeview",
        background=[("selected", "#1d4ed8")],
        foreground=[("selected", "white")])
    s.map("Treeview.Heading", background=[("active", BORDER)])
    s.configure("Vertical.TScrollbar",
        background=BORDER, troughcolor=BG, arrowcolor=DIM,
        borderwidth=0, width=10)
    root.configure(bg=BG)


def make_card(parent, title: str):
    outer = tk.Frame(parent, bg=BORDER)
    inner = tk.Frame(outer, bg=CARD)
    inner.pack(fill="both", expand=True, padx=1, pady=1)

    tk.Label(
        inner, text=title, bg=CARD, fg=PURPLE,
        font=("Consolas", 9, "bold"), padx=10, pady=6, anchor="w"
    ).pack(fill="x")

    tk.Frame(inner, bg=BORDER, height=1).pack(fill="x")

    body = tk.Frame(inner, bg=CARD, padx=10, pady=8)
    body.pack(fill="both", expand=True)
    return outer, body


def mk_entry(parent, var=None, width=10, height=1):
    if height == 1:
        e = tk.Entry(
            parent,
            textvariable=var,
            width=width,
            bg=INPUT_BG,
            fg=TXT,
            insertbackground=TXT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=("Consolas", 10)
        )
    else:
        e = tk.Text(
            parent,
            width=width,
            height=height,
            bg=INPUT_BG,
            fg=TXT,
            insertbackground=TXT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=("Consolas", 10),
            wrap="word"
        )
    return e


def mk_btn(parent, text, cmd, bg=BORDER, fg=TXT, padx=12, pady=5):
    return tk.Button(
        parent,
        text=text,
        command=cmd,
        bg=bg,
        fg=fg,
        activebackground=ACCENT,
        activeforeground="white",
        relief="flat",
        cursor="hand2",
        font=("Consolas", 10, "bold"),
        padx=padx,
        pady=pady
    )


# ═════════════════════════ MAIN APP ══════════════════════════════
class TCPScannerApp:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("TCP Ping Scanner")
        self.root.geometry("1120x840")
        self.root.minsize(900, 680)
        self.root.resizable(True, True)
        apply_theme(self.root)

        # Settings
        self.v_file     = tk.StringVar(value="ips.txt")
        self.v_timeout  = tk.StringVar(value="3.0")
        self.v_workers  = tk.StringVar(value="100")
        self.v_attempts = tk.StringVar(value="2")

        # Runtime counters
        self.results = []
        self.total_tasks = 0
        self.processed_tasks = 0
        self.ok_count = 0
        self.fail_count = 0
        self.total_ips = 0

        # Queues / threads
        self.rq = queue.Queue()
        self.task_queue = None
        self.producer_thread = None
        self.worker_threads = []

        # Scan state
        self.scan_running = False
        self.scan_paused = False
        self.stop_requested = False
        self.pause_event = threading.Event()
        self.stop_event = threading.Event()

        # UI / row state
        self._row_idx = 0

        # File / resume state
        self.cache_path: Optional[str] = None
        self.state_file = Path("scan_state.json")
        self.working_ips_file = None
        self.working_ip_ports_file = None
        self.seen_working_ips = set()
        self.seen_working_ip_ports = set()

        # Resume cursor:
        # cursor_task_index = next task index to enqueue from disk cache
        # task index order:
        #   ip0:port0, ip0:port1, ...
        #   ip1:port0, ip1:port1, ...
        self.cursor_task_index = 0
        self.ports_in_scan = []
        self.resume_mode = False
        self.input_was_expanded_this_run = False

        self._build()
        self._update_resume_button_state()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.mainloop()

    # ─────────────────────────────────────────────────
    # BUILD UI
    # ─────────────────────────────────────────────────
    def _build(self):
        wrap = tk.Frame(self.root, bg=BG, padx=18, pady=14)
        wrap.pack(fill="both", expand=True)

        hdr = tk.Frame(wrap, bg=BG)
        hdr.pack(fill="x", pady=(0, 10))
        tk.Label(
            hdr,
            text="⚡  TCP Ping Scanner",
            bg=BG,
            fg=ACCENT,
            font=("Consolas", 20, "bold")
        ).pack(side="left")
        tk.Label(
            hdr,
            text="   CIDR + multi-port  •  queue-based  •  live save  •  resumable",
            bg=BG,
            fg=DIM,
            font=("Consolas", 9)
        ).pack(side="left", pady=4)

        tk.Frame(wrap, bg=BORDER, height=1).pack(fill="x", pady=(0, 12))

        top = tk.Frame(wrap, bg=BG)
        top.pack(fill="x", pady=(0, 10))

        fo, fb = make_card(top, "  📂  SOURCE FILE")
        fo.pack(side="left", fill="both", expand=True, padx=(0, 6))
        self._build_file_section(fb)

        po, pb = make_card(top, "  🔌  PORTS")
        po.pack(side="left", fill="both", expand=True, padx=(6, 6))
        self._build_ports_section(pb)

        so, sb = make_card(top, "  ⚙️  SETTINGS")
        so.pack(side="left", fill="both", expand=True, padx=(6, 0))
        self._build_settings_section(sb)

        bar = tk.Frame(wrap, bg=BG)
        bar.pack(fill="x", pady=(0, 8))

        self.btn_start = mk_btn(bar, "▶  Start Scan", self.start_scan,
                                bg=ACCENT, fg="white", padx=18, pady=7)
        self.btn_start.pack(side="left", padx=(0, 8))

        self.btn_resume_saved = mk_btn(bar, "↺  Resume Saved", self.resume_saved_scan,
                                       bg="#1a3050", fg=ACCENT, padx=14, pady=7)
        self.btn_resume_saved.pack(side="left", padx=(0, 8))

        self.btn_pause = mk_btn(bar, "⏸  Pause", self.pause_scan,
                                bg=ORANGE, fg="white", padx=14, pady=7)
        self.btn_pause.pack(side="left", padx=(0, 8))
        self.btn_pause.config(state="disabled")

        self.btn_resume = mk_btn(bar, "⏵  Resume", self.resume_scan,
                                 bg=GREEN, fg="white", padx=14, pady=7)
        self.btn_resume.pack(side="left", padx=(0, 8))
        self.btn_resume.config(state="disabled")

        self.btn_stop = mk_btn(bar, "■  Stop", self.stop_scan,
                               bg=RED, fg="white", padx=14, pady=7)
        self.btn_stop.pack(side="left", padx=(0, 16))
        self.btn_stop.config(state="disabled")

        mk_btn(bar, "✕  Clear", self.clear_results,
               padx=12, pady=7).pack(side="left", padx=(0, 16))

        self.lbl_status = tk.Label(
            bar,
            text="Ready — load a file and press Start",
            bg=BG, fg=DIM, font=("Consolas", 10)
        )
        self.lbl_status.pack(side="left")

        self.progress = ttk.Progressbar(
            wrap,
            mode="determinate",
            style="Horizontal.TProgressbar"
        )
        self.progress.pack(fill="x", pady=(0, 10))

        ro, rb = make_card(wrap, "  📋  RESULTS  ( IP  •  Port  •  Ping  •  Status )")
        ro.pack(fill="both", expand=True)
        self._build_tree(rb)

        tk.Label(
            wrap,
            text="Live files: working_ips.txt (unique IPs) • working_ips_ports.txt (ip:port pairs) • state file: scan_state.json",
            bg=BG, fg=DIM, font=("Consolas", 8)
        ).pack(pady=(6, 0))

    def _build_file_section(self, body):
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x", pady=2)

        tk.Label(
            row, text="File:", bg=CARD, fg=DIM,
            font=("Consolas", 9), width=5, anchor="e"
        ).pack(side="left", padx=(0, 6))

        mk_entry(row, self.v_file, width=26).pack(side="left", padx=(0, 6))

        mk_btn(
            row, "Browse", self.browse_file,
            bg="#1a3050", fg=ACCENT, padx=8, pady=3
        ).pack(side="left")

        tk.Label(
            body,
            text="Plain IP or CIDR per line.\n# lines are ignored.",
            bg=CARD, fg=DIM, font=("Consolas", 8), justify="left"
        ).pack(anchor="w", pady=(8, 0))

    def _build_ports_section(self, body):
        tk.Label(
            body,
            text="One port per line, or comma-separated:",
            bg=CARD, fg=DIM, font=("Consolas", 8)
        ).pack(anchor="w", pady=(0, 4))

        self.ports_text = mk_entry(body, width=22, height=6)
        self.ports_text.pack(fill="x")

        default_lines = "\n".join(DEFAULT_PORTS.replace(" ", "").split(","))
        self.ports_text.insert("1.0", default_lines)

        hint = tk.Frame(body, bg=CARD)
        hint.pack(fill="x", pady=(4, 0))
        tk.Label(
            hint,
            text="Duplicates are ignored.",
            bg=CARD, fg=DIM, font=("Consolas", 8)
        ).pack(side="left")

    def _build_settings_section(self, body):
        fields = [
            ("Timeout (s)", self.v_timeout,  "Socket timeout per attempt"),
            ("Concurrency", self.v_workers,  "Worker threads"),
            ("Attempts/IP", self.v_attempts, "Tries per IP:port; average used"),
        ]

        grid = tk.Frame(body, bg=CARD)
        grid.pack(fill="x", pady=2)

        for i, (label, var, hint) in enumerate(fields):
            tk.Label(
                grid,
                text=label + ":",
                bg=CARD,
                fg=DIM,
                font=("Consolas", 9),
                anchor="e",
                width=13
            ).grid(row=i, column=0, sticky="e", padx=(0, 6), pady=5)

            mk_entry(grid, var, width=7).grid(row=i, column=1, sticky="w", padx=(0, 8), pady=5)

            tk.Label(
                grid,
                text=hint,
                bg=CARD,
                fg="#475569",
                font=("Consolas", 8)
            ).grid(row=i, column=2, sticky="w")

    def _build_tree(self, body):
        frame = tk.Frame(body, bg=CARD)
        frame.pack(fill="both", expand=True)

        cols = ("IP Address", "Port", "Ping (ms)", "Status")
        self.tree = ttk.Treeview(frame, columns=cols, show="headings")

        self.tree.heading("IP Address", text="IP Address", anchor="w")
        self.tree.heading("Port", text="Port", anchor="center")
        self.tree.heading("Ping (ms)", text="Ping (ms)", anchor="center")
        self.tree.heading("Status", text="Status", anchor="center")

        self.tree.column("IP Address", width=280, anchor="w", stretch=True)
        self.tree.column("Port", width=80, anchor="center", stretch=False)
        self.tree.column("Ping (ms)", width=120, anchor="center", stretch=False)
        self.tree.column("Status", width=130, anchor="center", stretch=False)

        self.tree.tag_configure("ok", background="#0a2318", foreground="#4ade80")
        self.tree.tag_configure("ok_alt", background="#0d2b1e", foreground="#4ade80")
        self.tree.tag_configure("fail", background="#2c1010", foreground="#f87171")
        self.tree.tag_configure("fail_alt", background="#320d0d", foreground="#f87171")

        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)

        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.lbl_count = tk.Label(
            body,
            text="",
            bg=CARD,
            fg=DIM,
            font=("Consolas", 9),
            anchor="w"
        )
        self.lbl_count.pack(fill="x", pady=(5, 0))

    # ─────────────────────────────────────────────────
    # BASIC HELPERS
    # ─────────────────────────────────────────────────
    def browse_file(self):
        f = filedialog.askopenfilename(
            title="Select IP / CIDR list",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if f:
            self.v_file.set(f)

    def _get_ports(self) -> List[int]:
        raw = self.ports_text.get("1.0", "end")
        ports = parse_ports(raw)
        if not ports:
            messagebox.showerror(
                "No ports",
                "No valid ports found.\nEnter at least one port (1–65535)."
            )
        return ports

    def _set_status(self, msg: str, color: str = DIM):
        self.lbl_status.config(text=msg, fg=color)

    def _update_resume_button_state(self):
        if self.state_file.exists() and not self.scan_running:
            self.btn_resume_saved.config(state="normal")
        else:
            self.btn_resume_saved.config(state="disabled")

    def clear_results(self, keep_status=False):
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.results.clear()
        self._row_idx = 0
        self.progress["value"] = 0
        self.lbl_count.config(text="")

        if not keep_status:
            self._set_status("Ready — load a file and press Start", DIM)

    # ─────────────────────────────────────────────────
    # OUTPUT / STATE FILES
    # ─────────────────────────────────────────────────
    def _close_output_files(self):
        for fh in (self.working_ips_file, self.working_ip_ports_file):
            try:
                if fh:
                    fh.flush()
                    fh.close()
            except Exception:
                pass
        self.working_ips_file = None
        self.working_ip_ports_file = None

    def _cleanup_temp_cache(self):
        if self.cache_path:
            try:
                if os.path.exists(self.cache_path):
                    os.remove(self.cache_path)
            except Exception:
                pass
            self.cache_path = None

    def _save_checkpoint(self):
        if not self.cache_path or not self.ports_in_scan:
            return

        state = {
            "version": 1,
            "saved_at": datetime.now().isoformat(timespec="seconds"),
            "input_file": self.v_file.get(),
            "cache_path": self.cache_path,
            "timeout": self.v_timeout.get(),
            "workers": self.v_workers.get(),
            "attempts": self.v_attempts.get(),
            "ports": self.ports_in_scan,
            "cursor_task_index": self.cursor_task_index,
            "processed_tasks": self.processed_tasks,
            "total_tasks": self.total_tasks,
            "ok_count": self.ok_count,
            "fail_count": self.fail_count,
            "total_ips": self.total_ips,
            "seen_working_ips": sorted(self.seen_working_ips),
            "seen_working_ip_ports": sorted(self.seen_working_ip_ports),
        }

        tmp = self.state_file.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        os.replace(tmp, self.state_file)
        self._update_resume_button_state()

    def _load_checkpoint(self):
        if not self.state_file.exists():
            return None
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def _delete_checkpoint(self):
        try:
            if self.state_file.exists():
                self.state_file.unlink()
        except Exception:
            pass
        self._update_resume_button_state()

    # ─────────────────────────────────────────────────
    # CACHE BUILD
    # ─────────────────────────────────────────────────
    def _build_target_cache(self) -> int:
        input_path = self.v_file.get()

        try:
            src = open(input_path, "r", encoding="utf-8")
        except FileNotFoundError:
            messagebox.showerror(
                "File not found",
                f"Cannot open:\n{input_path}\n\nUse Browse to locate the file."
            )
            return 0
        except Exception as e:
            messagebox.showerror("Read error", str(e))
            return 0

        fd, cache_path = tempfile.mkstemp(prefix="tcp_targets_", suffix=".tmp", dir=".")
        os.close(fd)

        total_ips = 0
        seen = set()

        try:
            with src, open(cache_path, "w", encoding="utf-8") as cache:
                for raw_line in src:
                    if self.stop_event.is_set():
                        break

                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue

                    if "/" in line:
                        try:
                            net = ipaddress.IPv4Network(line, strict=False)
                            for addr in net.hosts():
                                s = str(addr)
                                if s not in seen:
                                    seen.add(s)
                                    cache.write(s + "\n")
                                    total_ips += 1
                        except ValueError:
                            pass
                    else:
                        try:
                            ipaddress.IPv4Address(line)
                            if line not in seen:
                                seen.add(line)
                                cache.write(line + "\n")
                                total_ips += 1
                        except ValueError:
                            pass
        except Exception as e:
            try:
                os.remove(cache_path)
            except Exception:
                pass
            messagebox.showerror("Cache build failed", str(e))
            return 0

        self.cache_path = cache_path
        self.input_was_expanded_this_run = True
        return total_ips

    # ─────────────────────────────────────────────────
    # RUNTIME RESET
    # ─────────────────────────────────────────────────
    def _reset_runtime_state(self):
        self.results.clear()
        self.total_tasks = 0
        self.processed_tasks = 0
        self.ok_count = 0
        self.fail_count = 0
        self.total_ips = 0

        self._row_idx = 0
        self.rq = queue.Queue()
        self.task_queue = None

        self.scan_running = False
        self.scan_paused = False
        self.stop_requested = False

        self.pause_event = threading.Event()
        self.stop_event = threading.Event()

        self.producer_thread = None
        self.worker_threads = []

        self.seen_working_ips = set()
        self.seen_working_ip_ports = set()

        self.cursor_task_index = 0
        self.ports_in_scan = []
        self.resume_mode = False
        self.input_was_expanded_this_run = False

        self._close_output_files()
        self._cleanup_temp_cache()

    # ─────────────────────────────────────────────────
    # START / RESUME / PAUSE / STOP
    # ─────────────────────────────────────────────────
    def start_scan(self):
        if self.scan_running:
            return

        ports = self._get_ports()
        if not ports:
            return

        try:
            timeout = float(self.v_timeout.get())
            workers = int(self.v_workers.get())
            attempts = int(self.v_attempts.get())
        except ValueError:
            messagebox.showerror(
                "Bad settings",
                "Workers/Attempts must be integers.\nTimeout must be a decimal number."
            )
            return

        if not (1 <= workers <= 2000):
            messagebox.showerror("Bad concurrency", "Workers must be 1–2000.")
            return

        if not (1 <= attempts <= 10):
            messagebox.showerror("Bad attempts", "Attempts must be 1–10.")
            return

        self.clear_results(keep_status=True)
        self._reset_runtime_state()

        self._set_status("Building target cache file…", ORANGE)
        self.root.update_idletasks()

        total_ips = self._build_target_cache()
        if total_ips <= 0:
            self._cleanup_after_stop(delete_state=False, delete_cache=True)
            messagebox.showwarning("No targets", "No valid IPs or CIDR ranges found.")
            return

        self.total_ips = total_ips
        self.ports_in_scan = ports
        self.cursor_task_index = 0
        self.total_tasks = total_ips * len(ports)
        self.progress.config(maximum=self.total_tasks, value=0)

        try:
            self.working_ips_file = open("working_ips.txt", "w", encoding="utf-8", buffering=1)
            self.working_ip_ports_file = open("working_ips_ports.txt", "w", encoding="utf-8", buffering=1)
        except Exception as e:
            self._cleanup_after_stop(delete_state=False, delete_cache=True)
            messagebox.showerror("Output file error", str(e))
            return

        self._start_threads(timeout, workers, attempts)

        self._set_status(
            f"Scanning {total_ips:,} IPs × {len(ports)} ports = {self.total_tasks:,} tasks …",
            ORANGE
        )

    def resume_saved_scan(self):
        if self.scan_running:
            return

        state = self._load_checkpoint()
        if not state:
            messagebox.showinfo("No saved scan", "No saved paused scan was found.")
            self._update_resume_button_state()
            return

        cache_path = state.get("cache_path")
        if not cache_path or not os.path.exists(cache_path):
            messagebox.showerror(
                "Cannot resume",
                "Saved scan state exists, but the cache file is missing."
            )
            return

        try:
            timeout = float(state.get("timeout", "3.0"))
            workers = int(state.get("workers", "100"))
            attempts = int(state.get("attempts", "2"))
        except Exception:
            messagebox.showerror("Cannot resume", "Saved scan settings are invalid.")
            return

        self.clear_results(keep_status=True)
        self._reset_runtime_state()

        self.cache_path = cache_path
        self.resume_mode = True
        self.input_was_expanded_this_run = False

        self.v_file.set(state.get("input_file", "ips.txt"))
        self.v_timeout.set(str(state.get("timeout", "3.0")))
        self.v_workers.set(str(state.get("workers", "100")))
        self.v_attempts.set(str(state.get("attempts", "2")))

        self.ports_in_scan = list(state.get("ports", []))
        if not self.ports_in_scan:
            messagebox.showerror("Cannot resume", "Saved scan has no port list.")
            return

        self.cursor_task_index = int(state.get("cursor_task_index", 0))
        self.processed_tasks = int(state.get("processed_tasks", 0))
        self.total_tasks = int(state.get("total_tasks", 0))
        self.ok_count = int(state.get("ok_count", 0))
        self.fail_count = int(state.get("fail_count", 0))
        self.total_ips = int(state.get("total_ips", 0))
        self.seen_working_ips = set(state.get("seen_working_ips", []))
        self.seen_working_ip_ports = set(state.get("seen_working_ip_ports", []))

        self.progress.config(maximum=self.total_tasks, value=self.processed_tasks)
        self.lbl_count.config(
            text=f"  {self.ok_count:,} working  •  {self.fail_count:,} failed  •  {self.processed_tasks:,} / {self.total_tasks:,} tasks"
        )

        try:
            self.working_ips_file = open("working_ips.txt", "a", encoding="utf-8", buffering=1)
            self.working_ip_ports_file = open("working_ips_ports.txt", "a", encoding="utf-8", buffering=1)
        except Exception as e:
            messagebox.showerror("Output file error", str(e))
            return

        self._start_threads(timeout, workers, attempts)

        self._set_status(
            f"Resuming saved scan at task {self.cursor_task_index:,} / {self.total_tasks:,} …",
            ORANGE
        )

    def _start_threads(self, timeout: float, workers: int, attempts: int):
        self.task_queue = queue.Queue(maxsize=max(1000, workers * 20))
        self.pause_event.set()
        self.stop_event.clear()
        self.scan_running = True
        self.scan_paused = False
        self.stop_requested = False

        self.btn_start.config(state="disabled")
        self.btn_resume_saved.config(state="disabled")
        self.btn_pause.config(state="normal")
        self.btn_resume.config(state="disabled")
        self.btn_stop.config(state="normal")

        self.producer_thread = threading.Thread(
            target=self._producer,
            args=(self.ports_in_scan,),
            daemon=True
        )
        self.producer_thread.start()

        self.worker_threads = []
        for _ in range(workers):
            t = threading.Thread(
                target=self._worker,
                args=(timeout, attempts),
                daemon=True
            )
            t.start()
            self.worker_threads.append(t)

        self.root.after(150, self._poll)

    def pause_scan(self):
        if not self.scan_running or self.scan_paused:
            return

        self.scan_paused = True
        self.pause_event.clear()
        self._save_checkpoint()

        self.btn_pause.config(state="disabled")
        self.btn_resume.config(state="normal")

        self._set_status("Paused — progress saved", ORANGE)

    def resume_scan(self):
        if not self.scan_running or not self.scan_paused:
            return

        self.scan_paused = False
        self.pause_event.set()

        self.btn_pause.config(state="normal")
        self.btn_resume.config(state="disabled")

        self._set_status("Resumed", ORANGE)

    def stop_scan(self):
        if not self.scan_running:
            return

        self.stop_requested = True
        self.stop_event.set()
        self.pause_event.set()

        self._set_status("Stopping…", RED)
        self.btn_pause.config(state="disabled")
        self.btn_resume.config(state="disabled")
        self.btn_stop.config(state="disabled")

    # ─────────────────────────────────────────────────
    # PRODUCER / WORKER
    # ─────────────────────────────────────────────────
    def _producer(self, ports: List[int]):
        ports_count = len(ports)
        sent_count = 0

        try:
            with open(self.cache_path, "r", encoding="utf-8") as fh:
                for line_no, line in enumerate(fh):
                    if self.stop_event.is_set():
                        break

                    ip = line.strip()
                    if not ip:
                        continue

                    for port_idx, port in enumerate(ports):
                        global_task_index = line_no * ports_count + port_idx

                        if global_task_index < self.cursor_task_index:
                            continue

                        if self.stop_event.is_set():
                            break

                        self.pause_event.wait()
                        if self.stop_event.is_set():
                            break

                        placed = False
                        while not placed and not self.stop_event.is_set():
                            try:
                                self.task_queue.put((ip, port), timeout=0.2)
                                placed = True
                                sent_count += 1
                                self.cursor_task_index = global_task_index + 1
                            except queue.Full:
                                continue
        finally:
            if self.task_queue is not None:
                for _ in range(len(self.worker_threads)):
                    inserted = False
                    while not inserted:
                        try:
                            self.task_queue.put(None, timeout=0.2)
                            inserted = True
                        except queue.Full:
                            if self.stop_event.is_set():
                                continue

    def _worker(self, timeout: float, attempts: int):
        while not self.stop_event.is_set():
            try:
                item = self.task_queue.get(timeout=0.2)
            except queue.Empty:
                continue

            if item is None:
                self.task_queue.task_done()
                break

            self.pause_event.wait()

            if self.stop_event.is_set():
                self.task_queue.task_done()
                break

            ip, port = item
            ping = tcping(ip, port, timeout, attempts, self.stop_event)
            self.rq.put((ip, port, ping))
            self.task_queue.task_done()

    # ─────────────────────────────────────────────────
    # POLL / LIVE SAVE
    # ─────────────────────────────────────────────────
    def _write_live_result(self, ip: str, port: int):
        try:
            ip_port = f"{ip}:{port}"

            if ip_port not in self.seen_working_ip_ports:
                self.seen_working_ip_ports.add(ip_port)
                if self.working_ip_ports_file:
                    self.working_ip_ports_file.write(ip_port + "\n")
                    self.working_ip_ports_file.flush()

            if ip not in self.seen_working_ips:
                self.seen_working_ips.add(ip)
                if self.working_ips_file:
                    self.working_ips_file.write(ip + "\n")
                    self.working_ips_file.flush()
        except Exception:
            pass

    def _insert_row(self, ip: str, port: int, ping: int):
        alt = (self._row_idx % 2 == 1)
        self._row_idx += 1

        if ping < 9999:
            tag = "ok_alt" if alt else "ok"
            p_str = f"{ping} ms"
            status = "✔  Working"
        else:
            tag = "fail_alt" if alt else "fail"
            p_str = "Timeout"
            status = "✘  Failed"

        self.tree.insert("", "end", values=(ip, port, p_str, status), tags=(tag,))
        kids = self.tree.get_children()
        if kids:
            self.tree.see(kids[-1])

    def _is_scan_finished(self) -> bool:
        producer_done = (self.producer_thread is None) or (not self.producer_thread.is_alive())
        workers_done = all(not t.is_alive() for t in self.worker_threads) if self.worker_threads else True
        result_queue_empty = self.rq.empty()
        return producer_done and workers_done and result_queue_empty

    def _poll(self):
        batch = 300
        count = 0

        while count < batch:
            try:
                ip, port, ping = self.rq.get_nowait()
            except queue.Empty:
                break

            self.results.append((ip, port, ping))
            self.processed_tasks += 1

            if ping < 9999:
                self.ok_count += 1
                self._write_live_result(ip, port)
            else:
                self.fail_count += 1

            self._insert_row(ip, port, ping)
            count += 1

        self.progress["value"] = self.processed_tasks

        state_label = "Paused" if self.scan_paused else "Scanning"
        self._set_status(
            f"{state_label}  {self.processed_tasks:,} / {self.total_tasks:,} tasks  —  {self.ok_count:,} working …",
            ORANGE if not self.stop_requested else RED
        )
        self.lbl_count.config(
            text=f"  {self.ok_count:,} working  •  {self.fail_count:,} failed  •  {self.processed_tasks:,} / {self.total_tasks:,} tasks"
        )

        if self.processed_tasks and self.processed_tasks % 500 == 0:
            self._save_checkpoint()

        finished = self._is_scan_finished()
        if finished:
            self._finish()
        else:
            self.root.after(150, self._poll)

    # ─────────────────────────────────────────────────
    # FINISH / CLEANUP
    # ─────────────────────────────────────────────────
    def _cleanup_after_stop(self, delete_state: bool, delete_cache: bool):
        self._close_output_files()

        if delete_cache:
            self._cleanup_temp_cache()

        if delete_state:
            self._delete_checkpoint()

        self.scan_running = False
        self.scan_paused = False

        self.btn_start.config(state="normal")
        self.btn_pause.config(state="disabled")
        self.btn_resume.config(state="disabled")
        self.btn_stop.config(state="disabled")
        self._update_resume_button_state()

    def _finish(self):
        self.scan_running = False
        self.scan_paused = False

        self.btn_start.config(state="normal")
        self.btn_pause.config(state="disabled")
        self.btn_resume.config(state="disabled")
        self.btn_stop.config(state="disabled")

        if self.stop_requested:
            # Keep checkpoint + cache so user can resume later.
            self._save_checkpoint()
            self._close_output_files()

            self._set_status(
                f"Stopped — processed {self.processed_tasks:,} / {self.total_tasks:,} tasks  •  progress saved",
                RED
            )
            self.lbl_count.config(
                text=f"  {self.ok_count:,} working  •  {self.fail_count:,} failed  •  {self.processed_tasks:,} processed before stop"
            )
            self._update_resume_button_state()

            messagebox.showinfo(
                "Stopped",
                f"Scan stopped.\n\n"
                f"Processed: {self.processed_tasks:,} tasks\n"
                f"Working: {self.ok_count:,}\n"
                f"Failed: {self.fail_count:,}\n\n"
                f"Progress was saved.\nUse 'Resume Saved' later."
            )
            return

        self._close_output_files()
        self._cleanup_temp_cache()
        self._delete_checkpoint()

        self._set_status(
            f"✔  Done — {self.ok_count:,} / {self.processed_tasks:,} working  •  results saved in real time",
            GREEN
        )
        self.lbl_count.config(
            text=f"  {self.ok_count:,} working  •  {self.fail_count:,} failed  •  {self.processed_tasks:,} total"
        )
        self._update_resume_button_state()

        if self.ok_count == 0:
            messagebox.showinfo(
                "No working pairs",
                "No IP:port combination responded.\nOutput files are empty."
            )
        else:
            messagebox.showinfo(
                "Scan complete",
                f"{self.ok_count:,} working IP:port pairs found across {len(self.seen_working_ips):,} unique IPs.\n\n"
                f"working_ips.txt       → {len(self.seen_working_ips):,} unique IPs\n"
                f"working_ips_ports.txt → {len(self.seen_working_ip_ports):,} ip:port pairs\n\n"
                f"Files were written in real time during the scan."
            )

    # ─────────────────────────────────────────────────
    # WINDOW CLOSE
    # ─────────────────────────────────────────────────
    def on_close(self):
        if self.scan_running:
            # If user closes while paused or running, keep progress resumable.
            self._save_checkpoint()
            self.stop_event.set()
            self.pause_event.set()

        self._close_output_files()
        self.root.destroy()


if __name__ == "__main__":
    TCPScannerApp()
