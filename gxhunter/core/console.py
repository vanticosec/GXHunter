"""GXHunter :: core.console. Saida de terminal com cores e barra de progresso."""

from __future__ import annotations

import os
import sys
import threading
import time
from typing import Optional

_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()


class C:
    RESET = "" if _NO_COLOR else "\033[0m"
    BOLD = "" if _NO_COLOR else "\033[1m"
    DIM = "" if _NO_COLOR else "\033[2m"
    RED = "" if _NO_COLOR else "\033[31m"
    GREEN = "" if _NO_COLOR else "\033[32m"
    YELLOW = "" if _NO_COLOR else "\033[33m"
    BLUE = "" if _NO_COLOR else "\033[34m"
    MAGENTA = "" if _NO_COLOR else "\033[35m"
    CYAN = "" if _NO_COLOR else "\033[36m"
    GREY = "" if _NO_COLOR else "\033[90m"
    BG_RED = "" if _NO_COLOR else "\033[41m"


SEV_COLOR = {
    "critical": C.BG_RED + C.BOLD,
    "high": C.RED + C.BOLD,
    "medium": C.YELLOW,
    "low": C.CYAN,
    "info": C.GREY,
}

BANNER = r"""
   ___  _  _  _  _          _
  / __|\ \/ /| || |_  _ _ _| |_ ___ _ _
 | (_ | >  < | __ | || | ' \  _/ -_) '_|
  \___|/_/\_\|_||_|\_,_|_||_\__\___|_|
"""


class Console:
    def __init__(self, quiet: bool = False, verbose: bool = False):
        self.quiet = quiet
        self.verbose = verbose
        self._lock = threading.Lock()
        self._last_progress = 0.0
        self._progress_active = False

    # --------------------------------------------------------------- basico

    def _w(self, s: str) -> None:
        with self._lock:
            if self._progress_active:
                sys.stdout.write("\r\033[K")
                self._progress_active = False
            sys.stdout.write(s + "\n")
            sys.stdout.flush()

    def banner(self, version: str, target: str, mode: str) -> None:
        if self.quiet:
            return
        self._w(f"{C.CYAN}{BANNER}{C.RESET}"
                f"  {C.BOLD}GXHunter{C.RESET} {C.DIM}v{version}{C.RESET} "
                f"{C.GREY}- GeneXus Object & Endpoint Hunter{C.RESET}\n"
                f"  {C.GREY}alvo{C.RESET}  {C.BOLD}{target}{C.RESET}\n"
                f"  {C.GREY}modo{C.RESET}  {mode}\n")

    def section(self, title: str) -> None:
        if self.quiet:
            return
        self._w(f"\n{C.BOLD}{C.BLUE}== {title}{C.RESET}")

    def step(self, msg: str) -> None:
        if not self.quiet:
            self._w(f"{C.BLUE}[*]{C.RESET} {msg}")

    def ok(self, msg: str) -> None:
        if not self.quiet:
            self._w(f"{C.GREEN}[+]{C.RESET} {msg}")

    def warn(self, msg: str) -> None:
        if not self.quiet:
            self._w(f"{C.YELLOW}[!]{C.RESET} {msg}")

    def err(self, msg: str) -> None:
        self._w(f"{C.RED}[x]{C.RESET} {msg}")

    def detail(self, msg: str) -> None:
        if self.verbose and not self.quiet:
            self._w(f"{C.GREY}    {msg}{C.RESET}")

    def finding(self, sev: str, title: str, target: str) -> None:
        if self.quiet:
            return
        tag = SEV_COLOR.get(sev, "")
        label = {"critical": "CRIT", "high": "HIGH", "medium": "MED ",
                 "low": "LOW ", "info": "INFO"}.get(sev, sev[:4].upper())
        self._w(f"{tag} {label} {C.RESET} {title} {C.GREY}->{C.RESET} {target}")

    # ------------------------------------------------------------ progresso

    def progress(self, done: int, total: int, desc: str = "") -> None:
        if self.quiet or not sys.stdout.isatty():
            return
        now = time.time()
        if done < total and now - self._last_progress < 0.08:
            return
        self._last_progress = now
        width = 26
        frac = done / total if total else 1.0
        filled = int(frac * width)
        bar = "#" * filled + "." * (width - filled)
        with self._lock:
            sys.stdout.write(f"\r\033[K{C.GREY}    [{bar}] {done}/{total} {desc}{C.RESET}")
            sys.stdout.flush()
            self._progress_active = True
        if done >= total:
            with self._lock:
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()
                self._progress_active = False
