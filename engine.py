"""Engine supervision shared by Windows and macOS.

Windows: the app runs without elevation; win_helper.py (started through UAC)
runs sing-box and the WFP kill switch, and this side talks to it over a
loopback socket. macOS: mac_engine.py / mac_helper.py with the same shape.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from windscribe_api import ProxyCreds


class EngineError(Exception):
    pass


@dataclass
class ConnectTarget:
    label: str
    hostnames: list
    creds: ProxyCreds


def app_process_names() -> list:
    names = {os.path.basename(sys.executable).lower(), "python.exe", "pythonw.exe"}
    return sorted(names)


class _RemoteProc:
    """The engine process as seen from the app; stands in for subprocess.Popen in Engine."""

    def __init__(self, run_id: int) -> None:
        self.id = run_id
        self.started, self.done = threading.Event(), threading.Event()
        self.error = ""

    def poll(self) -> Optional[int]:
        return 0 if self.done.is_set() else None

    def wait(self, timeout: Optional[float] = None) -> int:
        if not self.done.wait(timeout):
            raise subprocess.TimeoutExpired("sing-box", timeout or 0)
        return 0


class Engine:
    """on_event(kind, message): kinds are 'reconnecting', 'restored', 'lost'."""

    def __init__(self, on_event: Optional[Callable[..., None]] = None):
        self.proc: Optional[_RemoteProc] = None
        self.on_event = on_event
        self.target: Optional[ConnectTarget] = None
        self._hosts: list = []
        self._stopping = False
        self._gen = 0
        self.tun_name = ""
        self.probe = None  # ProbeAuth of the current engine run

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    @property
    def probe_url(self) -> Optional[str]:
        """URL of the engine's local probe proxy, with credentials (None while idle)."""
        return self.probe.url if self.probe else None

    def _emit(self, kind: str, msg: str = "") -> None:
        if self.on_event:
            self.on_event(kind, msg)

    def _clear_leftovers(self) -> None:
        pass

    def _launch(self) -> None:
        raise NotImplementedError

    def start(self, target: ConnectTarget) -> None:
        self.stop()
        self._clear_leftovers()
        self.target = target
        self._hosts = self.resolve_hosts(target.hostnames)  # before the tunnel is up
        self._stopping = False
        self._launch()
        self._gen += 1
        threading.Thread(target=self._supervise, args=(self._gen,), daemon=True).start()

    def resolve_hosts(self, hostnames: list) -> list:
        from net_utils import resolve_hosts
        return resolve_hosts(hostnames)

    def _supervise(self, gen: int) -> None:
        while True:
            proc = self.proc
            if proc is None or gen != self._gen:
                return
            proc.wait()
            if self._stopping or gen != self._gen:
                return
            self._emit("reconnecting", "The engine stopped; restarting…")
            last = "unknown error"
            for attempt in range(3):
                time.sleep(1 + attempt * 2)
                if self._stopping or gen != self._gen:
                    return
                try:
                    self._launch()
                    self._emit("restored")
                    break
                except Exception as e:  # noqa: BLE001
                    last = str(e)
            else:
                self._emit("lost", last)
                return

    def _kill(self) -> None:
        pass

    def stop(self) -> None:
        self._stopping = True
        self._gen += 1
        self._kill()
        self.proc = None

    def reset_network(self) -> None:
        pass

    def shutdown(self) -> None:
        """Called once when the app quits, after stop()."""
        pass


def create_engine(on_event: Optional[Callable[..., None]] = None) -> Engine:
    if sys.platform == "darwin":
        from mac_engine import MacEngine
        return MacEngine(on_event)
    from win_engine import WinEngine
    return WinEngine(on_event)
