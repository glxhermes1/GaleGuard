"""Runs sing-box on Windows through win_helper.py, the only part that has admin.

The app stays a normal user; at the first Connect it asks for administrator
access (UAC) and starts the helper, which owns the engine and the firewall
kill switch and stays running for supervised restarts. JSON lines over a
loopback socket, authenticated with a random token passed through the launch:
mirrors mac_engine.py / mac_helper.py.
"""
from __future__ import annotations

import ctypes
import json
import logging
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from config_builder import TUN_NAME, TUN_V4, TUN_V6, build_config, new_probe_auth
from engine import Engine, EngineError, _RemoteProc
from paths import ENGINE_EXE

NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW, used for the elevated launch

log = logging.getLogger("win_engine")
HELPER = Path(__file__).resolve().with_name("win_helper.py")
HELPER_TIMEOUT = 120  # the UAC prompt can sit unanswered for a while


class WinEngine(Engine):
    def __init__(self, on_event=None):
        super().__init__(on_event)
        self.tun_name = TUN_NAME
        self.probe = None                    # ProbeAuth of the current engine run
        self._conn: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._launch_lock = threading.Lock()
        self._may_prompt = False
        self._armed_evt = threading.Event()
        self._armed_ok: str | None = None
        self._reset_evt = threading.Event()
        self._last_id = 0
        self._fatal = ""

    # ---------- what Engine calls ----------

    def _clear_leftovers(self) -> None:
        """The helper sweeps leftovers when it starts."""

    def start(self, target) -> None:
        if self.running:  # switching servers: keep the kill switch up
            self._stopping = True
            self._gen += 1
            self._stop_remote_engine()
            self.proc = None
        else:
            self.stop()
        self.target = target
        self._hosts = self.resolve_hosts(target.hostnames)  # direct network, before arming
        self.probe = new_probe_auth()
        self._stopping = False
        self._may_prompt = True
        try:
            self._launch()
            self._gen += 1
            threading.Thread(target=self._supervise, args=(self._gen,), daemon=True).start()
        finally:
            self._may_prompt = False

    def _launch(self) -> None:
        with self._launch_lock:
            self._ensure_helper()
            t = self.target
            assert t is not None
            self._last_id += 1
            proc = _RemoteProc(self._last_id)
            self.proc = proc
            self._armed_evt.clear()
            self._send({"cmd": "arm", "proxy_ips": [h.address for h in self._hosts],
                        "tun_v4": TUN_V4, "tun_v6": TUN_V6})
            if not self._armed_evt.wait(20) or self._armed_ok is not None:
                self._stop_remote_engine()
                raise EngineError("The firewall kill switch could not be armed"
                                  + (f": {self._armed_ok}" if self._armed_ok else "."))
            cfg = build_config(self._hosts, t.creds.username, t.creds.password, None,
                                app_process_names(), self.probe)
            self._send({"cmd": "start", "id": proc.id, "config": cfg})
            deadline = time.monotonic() + 20
            while not proc.started.wait(0.1):
                if proc.done.is_set():
                    raise EngineError(proc.error or "Engine exited early.")
                if self._fatal:
                    raise EngineError(self._fatal)
                if time.monotonic() > deadline:
                    self._stop_remote_engine()
                    raise EngineError("Engine did not start in time.")

    def _stop_remote_engine(self) -> None:
        if self._conn is not None:
            try:
                self._send({"cmd": "stop"})
            except EngineError:
                pass

    def _kill(self) -> None:
        self._stop_remote_engine()
        if self.proc is not None:
            try:
                self.proc.wait(timeout=15)
            except Exception:  # noqa: BLE001
                pass

    def stop(self) -> None:
        """Full disconnect: engine down and kill switch released."""
        super().stop()
        if self._conn is not None:
            try:
                self._send({"cmd": "disarm"})
            except EngineError:
                pass

    def reset_network(self) -> None:
        with self._launch_lock:
            self._may_prompt = True
            try:
                self._ensure_helper()
            finally:
                self._may_prompt = False
            self._reset_evt.clear()
            self._send({"cmd": "reset"})
            if not self._reset_evt.wait(30):
                raise EngineError("The network reset did not finish.")

    def shutdown(self) -> None:
        if self._conn is not None:
            try:
                self._send({"cmd": "quit"})
                self._conn.shutdown(socket.SHUT_RDWR)
            except (EngineError, OSError):
                pass
            self._conn = None

    # ---------- the helper ----------

    def _spawn(self, port: int, token: str) -> None:
        """Start the helper as admin, after the UAC prompt."""
        engine = str(ENGINE_EXE)
        if getattr(sys, "frozen", False):
            exe, args = sys.executable, ["--win-helper", str(port), token, engine]
        else:
            exe = sys.executable
            if exe.lower().endswith("python.exe"):
                pythonw = Path(exe).with_name("pythonw.exe")
                if pythonw.exists():
                    exe = str(pythonw)  # no console window
            # -I -S -B: the elevated helper must load app code from nowhere but itself
            args = ["-I", "-S", "-B", str(HELPER), str(port), token, engine]
        params = " ".join(f'"{a}"' for a in args)
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(exe), params, ".", NO_WINDOW)
        if rc <= 32:
            log.warning("Administrator access was declined (ShellExecuteW rc=%s)", rc)
            raise EngineError("Administrator access was declined or could not be requested.")

    def _ensure_helper(self) -> None:
        if self._conn is not None:
            return
        if not self._may_prompt:
            raise EngineError("The background helper stopped. Press Connect to start it again.")
        if not ENGINE_EXE.is_file():
            raise EngineError("sing-box, the connection engine, is not installed.")
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(HELPER_TIMEOUT)
            port, token = srv.getsockname()[1], secrets.token_urlsafe(24)
            self._spawn(port, token)
            conn = None
            deadline = time.monotonic() + HELPER_TIMEOUT
            while conn is None:
                if time.monotonic() > deadline:
                    raise EngineError("The background helper did not start in time.")
                conn, _ = srv.accept()
                conn.settimeout(15)
                try:
                    line = conn.makefile("r", encoding="utf-8").readline()
                    ok = json.loads(line).get("token") == token
                except (ValueError, OSError, socket.timeout):
                    ok = False
                if not ok:
                    conn.close()
                    conn = None
                    continue
            conn.settimeout(None)
        except OSError as e:
            raise EngineError(f"Could not start the background helper: {e}") from None
        finally:
            srv.close()
        self._conn = conn
        self._fatal = ""
        threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _send(self, msg: dict) -> None:
        conn = self._conn
        if conn is None:
            raise EngineError("The background helper is not running.")
        try:
            with self._send_lock:
                conn.sendall((json.dumps(msg) + "\n").encode())
        except OSError as e:
            raise EngineError(f"Lost the background helper: {e}") from None

    def _read(self, conn: socket.socket) -> None:
        try:
            with conn.makefile("r", encoding="utf-8") as lines:
                for line in lines:
                    self._handle(json.loads(line))
        except (OSError, ValueError):
            log.warning("Lost the background helper", exc_info=True)
        finally:
            if self._conn is conn:
                self._conn = None
            try:
                conn.close()
            except OSError:
                pass
            self._fatal = self._fatal or "The background helper stopped."
            if self.proc is not None:
                self.proc.error = self._fatal
                self.proc.done.set()

    def _handle(self, msg: dict) -> None:
        kind, proc = msg.get("event"), self.proc
        if kind == "armed":
            self._armed_ok = msg.get("error") or None
            self._armed_evt.set()
        elif kind == "reset":
            self._reset_evt.set()
        elif kind == "fatal":
            self._fatal = msg.get("error") or "helper error"
            if self.proc is not None:
                self.proc.error = self._fatal
                self.proc.done.set()
        elif proc is not None and msg.get("id") == proc.id:
            if kind == "started":
                proc.started.set()
            elif kind == "exited":
                proc.error = msg.get("error") or ""
                proc.done.set()
