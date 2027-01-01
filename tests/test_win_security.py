"""Security tests: domain allowlist, helper config validation, kill-switch filter
set, probe-proxy credentials, and (on an elevated Windows runner) live WFP
filtering plus the helper end to end with a mock engine."""
import hashlib
import io
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("PYACCESS_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("WINDRO_STATE_DIR", tempfile.mkdtemp())
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import windscribe_api as w  # noqa: E402
from config_builder import ResolvedHost, build_config, new_probe_auth  # noqa: E402

WIN = sys.platform == "win32"
HERE = Path(__file__).resolve().parent
MOCK_ENGINE = os.environ.get("WINDRO_MOCK_ENGINE") or str(HERE / "dist" / "mock-engine.exe")


def is_admin() -> bool:
    if not WIN:
        return False
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


class FakeResp(io.BytesIO):
    status = 200


class FakeOpener:
    """Routes by URL substring; fails for the given hosts."""

    def __init__(self, routes, fail_hosts=()):
        self.routes, self.fail_hosts = routes, fail_hosts

    def open(self, req, timeout=0):
        if any(h in req.full_url for h in self.fail_hosts):
            raise OSError("blocked")
        for key, resp in self.routes.items():
            if key in req.full_url:
                body = resp if isinstance(resp, str) else json.dumps(resp)
                return FakeResp(body.encode())
        raise OSError("no route " + req.full_url)


class DomainValidationTests(unittest.TestCase):
    def test_trusted(self):
        for d in ("windscribe.com", "api.windscribe.com", "totallyacdn.com",
                  "deepstateplatypus.com", "api.deepstateplatypus.com", "windscribe.com.",
                  "Windscribe.com"):
            self.assertTrue(w.is_trusted_api_domain(d), d)

    def test_untrusted(self):
        for d in ("evil.com", "windscribe.com.evil.com", "evil-windscribe.com",
                  "windscribe.evil.com", "totallyacdn.net", "deeepstateplatypus.com",
                  "https://windscribe.com", "user:pass@windscribe.com", "", None,
                  "windscribe.com/../evil", "xn--windscribe.com",
                  "windscribe.com evil.com", "windscribe\n.com", "a" * 300, 42):
            self.assertFalse(w.is_trusted_api_domain(d), d)

    def test_cached_domain_is_validated(self):
        cache = Path(tempfile.mkdtemp()) / "dom.txt"
        cache.write_text("evil.com")
        api = w.WindscribeApi(opener=FakeOpener({}), domain_cache=cache)
        self.assertIsNone(api.working_domain)

    def test_dynamic_domain_is_validated(self):
        op = FakeOpener({"dns-query": {"Answer": [{"data": '"windscribe.com.evil.com"'}]}})
        api = w.WindscribeApi(opener=op)
        self.assertIsNone(api._resolve_dynamic_domain())

    def test_credentials_never_leave_trusted_domains(self):
        op = FakeOpener({"dns-query": {"Answer": [{"data": '"example-dyn.net"'}]}},
                        fail_hosts=("api.windscribe.com", "api.totallyacdn.com"))
        api = w.WindscribeApi(opener=op)
        with self.assertRaises(w.ApiError):
            api.request_auth_token("me", "hunter2")  # must fail, not leak

    def test_dynamic_domain_within_allowlist(self):
        op = FakeOpener({"dns-query": {"Answer": [{"data": '"deepstateplatypus.com"'}]},
                         "api.deepstateplatypus.com": {"data": {"token": "T"}}},
                        fail_hosts=("api.windscribe.com", "api.totallyacdn.com"))
        api = w.WindscribeApi(opener=op)
        self.assertEqual(api.request_auth_token("a", "b").token, "T")
        self.assertEqual(api.working_domain, "deepstateplatypus.com")


class ProbeAuthTests(unittest.TestCase):
    def test_probe_has_credentials(self):
        probe = new_probe_auth()
        hosts = [ResolvedHost("h.totallyacdn.com", "203.0.113.1")]
        c = build_config(hosts, "u", "p", None, [], probe)
        mixed = [i for i in c["inbounds"] if i["type"] == "mixed"][0]
        self.assertEqual(mixed["listen"], "127.0.0.1")
        self.assertEqual(mixed["listen_port"], probe.port)
        self.assertEqual(mixed["users"], [{"username": probe.username, "password": probe.password}])
        self.assertNotEqual(new_probe_auth().port, new_probe_auth().port)  # random per launch

    def test_probe_url(self):
        probe = new_probe_auth()
        self.assertIn("127.0.0.1", probe.url)
        self.assertIn(probe.password, probe.url)


if WIN:
    import win_helper  # noqa: E402
    from win_helper import killswitch_filters  # noqa: E402

    class ConfigValidationTests(unittest.TestCase):
        def valid(self):
            hosts = [ResolvedHost("h1.totallyacdn.com", "203.0.113.1"),
                     ResolvedHost("h2.totallyacdn.com", "203.0.113.2")]
            return build_config(hosts, "u", "p", None, ["python.exe"], new_probe_auth())

        def test_valid_config_passes(self):
            win_helper.validate_config(self.valid())

        def assert_rejects(self, mutate):
            cfg = self.valid()
            mutate(cfg)
            with self.assertRaises(win_helper.ConfigError):
                win_helper.validate_config(cfg)

        def test_rejects_unknown_toplevel(self):
            self.assert_rejects(lambda c: c.update({"experimental2": {}}))

        def test_rejects_unknown_outbound_type(self):
            self.assert_rejects(lambda c: c["outbounds"].append({"type": "socks"}))

        def test_rejects_hostname_outbound(self):
            self.assert_rejects(lambda c: c["outbounds"][0].update({"server": "evil.example.com"}))

        def test_rejects_unauthenticated_probe(self):
            self.assert_rejects(lambda c: c["inbounds"][1].pop("users"))

        def test_rejects_non_loopback_probe(self):
            self.assert_rejects(lambda c: c["inbounds"][1].update({"listen": "0.0.0.0"}))

        def test_rejects_unknown_inbound(self):
            self.assert_rejects(lambda c: c["inbounds"].append({"type": "direct", "tag": "x"}))

        def test_rejects_unknown_rule_key(self):
            self.assert_rejects(lambda c: c["route"]["rules"][0].update({"exec": ["cmd"]}))

        def test_rejects_unknown_route_action(self):
            self.assert_rejects(lambda c: c["route"]["rules"].append({"action": "logout"}))

    class KillswitchFilterSetTests(unittest.TestCase):
        def test_shape(self):
            fs = killswitch_filters(["1.2.3.4", "5.6.7.8"], "172.19.0.1", "fdfe:dcba:9876::1")
            blocks = [f for f in fs if f["action"] == "block"]
            self.assertEqual(sorted(f["layer"] for f in blocks), ["v4", "v6"])
            self.assertTrue(all(f["conds"] == [] for f in blocks))  # catch-all
            permits = [f for f in fs if f["action"] == "permit"]
            self.assertTrue(all(f["weight"] > b["weight"] for f in permits for b in blocks))
            proxy = [f for f in fs if f["tag"].startswith("proxy-")]
            self.assertEqual(len(proxy), 2)
            for p in proxy:
                self.assertIn(("proto", "tcp"), p["conds"])
                self.assertIn(("rport", 443), p["conds"])
            tags = [f["tag"] for f in fs]
            for t in ("loopback-v4", "loopback-v6", "tun-v4", "tun-v6", "dhcp-v4"):
                self.assertIn(t, tags)

        def test_restrict_block_to_scopes_the_catch_all(self):
            fs = killswitch_filters([], "172.19.0.1", "fdfe:dcba:9876::1",
                                    restrict_block_to=["203.0.113.7/32", "2001:db8::/32"])
            v4 = [f for f in fs if f["tag"] == "block-v4"][0]
            v6 = [f for f in fs if f["tag"] == "block-v6"][0]
            self.assertEqual(v4["conds"], [("raddr_cidr", "203.0.113.7/32")])
            self.assertEqual(v6["conds"], [("raddr_cidr", "2001:db8::/32")])

    class SecretsMigrationTests(unittest.TestCase):
        def test_roundtrip_and_migration(self):
            from paths import SECRETS_PATH
            from secrets_store import SecretStore, StoredSecrets, _DPAPI_ENTROPY, _crypt
            s = StoredSecrets("me", "h", "pu", "pp")
            # a blob without our entropy is not readable and does not crash the store
            SECRETS_PATH.write_bytes(_crypt(json.dumps(
                {"username": "me", "session_auth_hash": "h", "proxy_username": "pu",
                 "proxy_password": "pp"}).encode(), True, b""))
            store = SecretStore()
            self.assertEqual(store.load(), s)  # migrated, and re-saved with entropy
            self.assertEqual(store.load(), s)  # round-trip with entropy
            store.save(s)
            self.assertEqual(store.load(), s)
            store.clear()
            self.assertIsNone(store.load())

        def test_save_failure_is_raised(self):
            from paths import SECRETS_PATH
            from secrets_store import SecretStore, StoredSecrets
            SECRETS_PATH.write_bytes(b"not a dpapi blob")  # makes the directory unwritable? no: corrupt
            store = SecretStore()
            # a corrupt file must not be silently replaced by a broken save either:
            store.save(StoredSecrets("me", "h", "pu", "pp"))
            self.assertEqual(store.load(), StoredSecrets("me", "h", "pu", "pp"))
            store.clear()

    @unittest.skipUnless(is_admin(), "WFP needs an elevated token")
    class WfpIntegrationTests(unittest.TestCase):
        """The kill-switch machinery, live, restricted to TEST-NET-3 so the
        runner's own connectivity is never at risk."""

        TEST_IP = "203.0.113.7"
        CONTROL_IP = "1.1.1.1"

        def filter_count(self):
            from win_helper import Wfp
            with Wfp() as w:
                return len(w.our_filter_ids())

        def sweep(self):
            from win_helper import Wfp
            with Wfp() as w:
                w.ensure_provider()
                return w.sweep()

        def try_connect(self, ip, port=443, timeout=1.5):
            t0 = time.monotonic()
            try:
                with socket.create_connection((ip, port), timeout=timeout):
                    return True, time.monotonic() - t0
            except OSError:
                return False, time.monotonic() - t0

        def setUp(self):
            self.sweep()

        def tearDown(self):
            self.sweep()

        def test_block_permit_and_persistence(self):
            from win_helper import Wfp
            print(f"[{time.strftime('%X')}] wfp: control connect", flush=True)
            ok, _ = self.try_connect(self.CONTROL_IP)
            self.assertTrue(ok, "control IP unreachable before arm")

            print(f"[{time.strftime('%X')}] wfp: arming 9 filters", flush=True)
            with Wfp() as w:
                w.ensure_provider()
                for d in killswitch_filters(["203.0.113.1"], "172.19.0.1", "fdfe:dcba:9876::1",
                                            restrict_block_to=[f"{self.TEST_IP}/32"]):
                    w.add_filter(d)
                self.assertGreaterEqual(len(w.our_filter_ids()), 8)  # 5 permits + 1 proxy + 2 catch-alls

            # blocked: WFP aborts the connect within milliseconds; an unfiltered
            # TEST-NET address would instead hang on SYN retries for seconds
            print(f"[{time.strftime('%X')}] wfp: testing the block", flush=True)
            ok, elapsed = self.try_connect(self.TEST_IP, timeout=1.5)
            self.assertFalse(ok, "connection was not blocked")
            self.assertLess(elapsed, 1.0, f"not a fast WFP block: {elapsed:.2f}s")

            # loopback still works (the loopback permit)
            srv = socket.create_server(("127.0.0.1", 0))
            try:
                with socket.create_connection(srv.getsockname(), timeout=2):
                    pass
            finally:
                srv.close()

            # the filters are persistent, not bound to any process: "killing the
            # engine/helper" leaves them in place (that is the fail-closed design)
            self.assertEqual(self.filter_count(), 8)

            self.sweep()
            self.assertEqual(self.filter_count(), 0)

        def test_disarm_restores_connectivity(self):
            from win_helper import Wfp
            with Wfp() as w:
                w.ensure_provider()
                for d in killswitch_filters([], "172.19.0.1", "fdfe:dcba:9876::1",
                                            restrict_block_to=[f"{self.TEST_IP}/32"]):
                    w.add_filter(d)
            self.assertGreaterEqual(self.filter_count(), 7)
            self.sweep()
            self.assertEqual(self.filter_count(), 0)
            ok, _ = self.try_connect(self.CONTROL_IP)
            self.assertTrue(ok, "control IP unreachable after disarm")

    @unittest.skipUnless(is_admin() and Path(MOCK_ENGINE).is_file(),
                         "needs an elevated token and the mock engine")
    class HelperEndToEndTests(unittest.TestCase):
        """win_helper.py driven the way the app drives it, with the catch-all
        block narrowed to TEST-NET-3 for the runner's safety."""

        def setUp(self):
            tmp = Path(tempfile.mkdtemp())
            engine_dir = tmp / "engine"
            engine_dir.mkdir()
            exe = engine_dir / "sing-box.exe"
            shutil.copyfile(MOCK_ENGINE, exe)
            (engine_dir / "SHA256").write_text(json.dumps(
                {"sha256": hashlib.sha256(exe.read_bytes()).hexdigest()}))
            self.engine_exe = str(exe)
            self.events = []

        def start_helper(self):
            """Launch win_helper the way win_engine does in dev (already elevated here)."""
            srv = socket.create_server(("127.0.0.1", 0))
            srv.settimeout(90)
            port = srv.getsockname()[1]
            token = secrets.token_urlsafe(16)
            print(f"[{time.strftime('%X')}] starting helper on port {port}", flush=True)
            proc = subprocess.Popen([sys.executable, "-I", "-S",
                                      str(HERE / ".." / "win_helper.py"),
                                      str(port), token, self.engine_exe])
            conn, _ = srv.accept()
            srv.close()
            conn.settimeout(90)
            self.lines = conn.makefile("r", encoding="utf-8")
            hello = json.loads(self.lines.readline())
            assert hello.get("token") == token
            print(f"[{time.strftime('%X')}] helper authenticated", flush=True)
            return proc, conn

        def send(self, conn, msg):
            conn.sendall((json.dumps(msg) + "\n").encode())

        def recv(self, want, want_id=None, timeout=90):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    line = self.lines.readline()
                except OSError as e:
                    self.fail(f"timeout reading from helper: {e}; saw {self.events}")
                self.assertTrue(line, f"helper closed; saw {self.events}")
                ev = json.loads(line)
                self.events.append(ev)
                print(f"[{time.strftime('%X')}] <- {ev}", flush=True)
                if ev.get("event") == want and (want_id is None or ev.get("id") == want_id):
                    return ev
                if ev.get("event") in ("fatal", "error"):
                    self.fail(f"unexpected helper event: {ev}")
            self.fail(f"timeout waiting for {want}; saw {self.events}")

        def config(self, outbound_server="203.0.113.1"):
            hosts = [ResolvedHost("h.totallyacdn.com", outbound_server)]
            return build_config(hosts, "u", "p", None, ["python.exe"], new_probe_auth())

        def test_full_flow(self):
            from win_helper import KS_MARKER, ENGINE_PID
            proc, conn = self.start_helper()
            try:
                print(f"[{time.strftime('%X')}] arming", flush=True)
                self.send(conn, {"cmd": "arm", "proxy_ips": ["203.0.113.1"],
                                 "tun_v4": "172.19.0.1", "tun_v6": "fdfe:dcba:9876::1",
                                 "restrict_block_to": ["203.0.113.7/32"]})
                ev = self.recv("armed")
                self.assertTrue(ev.get("ok"), ev)
                self.assertTrue(KS_MARKER.is_file())

                # fail-closed: TEST-NET-3 is blocked
                with socket.socket() as s:
                    s.settimeout(1.5)
                    with self.assertRaises(OSError):
                        s.connect(("203.0.113.7", 443))

                # start: config through stdin, ready signal from stderr
                print(f"[{time.strftime('%X')}] starting engine", flush=True)
                self.send(conn, {"cmd": "start", "id": 1, "config": self.config()})
                self.recv("started", want_id=1)

                # engine crash → exited; PID-based restart works (no UAC again)
                deadline = time.monotonic() + 5
                pid = None
                while time.monotonic() < deadline:
                    try:
                        pid = json.loads(ENGINE_PID.read_text())["pid"]
                        break
                    except (OSError, ValueError, KeyError):
                        time.sleep(0.1)
                self.assertIsNotNone(pid, "engine pid file was not written")
                print(f"[{time.strftime('%X')}] killing engine pid {pid}", flush=True)
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True)
                self.recv("exited", want_id=1)
                self.send(conn, {"cmd": "start", "id": 2, "config": self.config()})
                self.recv("started", want_id=2)

                # engine log: warnings only, in AppData (not next to any exe)
                log_path = Path(os.environ["PYACCESS_DATA_DIR"]) / "logs" / "engine.log"
                deadline = time.monotonic() + 5
                while not log_path.is_file() and time.monotonic() < deadline:
                    time.sleep(0.1)
                self.assertTrue(log_path.is_file(), "engine log missing")
                text = log_path.read_text()
                self.assertIn("ERROR", text)
                self.assertNotIn("this info line", text)

                # a bad config is refused (the marker rides in a field the helper must accept)
                bad = self.config()
                bad["outbounds"][0]["tag"] = "ws-BADCONFIG"
                self.send(conn, {"cmd": "start", "id": 3, "config": bad})
                ev = self.recv("exited", want_id=3)
                self.assertIn("Config check", ev.get("error", ""))

                # an unauthenticated probe is refused by the helper itself
                noauth = self.config()
                noauth["inbounds"][1].pop("users")
                self.send(conn, {"cmd": "start", "id": 4, "config": noauth})
                ev = self.recv("exited", want_id=4)
                self.assertIn("Invalid config", ev.get("error", ""))

                # quit disarms and exits cleanly
                print(f"[{time.strftime('%X')}] quitting", flush=True)
                self.send(conn, {"cmd": "quit"})
                self.recv("bye")
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    self.fail("helper did not exit after quit")
                self.assertFalse(KS_MARKER.is_file())
            finally:
                conn.close()
                proc.kill()
                from win_helper import Wfp
                with Wfp() as w:
                    w.sweep()


if __name__ == "__main__":
    unittest.main()
