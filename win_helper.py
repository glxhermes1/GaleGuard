"""Runs sing-box elevated on Windows, on behalf of the app (started by win_engine.py).

The app itself runs as a normal user. When it connects, it asks for administrator
access once (UAC) and starts this file, which is the ONLY part that has it. It
takes JSON lines from the app over a loopback TCP connection (authenticated by a
random token passed through the launch) and:

  - runs sing-box with the config passed through stdin, so the proxy
    credentials are never written to disk;
  - arms a fail-closed WFP firewall kill switch before the engine starts, and
    removes it on stop/quit;
  - manages the engine by PID, never by process name.

If the connection to the app breaks without a quit command (app crash), the
engine is stopped and the kill switch stays armed for a grace period, then
internet is restored. The filters are persistent, so they also survive the
helper being killed or a reboot: traffic stays blocked until a helper with
the token removes them (Connect or Reset network in the app), or the filters
of the provider GUID below are deleted by hand.

Standard library only, no imports from the app: this runs with `python -I -S`
outside the app's environment, like mac_helper.py on macOS.
"""
from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid as _uuid
from ctypes import (POINTER, Union, addressof, byref, c_ubyte, c_uint16, c_uint32,
                    c_uint64, c_uint8, c_void_p, c_wchar_p, cast, memmove, sizeof)
from ctypes import Structure, WinDLL
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# WFP (Windows Filtering Platform) bindings
# ---------------------------------------------------------------------------

# fixed identities: they mark every filter as ours
PROVIDER_GUID = _uuid.UUID("b86e5ebe-972c-4532-92a3-42b30344e25a")
SUBLAYER_GUID = _uuid.UUID("36471acc-6fe3-49ee-94bf-849fac79ccf7")

FWP_ACTION_BLOCK = 0x1001                 # 0x1 | FWP_ACTION_FLAG_TERMINATING
FWP_ACTION_PERMIT = 0x1002                # 0x2 | FWP_ACTION_FLAG_TERMINATING
FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64 = 1, 2, 3, 4
FWP_V4_ADDR_MASK, FWP_V6_ADDR_MASK = 0x100, 0x101
FWP_MATCH_EQUAL = 0
FWP_MATCH_FLAGS_ALL_SET = 6
FWP_MATCH_FLAGS_ANY_SET = 7
FWP_CONDITION_FLAG_IS_LOOPBACK = 0x1
FWPM_FILTER_FLAG_PERSISTENT = 0x1
RPC_C_AUTHN_WINNT = 10
FWP_E_ALREADY_EXISTS = 0x80320009
FWP_E_NOT_FOUND = 0x80320008
FWP_E_FILTER_NOT_FOUND = 0x80320003

IPPROTO_TCP, IPPROTO_UDP = 6, 17

LAYER_CONNECT_V4 = _uuid.UUID("c38d57d1-05a7-4c33-904f-7fbceee60e82")
LAYER_CONNECT_V6 = _uuid.UUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
COND_REMOTE_PORT = _uuid.UUID("c35a604d-d22b-4e1a-91b4-68f674ee674b")
COND_REMOTE_ADDRESS = _uuid.UUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
COND_LOCAL_ADDRESS = _uuid.UUID("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957")
COND_FLAGS = _uuid.UUID("632ce23b-5167-435c-86d7-e903684aa80c")
COND_IP_PROTOCOL = _uuid.UUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")


class WfpError(Exception):
    pass


class GUID(Structure):
    _fields_ = [("Data1", c_uint32), ("Data2", c_uint16), ("Data3", c_uint16),
                ("Data4", c_ubyte * 8)]


def _guid(u: _uuid.UUID) -> GUID:
    g = GUID()
    memmove(addressof(g), u.bytes_le, 16)
    return g


class FWP_BYTE_BLOB(Structure):
    _fields_ = [("size", c_uint32), ("_pad", c_uint32), ("data", c_void_p)]


class FWP_V4_ADDR_AND_MASK(Structure):
    _fields_ = [("addr", c_uint32), ("mask", c_uint32)]


class FWP_V6_ADDR_AND_MASK(Structure):
    _fields_ = [("addr", c_ubyte * 16), ("prefixLength", c_uint8)]


class _FwpValueUnion(Union):
    _fields_ = [("num", c_uint64), ("ptr", c_void_p)]


class FWP_VALUE0(Structure):
    _fields_ = [("type", c_uint32), ("_pad", c_uint32), ("u", _FwpValueUnion)]


class FWPM_DISPLAY_DATA0(Structure):
    _fields_ = [("name", c_wchar_p), ("description", c_wchar_p)]


class FWPM_ACTION0(Structure):
    _fields_ = [("type", c_uint32), ("filterType", GUID)]


class FWPM_FILTER_CONDITION0(Structure):
    _fields_ = [("fieldKey", GUID), ("matchType", c_uint32), ("_pad", c_uint32),
                ("conditionValue", FWP_VALUE0)]


class _FilterContextUnion(Union):
    """union { UINT64 rawContext; GUID providerContextKey } — 16 bytes on x64."""
    _fields_ = [("rawContext", c_uint64), ("providerContextKey", GUID)]


class FWPM_FILTER0(Structure):
    _fields_ = [
        ("filterKey", GUID),                                   # 0
        ("displayData", FWPM_DISPLAY_DATA0),                    # 16
        ("flags", c_uint32),                                    # 32
        ("providerKey", POINTER(GUID)),                         # 40
        ("providerData", FWP_BYTE_BLOB),                         # 48
        ("layerKey", GUID),                                      # 64
        ("subLayerKey", GUID),                                   # 80
        ("weight", FWP_VALUE0),                                  # 96
        ("numFilterConditions", c_uint32),                       # 112
        ("filterCondition", POINTER(FWPM_FILTER_CONDITION0)),    # 120
        ("action", FWPM_ACTION0),                                # 128
        ("rawContext", _FilterContextUnion),                      # 152
        ("reserved", POINTER(GUID)),                             # 168
        ("filterId", c_uint64),                                  # 176
        ("effectiveWeight", FWP_VALUE0),                          # 184
    ]


class FWPM_SESSION0(Structure):
    _fields_ = [("sessionKey", GUID), ("displayData", FWPM_DISPLAY_DATA0),
                ("flags", c_uint32), ("txnWaitTimeoutInMSec", c_uint32), ("processId", c_uint32),
                ("_pad", c_uint32), ("sid", c_void_p), ("username", c_wchar_p),
                ("kernelMode", c_uint32), ("_pad2", c_uint32)]


class FWPM_PROVIDER0(Structure):
    _fields_ = [("providerKey", GUID), ("displayData", FWPM_DISPLAY_DATA0),
                ("flags", c_uint32), ("_pad", c_uint32), ("providerData", FWP_BYTE_BLOB),
                ("serviceName", c_wchar_p)]


class FWPM_SUBLAYER0(Structure):
    _fields_ = [("subLayerKey", GUID), ("displayData", FWPM_DISPLAY_DATA0),
                ("flags", c_uint32), ("_pad", c_uint32), ("providerKey", POINTER(GUID)),
                ("providerData", FWP_BYTE_BLOB), ("weight", c_uint16), ("_pad2", c_uint16)]


class FWPM_FILTER_ENUM_TEMPLATE0(Structure):
    _fields_ = [("providerKey", POINTER(GUID)), ("layerKey", GUID), ("enumType", c_uint32),
                ("flags", c_uint32), ("providerContextTemplate", c_void_p),
                ("numFilterConditions", c_uint32), ("_pad", c_uint32),
                ("filterCondition", c_void_p), ("actionMask", c_uint32), ("_pad2", c_uint32),
                ("calloutKey", c_void_p)]


assert sizeof(FWPM_FILTER0) == 200, sizeof(FWPM_FILTER0)
assert sizeof(FWPM_FILTER_CONDITION0) == 40, sizeof(FWPM_FILTER_CONDITION0)
assert sizeof(FWP_VALUE0) == 16, sizeof(FWP_VALUE0)
assert sizeof(FWPM_SESSION0) == 72, sizeof(FWPM_SESSION0)
assert sizeof(FWPM_FILTER_ENUM_TEMPLATE0) == 72, sizeof(FWPM_FILTER_ENUM_TEMPLATE0)
assert sizeof(FWPM_SUBLAYER0) == 72, sizeof(FWPM_SUBLAYER0)
assert sizeof(FWPM_PROVIDER0) == 64, sizeof(FWPM_PROVIDER0)

_fwpuclnt = None


def _dll():
    global _fwpuclnt
    if _fwpuclnt is None:
        d = WinDLL("fwpuclnt.dll")
        d.FwpmEngineOpen0.argtypes = [c_void_p, c_uint32, c_void_p, c_void_p, POINTER(c_void_p)]
        d.FwpmEngineOpen0.restype = c_uint32
        d.FwpmEngineClose0.argtypes = [c_void_p]
        d.FwpmEngineClose0.restype = c_uint32
        d.FwpmProviderAdd0.argtypes = [c_void_p, POINTER(FWPM_PROVIDER0), c_void_p]
        d.FwpmProviderAdd0.restype = c_uint32
        d.FwpmSubLayerAdd0.argtypes = [c_void_p, POINTER(FWPM_SUBLAYER0), c_void_p]
        d.FwpmSubLayerAdd0.restype = c_uint32
        d.FwpmFilterAdd0.argtypes = [c_void_p, POINTER(FWPM_FILTER0), c_void_p, POINTER(c_uint64)]
        d.FwpmFilterAdd0.restype = c_uint32
        d.FwpmFilterDeleteById0.argtypes = [c_void_p, c_uint64]
        d.FwpmFilterDeleteById0.restype = c_uint32
        d.FwpmFilterCreateEnumHandle0.argtypes = [c_void_p, POINTER(FWPM_FILTER_ENUM_TEMPLATE0), POINTER(c_void_p)]
        d.FwpmFilterCreateEnumHandle0.restype = c_uint32
        d.FwpmFilterEnum0.argtypes = [c_void_p, c_void_p, c_uint32,
                                      POINTER(POINTER(POINTER(FWPM_FILTER0))), POINTER(c_uint32)]
        d.FwpmFilterEnum0.restype = c_uint32
        d.FwpmFilterDestroyEnumHandle0.argtypes = [c_void_p, c_void_p]
        d.FwpmFilterDestroyEnumHandle0.restype = c_uint32
        d.FwpmFreeMemory0.argtypes = [c_void_p]
        d.FwpmFreeMemory0.restype = None
        _fwpuclnt = d
    return _fwpuclnt


def _check(rc: int, what: str, tolerated=()) -> None:
    rc &= 0xFFFFFFFF
    if rc == 0 or rc in tolerated:
        return
    raise WfpError(f"{what} failed (WFP error 0x{rc:08x})")


def killswitch_filters(proxy_ips, tun_v4: str, tun_v6: str, restrict_block_to=None) -> list:
    """The filter set of the armed kill switch, as plain dicts (unit-testable):
    {"tag", "layer": "v4"|"v6", "action": "permit"|"block", "weight": int, "conds": [...]}.
    Within our sublayer the highest matching filter wins, so the permits
    must outweigh the catch-all block. restrict_block_to narrows the catch-all
    to given CIDRs; the app always arms the full block ("fail closed"), and the
    tests narrow it so a runner's own connectivity is never at risk.
    """
    fs = [
        {"tag": "loopback-v4", "layer": "v4", "action": "permit", "weight": 60,
         "conds": [("flags", "loopback")]},
        {"tag": "loopback-v6", "layer": "v6", "action": "permit", "weight": 60,
         "conds": [("flags", "loopback")]},
        {"tag": "tun-v4", "layer": "v4", "action": "permit", "weight": 50,
         "conds": [("local", tun_v4)]},
        {"tag": "tun-v6", "layer": "v6", "action": "permit", "weight": 50,
         "conds": [("local", tun_v6)]},
        {"tag": "dhcp-v4", "layer": "v4", "action": "permit", "weight": 40,
         "conds": [("proto", "udp"), ("rport", 67)]},
    ]
    for ip in proxy_ips:
        fs.append({"tag": f"proxy-{ip}", "layer": "v4", "action": "permit", "weight": 30,
                   "conds": [("proto", "tcp"), ("rport", 443), ("raddr", str(ip))]})
    for layer in ("v4", "v6"):
        conds = []
        for cidr in (restrict_block_to or []):
            net = ipaddress.ip_network(str(cidr), strict=False)
            if (layer == "v4") == (net.version == 4):
                conds.append(("raddr_cidr", str(net)))
        fs.append({"tag": f"block-{layer}", "layer": layer, "action": "block", "weight": 10,
                   "conds": conds})
    return fs


class _KeepAlive:
    """Holds every object a filter's pointers point at, until after the call."""

    def __init__(self):
        self.refs = []

    def guid(self, u: _uuid.UUID):
        g = _guid(u)
        self.refs.append(g)
        return g

    def value_uint(self, n, fwp_type):
        v = FWP_VALUE0()
        v.type = fwp_type
        v.u.num = n
        return v

    def value_uint64(self, n):
        b = c_uint64(n)
        self.refs.append(b)
        v = FWP_VALUE0()
        v.type = FWP_UINT64
        v.u.ptr = addressof(b)
        return v

    def value_v4_mask(self, ip: str):
        net = ipaddress.ip_network(str(ip) if "/" in str(ip) else f"{ip}/32", strict=False)
        m = FWP_V4_ADDR_AND_MASK()
        m.addr = struct.unpack("<I", socket.inet_aton(str(net.network_address)))[0]
        m.mask = (0xFFFFFFFF << (32 - net.prefixlen)) & 0xFFFFFFFF if net.prefixlen else 0
        self.refs.append(m)
        v = FWP_VALUE0()
        v.type = FWP_V4_ADDR_MASK
        v.u.ptr = addressof(m)
        return v

    def value_v6_mask(self, ip: str):
        net = ipaddress.ip_network(str(ip) if "/" in str(ip) else f"{ip}/128", strict=False)
        m = FWP_V6_ADDR_AND_MASK()
        m.addr = (c_ubyte * 16).from_buffer_copy(
            socket.inet_pton(socket.AF_INET6, str(net.network_address)))
        m.prefixLength = net.prefixlen
        self.refs.append(m)
        v = FWP_VALUE0()
        v.type = FWP_V6_ADDR_MASK
        v.u.ptr = addressof(m)
        return v

    def addr_value(self, ip: str):
        return self.value_v4_mask(ip) if ":" not in str(ip) else self.value_v6_mask(ip)

    def condition(self, field: _uuid.UUID, match: int, value: FWP_VALUE0):
        c = FWPM_FILTER_CONDITION0()
        c.fieldKey = self.guid(field)
        c.matchType = match
        c.conditionValue = value
        return c


def _build_filter(desc: dict, ka: _KeepAlive) -> FWPM_FILTER0:
    layer = LAYER_CONNECT_V4 if desc["layer"] == "v4" else LAYER_CONNECT_V6
    conds = []
    for kind, val in desc["conds"]:
        if kind == "flags":
            cond = ka.condition(COND_FLAGS, FWP_MATCH_FLAGS_ALL_SET,
                                ka.value_uint(FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_UINT32))
        elif kind == "proto":
            cond = ka.condition(COND_IP_PROTOCOL, FWP_MATCH_EQUAL,
                                ka.value_uint(IPPROTO_TCP if val == "tcp" else IPPROTO_UDP, FWP_UINT8))
        elif kind == "rport":
            cond = ka.condition(COND_REMOTE_PORT, FWP_MATCH_EQUAL, ka.value_uint(val, FWP_UINT16))
        elif kind in ("raddr", "raddr_cidr"):
            cond = ka.condition(COND_REMOTE_ADDRESS, FWP_MATCH_EQUAL, ka.addr_value(val))
        elif kind == "local":
            cond = ka.condition(COND_LOCAL_ADDRESS, FWP_MATCH_EQUAL, ka.addr_value(val))
        else:
            raise WfpError(f"unknown condition {kind}")
        conds.append(cond)

    arr = (FWPM_FILTER_CONDITION0 * len(conds))(*conds) if conds else None
    if arr:
        ka.refs.append(arr)

    f = FWPM_FILTER0()
    f.displayData.name = f"WindBro kill switch: {desc['tag']}"
    f.displayData.description = "WindBro VPN fail-closed kill switch"
    f.flags = FWPM_FILTER_FLAG_PERSISTENT
    f.providerKey = cast(byref(ka.guid(PROVIDER_GUID)), POINTER(GUID))
    f.layerKey = ka.guid(layer)
    f.subLayerKey = ka.guid(SUBLAYER_GUID)
    f.weight = ka.value_uint64(desc["weight"] << 32)  # an exact weight, above the 0-15 range
    f.numFilterConditions = len(conds)
    f.filterCondition = cast(arr, POINTER(FWPM_FILTER_CONDITION0)) if arr else None
    f.action.type = FWP_ACTION_BLOCK if desc["action"] == "block" else FWP_ACTION_PERMIT
    f.action.filterType = GUID()  # GUID_NULL for basic block/permit
    return f


class Wfp:
    """Owns the engine handle; adds/removes our provider's filters."""

    def __init__(self):
        if sys.platform != "win32":
            raise WfpError("Windows only")
        self.dll = _dll()
        self.handle = None

    def __enter__(self):
        session = FWPM_SESSION0()
        session.displayData.name = "WindBro kill switch"
        h = c_void_p()
        _check(self.dll.FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, byref(session), byref(h)),
               "FwpmEngineOpen0")
        self.handle = h.value
        return self

    def __exit__(self, *exc):
        if self.handle:
            self.dll.FwpmEngineClose0(self.handle)
            self.handle = None
        return False

    def ensure_provider(self) -> None:
        provider_guid = _guid(PROVIDER_GUID)
        p = FWPM_PROVIDER0()
        p.providerKey = provider_guid
        p.flags = 0x1  # FWPM_PROVIDER_FLAG_PERSISTENT: persistent filters need it
        p.displayData.name = "WindBro"
        p.displayData.description = "WindBro VPN kill switch filters"
        _check(self.dll.FwpmProviderAdd0(self.handle, byref(p), None),
               "FwpmProviderAdd0", tolerated=(FWP_E_ALREADY_EXISTS,))

        sublayer_guid = _guid(SUBLAYER_GUID)
        s = FWPM_SUBLAYER0()
        s.subLayerKey = sublayer_guid
        s.flags = 0x1  # FWPM_SUBLAYER_FLAG_PERSISTENT
        s.displayData.name = "WindBro kill switch"
        s.providerKey = cast(byref(provider_guid), POINTER(GUID))
        s.weight = 0x7000  # above the Windows Firewall sublayers: our block must win
        _check(self.dll.FwpmSubLayerAdd0(self.handle, byref(s), None),
               "FwpmSubLayerAdd0", tolerated=(FWP_E_ALREADY_EXISTS,))

    def add_filter(self, desc: dict) -> int:
        ka = _KeepAlive()
        f = _build_filter(desc, ka)
        fid = c_uint64(0)
        _check(self.dll.FwpmFilterAdd0(self.handle, byref(f), None, byref(fid)),
               f"FwpmFilterAdd0({desc['tag']})")
        return fid.value

    def our_filter_ids(self) -> list:
        """IDs of every filter added under our provider, in the two layers we use.
        The template filters by layer; ours are picked by the provider GUID read
        back from each returned filter (which also re-validates the struct layout)."""
        ids = []
        ours = PROVIDER_GUID.bytes_le
        for layer in (LAYER_CONNECT_V4, LAYER_CONNECT_V6):
            t = FWPM_FILTER_ENUM_TEMPLATE0()
            t.layerKey = _guid(layer)
            t.enumType = 1  # FWP_FILTER_ENUM_OVERLAPPING (the template carries no conditions)
            t.actionMask = 0xFFFFFFFF  # every action; 0 would match nothing
            enum_handle = c_void_p()
            _check(self.dll.FwpmFilterCreateEnumHandle0(self.handle, byref(t), byref(enum_handle)),
                   "FwpmFilterCreateEnumHandle0")
            try:
                entries = POINTER(POINTER(FWPM_FILTER0))()
                num = c_uint32(0)
                while True:
                    _check(self.dll.FwpmFilterEnum0(self.handle, enum_handle, 500, byref(entries), byref(num)),
                           "FwpmFilterEnum0")
                    for i in range(num.value):
                        f = entries[i].contents
                        if f.providerKey and bytes(f.providerKey.contents) == ours:
                            ids.append(int(f.filterId))
                    self.dll.FwpmFreeMemory0(addressof(entries))
                    if not num.value:
                        break
            finally:
                self.dll.FwpmFilterDestroyEnumHandle0(self.handle, enum_handle)
        return ids

    def delete(self, filter_id: int) -> None:
        _check(self.dll.FwpmFilterDeleteById0(self.handle, filter_id),
               "FwpmFilterDeleteById0", tolerated=(FWP_E_NOT_FOUND, FWP_E_FILTER_NOT_FOUND))

    def sweep(self) -> int:
        """Delete every filter of our provider. Returns how many were deleted."""
        ids = self.our_filter_ids()
        for i in ids:
            self.delete(i)
        return len(ids)


# ---------------------------------------------------------------------------
# helper (paths are derived from the environment: this file must not import
# from the app, which lives in a user-writable directory)
# ---------------------------------------------------------------------------

CREATE_NO_WINDOW = 0x08000000
GRACE_SECONDS = 60  # how long the kill switch stays armed after the app vanishes


def _app_dir() -> Path:
    d = os.environ.get("PYACCESS_DATA_DIR")
    if d:
        return Path(d)
    return Path(os.environ.get("APPDATA", str(Path.home()))) / "WindBro"


def _state_dir() -> Path:
    d = os.environ.get("WINDRO_STATE_DIR")
    if d:
        return Path(d)
    return Path(os.environ.get("PROGRAMDATA", str(Path.home()))) / "WindBro"


APP_DIR = _app_dir()
STATE_DIR = _state_dir()
LOG_PATH = APP_DIR / "logs" / "engine.log"   # AppData, not next to the exe
KS_MARKER = STATE_DIR / "killswitch.json"   # readable by the app without elevation
ENGINE_PID = STATE_DIR / "engine.json"
HELPER_PID = STATE_DIR / "helper.json"

LOG_KEEP_LEVELS = ("WARN", "ERROR", "FATAL", "PANIC", "NOTICE")  # INFO is not written to disk


class HelperError(Exception):
    pass


class ConfigError(HelperError):
    pass


# ---------------------------------------------------------------------------
# config validation: the helper runs as admin, so it only accepts a config it
# recognises, and overrides every place where a config could point root's
# writes. Anything unexpected is refused.
# ---------------------------------------------------------------------------

def _check_keys(obj, allowed, what):
    if not isinstance(obj, dict):
        raise ConfigError(f"{what}: expected an object")
    unknown = set(obj) - set(allowed)
    if unknown:
        raise ConfigError(f"{what}: unknown keys {sorted(unknown)}")


def validate_config(cfg) -> None:
    _check_keys(cfg, {"log", "dns", "inbounds", "outbounds", "route", "experimental"}, "config")
    if not isinstance(cfg.get("outbounds"), list) or not cfg["outbounds"]:
        raise ConfigError("outbounds: expected a non-empty list")

    _check_keys(cfg.get("dns", {}), {"servers", "rules", "final", "strategy"}, "dns")
    for srv in cfg.get("dns", {}).get("servers", []):
        _check_keys(srv, {"type", "tag", "server", "detour", "inet4_range"}, "dns server")
        if srv.get("type") not in ("https", "fakeip"):
            raise ConfigError("dns server type must be https or fakeip")
    for rule in cfg.get("dns", {}).get("rules", []):
        _check_keys(rule, {"query_type", "domain_suffix", "action", "rcode", "server",
                           "rewrite_ttl", "outbound"}, "dns rule")

    for ib in cfg.get("inbounds", []):
        _check_keys(ib, {"type", "tag", "interface_name", "address", "mtu", "auto_route",
                         "strict_route", "stack", "listen", "listen_port", "users"}, "inbound")
        t = ib.get("type")
        if t == "tun":
            continue
        if t != "mixed":
            raise ConfigError("inbound type must be tun or mixed")
        if ib.get("listen") != "127.0.0.1":
            raise ConfigError("the mixed inbound must listen on 127.0.0.1 only")
        users = ib.get("users")
        if (not isinstance(users, list) or not users
                or not all(isinstance(u.get("username"), str) and isinstance(u.get("password"), str)
                           and u.get("username") and u.get("password") for u in users)):
            raise ConfigError("the mixed inbound must require credentials")

    for ob in cfg["outbounds"]:
        _check_keys(ob, {"type", "tag", "server", "server_port", "username", "password", "tls",
                         "connect_timeout", "outbounds", "url", "interval", "tolerance",
                         "interrupt_exist_connections"}, "outbound")
        t = ob.get("type")
        if t == "http":
            try:
                ipaddress.ip_address(ob.get("server"))
            except ValueError:
                raise ConfigError("http outbound server must be an IP address")
        elif t not in ("urltest", "direct"):
            raise ConfigError("outbound type must be http, urltest or direct")

    _check_keys(cfg.get("route", {}), {"rules", "final", "auto_detect_interface",
                                       "find_process", "default_domain_resolver"}, "route")
    for rule in cfg.get("route", {}).get("rules", []):
        _check_keys(rule, {"action", "protocol", "port", "inbound", "ip_is_private",
                           "network", "process_name", "domain_suffix", "query_type",
                           "server", "outbound", "rcode"}, "route rule")
        if rule.get("action") not in ("sniff", "hijack-dns", "route", "reject", "predefined"):
            raise ConfigError("route rule action is not allowed")
    if cfg.get("route", {}).get("final") in ("", None):
        raise ConfigError("route.final is required")


# ---------------------------------------------------------------------------
# process identity: kill leftovers by PID, after checking the image and the
# creation time, so a reused PID can never make us kill an unrelated process
# ---------------------------------------------------------------------------

def _proc_info(pid: int):
    """(image path, creation time) of a live process, or None."""
    if pid <= 0:
        return None
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        from ctypes import wintypes
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(len(buf))
        if not ctypes.windll.kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return None
        image = buf.value
        creation, exit_, kernel, user = (wintypes.FILETIME(), wintypes.FILETIME(),
                                         wintypes.FILETIME(), wintypes.FILETIME())
        if not ctypes.windll.kernel32.GetProcessTimes(h, ctypes.byref(creation), ctypes.byref(exit_),
                                                      ctypes.byref(kernel), ctypes.byref(user)):
            return None
        start = creation.dwLowDateTime | (creation.dwHighDateTime << 32)
        return image, start
    finally:
        ctypes.windll.kernel32.CloseHandle(h)


def _read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def kill_leftover_engine() -> Optional[str]:
    """Terminate a sing-box left over by a dead helper. Returns its image path."""
    st = _read_json(ENGINE_PID)
    if not isinstance(st, dict):
        return None
    pid, want_start, want_image = st.get("pid"), st.get("start"), st.get("image")
    if not isinstance(pid, int) or not isinstance(want_start, int):
        return None
    info = _proc_info(pid)
    if info is None or info[1] != want_start or info[0] != want_image:
        return None  # gone, or the PID now belongs to something else
    PROCESS_TERMINATE = 0x1
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if h:
        try:
            ctypes.windll.kernel32.TerminateProcess(h, 1)
        finally:
            ctypes.windll.kernel32.CloseHandle(h)
    try:
        ENGINE_PID.unlink()
    except OSError:
        pass
    return want_image


def _write_pid(path: Path, pid: int, image: Optional[str] = None) -> None:
    try:
        info = _proc_info(pid)
        start = info[1] if info else None
        path.write_text(json.dumps(
            {"pid": pid, "start": start, "image": image or (info[0] if info else None)}))
    except (OSError, TypeError):
        pass


def take_over_previous_helper() -> None:
    """A newer helper replaces an older one (from a crashed app)."""
    st = _read_json(HELPER_PID)
    if not isinstance(st, dict) or not isinstance(st.get("pid"), int):
        return
    info = _proc_info(st["pid"])
    if info is None or info[1] != st.get("start") or info[0] != sys.executable:
        return
    PROCESS_TERMINATE = 0x1
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_TERMINATE, False, st["pid"])
    if h:
        try:
            ctypes.windll.kernel32.TerminateProcess(h, 0)
        finally:
            ctypes.windll.kernel32.CloseHandle(h)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and _proc_info(st["pid"]) is not None:
            time.sleep(0.1)


# ---------------------------------------------------------------------------
# engine log: warnings and errors only, size-capped, in the user's AppData
# ---------------------------------------------------------------------------

class EngineLog:
    def __init__(self, path: Path, max_bytes: int = 1_000_000, backups: int = 2):
        self.path, self.max_bytes, self.backups = path, max_bytes, backups
        self._lock = threading.Lock()
        self._count = 0

    def write(self, line: str) -> None:
        if line.split("\t", 1)[0].strip().upper() not in LOG_KEEP_LEVELS:
            return
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                if self._count % 200 == 0 and self.path.is_file() and \
                        self.path.stat().st_size > self.max_bytes:
                    self.rotate()
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line.rstrip("\n") + "\n")
                self._count += 1
            except OSError:
                pass

    def rotate(self) -> None:
        for i in range(self.backups - 1, 0, -1):
            src, dst = f"{self.path}.{i}", f"{self.path}.{i + 1}"
            if Path(src).is_file():
                try:
                    os.replace(src, dst)
                except OSError:
                    pass
        try:
            os.replace(self.path, f"{self.path}.1")
        except OSError:
            pass


# ---------------------------------------------------------------------------
# the kill switch (persistent WFP filters)
# ---------------------------------------------------------------------------

class KillSwitch:
    def __init__(self):
        self.ids: dict = {}       # filter tag -> filter id
        self.spec: Optional[dict] = None

    @property
    def armed(self) -> bool:
        return bool(self.ids)

    def arm(self, spec: dict) -> None:
        proxy_ips = [str(ip) for ip in spec.get("proxy_ips") or []]
        if not proxy_ips:
            raise WfpError("arm: no proxy IPs given")
        descriptors = killswitch_filters(proxy_ips, spec.get("tun_v4") or "172.19.0.1",
                                          spec.get("tun_v6") or "fdfe:dcba:9876::1",
                                          spec.get("restrict_block_to"))
        wanted = {d["tag"]: d for d in descriptors}
        with Wfp() as w:
            w.ensure_provider()
            if not self.ids:  # first arm in this helper's life
                for d in descriptors:
                    self.ids[d["tag"]] = w.add_filter(d)
            else:  # re-arm (switch server): replace proxy permits, keep the rest
                for tag in [t for t in self.ids if t.startswith("proxy-") and t not in wanted]:
                    w.delete(self.ids.pop(tag))
                for tag, d in wanted.items():
                    if tag not in self.ids:
                        self.ids[tag] = w.add_filter(d)
        self.spec = spec
        try:
            KS_MARKER.parent.mkdir(parents=True, exist_ok=True)
            KS_MARKER.write_text(json.dumps({"armed": True, "pid": os.getpid(),
                                              "since": time.time()}))
        except OSError:
            pass

    def disarm(self) -> None:
        """Remove the filters this helper added (by their IDs)."""
        ids, self.ids = self.ids, {}
        self.spec = None
        if ids:
            with Wfp() as w:
                for fid in ids.values():
                    try:
                        w.delete(fid)
                    except WfpError:
                        pass
        try:
            KS_MARKER.unlink(missing_ok=True)
        except OSError:
            pass

    @staticmethod
    def sweep_stale() -> int:
        """Remove every filter our provider left behind (crashed helper, reboot)."""
        with Wfp() as w:
            n = w.sweep()
        try:
            KS_MARKER.unlink(missing_ok=True)
        except OSError:
            pass
        return n


# ---------------------------------------------------------------------------
# the helper itself
# ---------------------------------------------------------------------------

class Helper:
    def __init__(self, sock: socket.socket, engine_exe: str):
        self.sock = sock
        self.send_lock = threading.Lock()
        self.proc: Optional[subprocess.Popen] = None
        self.reader: Optional[threading.Thread] = None
        self.run_id = 0
        self.ks = KillSwitch()
        self.log = EngineLog(LOG_PATH)
        self.private_dir = Path(tempfile.mkdtemp(prefix="windbro-", dir=str(STATE_DIR)))
        _lock_down(self.private_dir)
        self.engine = self._install_engine(engine_exe)

    def _install_engine(self, engine_exe: str) -> str:
        """Copy the engine to a directory only administrators can write, and check
        it is the file fetch_engine.py installed (SHA-256 manifest)."""
        src = Path(engine_exe)
        if not src.is_file():
            raise HelperError(f"the engine is not installed ({src})")
        record = _read_json(src.with_name("SHA256"))
        digest = hashlib.sha256(src.read_bytes()).hexdigest()
        if not isinstance(record, dict) or record.get("sha256") != digest:
            raise HelperError("the engine does not match its SHA-256 manifest; "
                              "reinstall it with fetch_engine.py")
        dest = self.private_dir / "sing-box.exe"
        shutil.copyfile(src, dest)
        dest.chmod(0o755)
        return str(dest)

    def send(self, event: str, **fields) -> None:
        data = (json.dumps({"event": event, **fields}) + "\n").encode()
        try:
            with self.send_lock:
                self.sock.sendall(data)
        except OSError:
            pass  # the app is gone; the serve loop notices and cleans up

    # ---- engine lifecycle (PID-based) ----

    def start_engine(self, run_id: int, config: dict) -> None:
        self.stop_engine()
        if not self.ks.armed:
            return self.send("exited", id=run_id, error="the kill switch is not armed")
        try:
            validate_config(config)
        except ConfigError as e:
            return self.send("exited", id=run_id, error=f"Invalid config: {e}")
        # Never let the config choose where root writes files (mac_helper does the same).
        config["log"] = {"level": "info", "timestamp": True}  # to stderr, forwarded below
        config["experimental"] = {"cache_file": {"enabled": True,
                                                 "path": str(self.private_dir / "cache.db"),
                                                 "store_fakeip": True}}
        text = json.dumps(config)  # goes in through stdin: it holds the proxy credentials
        check = subprocess.run([self.engine, "--disable-color", "check", "-c", "stdin"],
                               input=text, capture_output=True, text=True, cwd=str(self.private_dir),
                               creationflags=CREATE_NO_WINDOW)
        if check.returncode != 0:
            return self.send("exited", id=run_id,
                             error="Config check failed:\n" + (check.stdout + check.stderr).strip())
        proc = self.proc = subprocess.Popen([self.engine, "--disable-color", "run", "-c", "stdin"],
                                            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.PIPE, text=True, errors="replace",
                                            cwd=str(self.private_dir), creationflags=CREATE_NO_WINDOW)
        self.reader = threading.Thread(target=self._follow, args=(run_id, proc), daemon=True)
        self.reader.start()
        try:
            proc.stdin.write(text)
            proc.stdin.close()
        except OSError:
            pass  # it exited already; _follow reports that

    def _follow(self, run_id: int, proc: subprocess.Popen) -> None:
        started = False
        for line in proc.stderr:
            if not started and "sing-box started" in line:
                started = True
                _write_pid(ENGINE_PID, proc.pid, self.engine)  # before the event: the app may read it right away
                self.send("started", id=run_id)
            self.log.write(line)
        proc.wait()
        try:
            ENGINE_PID.unlink()
        except OSError:
            pass
        self.send("exited", id=run_id, error="")

    def stop_engine(self) -> None:
        proc, self.proc = self.proc, None
        if proc is not None and proc.poll() is None:
            proc.terminate()  # TerminateProcess: the only reliable way on Windows
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if self.reader:
            self.reader.join(timeout=8)
            self.reader = None

    # ---- commands ----

    def handle(self, msg: dict) -> None:
        cmd = msg.get("cmd")
        if cmd == "arm":
            try:
                self.ks.arm(msg)
                self.send("armed", ok=True)
            except Exception as e:  # noqa: BLE001
                self.send("armed", ok=False, error=str(e))
        elif cmd == "start":
            self.start_engine(int(msg["id"]), msg["config"])
        elif cmd == "stop":
            self.stop_engine()
        elif cmd == "disarm":
            self.ks.disarm()
        elif cmd == "reset":
            self.stop_engine()
            self.ks.disarm()
            self.ks.sweep_stale()
            killed = kill_leftover_engine()
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=CREATE_NO_WINDOW)
            self.send("reset", killed=killed)
        elif cmd == "quit":
            self.stop_engine()
            self.ks.disarm()
            self.close()
            self.send("bye")
            raise SystemExit(0)
        else:
            self.send("error", error=f"unknown command {cmd!r}")

    def close(self) -> None:
        shutil.rmtree(self.private_dir, ignore_errors=True)
        try:
            HELPER_PID.unlink()
        except OSError:
            pass

    def serve(self) -> None:
        self.send("ready")
        try:
            with self.sock.makefile("r", encoding="utf-8") as lines:
                for line in lines:
                    self.handle(json.loads(line))
        except (OSError, ValueError) as e:
            print(f"connection lost: {e}", file=sys.stderr)
        # The app is gone. If it quit cleanly it sent "quit" (SystemExit, above). On a
        # crash, stay fail-closed for a grace period, then restore internet.
        self.stop_engine()
        if self.ks.armed:
            deadline = time.monotonic() + GRACE_SECONDS
            while time.monotonic() < deadline:
                time.sleep(1)
                st = _read_json(HELPER_PID)
                if not isinstance(st, dict) or st.get("pid") != os.getpid():
                    break  # a newer helper owns the slot now; it manages the filters
            self.ks.disarm()
        self.close()


def _lock_down(directory: Path) -> None:
    """Only SYSTEM and Administrators may write the private engine directory."""
    subprocess.run(["icacls", str(directory), "/inheritance:r",
                    "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
                   capture_output=True, creationflags=CREATE_NO_WINDOW)


def run(argv: list) -> None:
    """argv: <port> <token> [engine_exe]"""
    port, token = int(argv[0]), argv[1]
    engine_exe = argv[2] if len(argv) > 2 else str(Path(sys.argv[0]).resolve().parent / "engine" / "sing-box.exe")
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    take_over_previous_helper()
    KillSwitch.sweep_stale()
    _write_pid(HELPER_PID, os.getpid())
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=30)
    except OSError as e:
        raise SystemExit(f"could not reach the app: {e}")
    try:
        sock.sendall((json.dumps({"event": "hello", "token": token}) + "\n").encode())
        try:
            Helper(sock, engine_exe).serve()
        except HelperError as e:
            try:
                sock.sendall((json.dumps({"event": "fatal", "error": str(e)}) + "\n").encode())
            except OSError:
                pass
            raise SystemExit(str(e))
    finally:
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":
    run(sys.argv[1:])
