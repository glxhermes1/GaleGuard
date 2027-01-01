"""Saves the Windscribe session + proxy credentials, encrypted for your Windows account (DPAPI)
or in your macOS login Keychain.
Your account password is never stored."""
from __future__ import annotations

import ctypes
import json
import logging
import os
import sys
from ctypes import wintypes
from dataclasses import asdict, dataclass
from typing import Optional

from paths import SECRETS_PATH

KEYCHAIN_ITEM = ("WindBro", "session")  # service, account

# Ties the DPAPI blob to this app, so another program running as the same user
# cannot simply call CryptProtectData itself and swap the file.
_DPAPI_ENTROPY = b"WindBro-secrets-v2"


@dataclass
class StoredSecrets:
    username: str
    session_auth_hash: str
    proxy_username: str
    proxy_password: str


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _crypt(data: bytes, protect: bool, entropy: bytes) -> bytes:
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    if entropy:
        ebuf = ctypes.create_string_buffer(entropy, len(entropy))
        eb = _Blob(len(entropy), ctypes.cast(ebuf, ctypes.POINTER(ctypes.c_char)))
        eptr = ctypes.byref(eb)
    else:
        eptr = None
    buf = ctypes.create_string_buffer(data, len(data))
    inb = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(inb), None, eptr, None, None, 0, ctypes.byref(out))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _keychain(action):
    """Run action on the macOS Keychain. None if it is locked or access was refused."""
    import keyring.backends.macOS
    from keyring.errors import KeyringError
    try:
        return action(keyring.backends.macOS.Keyring())
    except KeyringError:
        logging.warning("Keychain access failed", exc_info=True)
        return None


class SecretStore:
    def save(self, s: StoredSecrets) -> None:
        """Store the secrets. Raises (OSError/WindowsError) if storing failed:
        the caller must tell the user, not lose the error silently."""
        if sys.platform == "darwin":
            _keychain(lambda k: k.set_password(*KEYCHAIN_ITEM, json.dumps(asdict(s))))
            return
        if os.name != "nt":
            return
        SECRETS_PATH.write_bytes(_crypt(json.dumps(asdict(s)).encode(), True, _DPAPI_ENTROPY))

    def load(self) -> Optional[StoredSecrets]:
        if sys.platform == "darwin":
            text = _keychain(lambda k: k.get_password(*KEYCHAIN_ITEM))
            try:
                return StoredSecrets(**json.loads(text)) if text else None
            except (ValueError, TypeError):
                return None
        if os.name != "nt" or not SECRETS_PATH.is_file():
            return None
        raw = SECRETS_PATH.read_bytes()
        try:
            data = _crypt(raw, False, _DPAPI_ENTROPY)
        except Exception:  # noqa: BLE001
            # saved by WindBro 1.0 without entropy: read it and re-save with entropy
            try:
                data = _crypt(raw, False, b"")
            except Exception:  # noqa: BLE001 - corrupt or from another account
                return None
            try:
                secrets = StoredSecrets(**json.loads(data))
                self.save(secrets)
                return secrets
            except Exception:  # noqa: BLE001
                return None
        try:
            return StoredSecrets(**json.loads(data))
        except (ValueError, TypeError):
            return None

    def clear(self) -> None:
        if sys.platform == "darwin":
            if _keychain(lambda k: k.get_password(*KEYCHAIN_ITEM)):
                _keychain(lambda k: k.delete_password(*KEYCHAIN_ITEM))
            return
        try:
            SECRETS_PATH.unlink(missing_ok=True)
        except OSError:
            logging.warning("Could not remove %s", SECRETS_PATH, exc_info=True)
