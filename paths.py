import os
import sys
from pathlib import Path

ROOT = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent


def _data_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WindBro"
    base = Path(os.environ.get("APPDATA", Path.home()))
    old, new = base / "PyAccess", base / "WindBro"
    if old.is_dir() and not new.exists():
        try:
            old.rename(new)  # keeps the saved sign-in and last location
        except OSError:
            return old  # in use; try again next start
    return new


APP_DIR = Path(os.environ.get("PYACCESS_DATA_DIR") or _data_dir())
APP_DIR.mkdir(parents=True, exist_ok=True)

# Windows: %PROGRAMDATA%\WindBro is written by the elevated helper and read by the app.
# (WINDRO_STATE_DIR exists so tests can point it at a scratch directory.)
if sys.platform == "win32":
    STATE_DIR = Path(os.environ.get("WINDRO_STATE_DIR")
                     or Path(os.environ.get("PROGRAMDATA", Path.home())) / "WindBro")
else:
    STATE_DIR = APP_DIR
KS_MARKER = STATE_DIR / "killswitch.json"   # exists while the firewall kill switch is armed

APP_NAME = "WindBro"
ICON_PATH = ROOT / "favicon.ico"
ENGINE_EXE = ROOT / "engine" / ("sing-box.exe" if os.name == "nt" else "sing-box")
LOG_DIR = APP_DIR / "logs"   # user-writable even when the app is installed read-only
LOG_DIR.mkdir(exist_ok=True)
APP_LOG = LOG_DIR / "log"
LOG_PATH = LOG_DIR / "engine.log"
DOMAIN_CACHE = APP_DIR / "api_domain.txt"
SECRETS_PATH = APP_DIR / "secrets.bin"
CACHE_DB = APP_DIR / "cache.db"
LAST_LOCATION = APP_DIR / "last_location.json"
