import logging
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def show_error(text: str) -> None:
    if os.name == "nt":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, "WindBro", 0x10)
    else:
        subprocess.run(["/usr/bin/osascript", "-e", "on run argv",
                        "-e", 'display alert "WindBro" message (item 1 of argv) as critical', "-e", "end run", text])


def main() -> None:
    if sys.platform not in ("win32", "darwin"):
        sys.exit("WindBro runs on Windows and macOS only.")
    os.chdir(HERE)

    # The elevated helper for the Windows engine: started with UAC by win_engine.py.
    # It runs sing-box and the firewall kill switch, and nothing else.
    argv = sys.argv[1:]
    if os.name == "nt" and "--win-helper" in argv:
        i = argv.index("--win-helper")
        from win_helper import run
        run(argv[i + 1:])
        return

    import logsetup
    logsetup.setup()
    try:
        import single_instance
        if not single_instance.claim():
            return  # already running; it will show its window
        import flet as ft
        from ui import app
        ft.run(app)
    except Exception:
        logging.exception("PyAccess crashed")
        from paths import APP_LOG
        show_error(f"WindBro crashed. See {APP_LOG}.")


if __name__ == "__main__":
    main()
