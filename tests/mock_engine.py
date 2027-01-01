"""A stand-in for sing-box, used by the Windows helper tests.

Parses like sing-box does ("check" exits after reading stdin; "run" reads the
config then reports readiness on stderr) but opens no network and no TUN.
Bad configs and early exits are simulated from markers in the config JSON.
"""
import json
import sys
import time


def main() -> None:
    args = sys.argv[1:]
    text = sys.stdin.read()
    if "check" in args:
        try:
            cfg = json.loads(text)
        except ValueError:
            print("bad config", file=sys.stderr)
            sys.exit(1)
        if any(o.get("server") == "BADCONFIG" for o in cfg.get("outbounds", [])
               if isinstance(o, dict)):
            print("config check: bad outbound", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)

    if "EXITEARLY" in text:
        print("FATAL nope", file=sys.stderr)
        sys.exit(1)
    print("sing-box started", file=sys.stderr)
    print("INFO\tthis info line must not reach the engine log", file=sys.stderr)
    print("ERROR\tmock engine test error line", file=sys.stderr)
    while True:  # until the helper terminates us by PID
        time.sleep(60)


if __name__ == "__main__":
    main()
