"""python3 -m scamcheck [message.txt] [--sender ID] [--json] [--host NAME]     (no file: paste the message, then Ctrl-D)"""
import argparse
import sys

from .alerts import line
from .check import check, verdict

ap = argparse.ArgumentParser(prog="scam-check", usage=__doc__)
ap.add_argument("file", nargs="?")
ap.add_argument("--sender", default="")
ap.add_argument("--json", action="store_true")
ap.add_argument("--host", default="", help="machine name to put in the alerts (default: this computer)")
a = ap.parse_args()
if a.file:
    with open(a.file, encoding="utf-8", errors="replace") as fh:
        text = fh.read(100_000)
else:
    text = sys.stdin.buffer.read(100_000).decode("utf-8", "replace")
found = check(text, a.sender)
for x in found:
    x["host"] = a.host or x["host"]
if a.json:
    sys.stdout.write("".join(line(x) for x in found))
else:
    print("Verdict:", verdict(found))
    for x in found:
        print(f"  [{x['severity']}] {x['title']}  ({x['evidence']})\n         {x['next_step']}")
    print("If unsure, call the ScamShield helpline on 1799.")
sys.exit(1 if verdict(found) == "likely a scam" else 0)
