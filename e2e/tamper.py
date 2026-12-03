"""Change one byte of the payload of a DSSE envelope, keeping its signature.

Usage: python3 -I e2e/tamper.py <envelope.intoto.jsonl>

The payload stays valid JSON: one character of the builder ID changes
("e2e.yml" becomes "e2e.ymx"). The signature no longer verifies, and the
statement no longer says what the graph recorded. Standard library only.
"""

import base64
import json
import sys


def main(argv):
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[0], encoding="utf-8") as f:
        env = json.loads(f.readline())
    payload = base64.b64decode(env["payload"])
    if payload.count(b"e2e.yml") != 1:
        print("payload does not name e2e.yml exactly once", file=sys.stderr)
        return 1
    env["payload"] = base64.b64encode(payload.replace(b"e2e.yml", b"e2e.ymx")).decode()
    with open(argv[0], "w", encoding="utf-8") as f:
        f.write(json.dumps(env) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
