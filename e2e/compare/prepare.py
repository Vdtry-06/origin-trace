"""Make the inputs of e2e/compare from examples/openlineage and examples/slsa-build.

Usage: python3 -I e2e/compare/prepare.py <examples dir> <out dir>

GUAC v1.1.0 looks a key up by the envelope's keyid, and the DSSE library it
uses accepts only the fingerprint of the public key there. The examples use
names (ci-runner-2026). The keyid is not covered by a DSSE signature
(https://github.com/secure-systems-lab/dsse/blob/v1.0.0/protocol.md), so the
copies change it and keep the payload and the signature. The files:

- <name>.named.json: the envelope as the example has it;
- <name>.json: the same with the fingerprint as keyid; <name>.pem, .keyid;
- preprocess.tampered.json: preprocess.json with a changed payload;
- adapted.json: preprocess without the trailing "/" of its first
  dependency's URI, which GUAC v1.1.0 cannot parse, signed with a key made
  here (openssl); adapted.pem, .keyid;
- adapted.statement.json: the statement of adapted.json, with no signature;
- graph-policy.json: a copy of the example's graph with one policy on the
  source, require_verified, so that some findings need review.

Standard library and the openssl command only.
"""

import base64
import hashlib
import json
import pathlib
import struct
import subprocess
import sys

SOURCE = "postgres://db.example.com:5432/app.public.photo_uploads"


def fingerprint(pem):
    """The key's SHA256 fingerprint as OpenSSH writes it."""
    der = base64.b64decode("".join(x for x in pem.splitlines() if "-----" not in x))

    def field(b):
        return struct.pack(">I", len(b)) + b

    if len(der) == 44:  # SubjectPublicKeyInfo of an Ed25519 key
        blob = field(b"ssh-ed25519") + field(der[-32:])
    elif len(der) == 91:  # of a P-256 key: an uncompressed point
        blob = field(b"ecdsa-sha2-nistp256") + field(b"nistp256") + field(der[-65:])
    else:
        raise ValueError("unexpected key: %d bytes" % len(der))
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def main(argv):
    ex, out = pathlib.Path(argv[0]), pathlib.Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)

    def write(name, value):
        text = value if isinstance(value, str) else json.dumps(value, indent=2) + "\n"
        (out / name).write_text(text, encoding="utf-8", newline="\n")

    keys = {k["keyid"]: k["public_key_pem"] for k in json.loads((ex / "slsa-build/trust.json").read_text("utf-8"))["keys"]}
    for name in ("preprocess", "train"):
        env = json.loads((ex / "slsa-build" / (name + ".intoto.jsonl")).read_text("utf-8"))
        write(name + ".named.json", env)
        pem = keys[env["signatures"][0]["keyid"]]
        env["signatures"][0]["keyid"] = fingerprint(pem)
        write(name + ".json", env)
        write(name + ".pem", pem)
        write(name + ".keyid", fingerprint(pem))
        if name == "preprocess":
            payload = base64.b64decode(env["payload"])
            changed = payload.replace(b"run-2026-10-28", b"run-2026-10-29")
            assert changed != payload
            write("preprocess.tampered.json", dict(env, payload=base64.b64encode(changed).decode()))
            st = json.loads(payload)

    dep = st["predicate"]["buildDefinition"]["resolvedDependencies"][0]
    assert dep["uri"].endswith("/")
    dep["uri"] = dep["uri"].rstrip("/")
    body = json.dumps(st).encode()
    write("adapted.statement.json", body.decode())
    key = out / "adapted.key"
    key.write_bytes(openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"))
    pem = openssl("pkey", "-in", str(key), "-pubout").decode()
    kind = env["payloadType"]
    pae = b"DSSEv1 %d %s %d %s" % (len(kind), kind.encode(), len(body), body)
    sig = openssl("dgst", "-sha256", "-sign", str(key), data=pae)
    key.unlink()
    write("adapted.json", {"payloadType": kind, "payload": base64.b64encode(body).decode(),
                           "signatures": [{"keyid": fingerprint(pem), "sig": base64.b64encode(sig).decode()}]})
    write("adapted.pem", pem)
    write("adapted.keyid", fingerprint(pem))

    graph = json.loads((ex / "openlineage/graph.json").read_text("utf-8"))
    assert SOURCE in [a["id"] for a in graph["artifacts"]] and not graph.get("policies")
    graph["policies"] = [{"id": "signed-only", "source": SOURCE, "trigger": "use", "require_verified": True}]
    write("graph-policy.json", graph)


if __name__ == "__main__":
    main(sys.argv[1:])
