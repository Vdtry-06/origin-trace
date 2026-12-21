"""Check that the recorded results still support docs/comparison.md.

Usage: python3 -I e2e/compare/check.py <results dir>

Each check is one fact the table states, whichever tool it favours. If a
new version of a tool changes one, this fails and the table must be read
again. Standard library only.
"""

import pathlib
import sys

RAW = "840bef319f5145c6677be7ee060e63860bac3b8b949bfb0ae7eab81dfbab0bd4"
CLEAN = "2329964a2db786cff53a3dc9a2775c525b70835b0a3c3ce8070152b942af509d"
MODEL = "a3bc7702f6926ee71d4d71cfda353f73b9f361cc6f2cd5bb25199f2db80b6d66"


def guac_ref(steps):
    """Every file whose sha256 is listed appears as a documentRef."""
    sums = [x.split()[0] for x in steps[1].splitlines() if x.endswith(".json") and not x.startswith("$")]
    return len(sums) == 2 and all("sha256_" + s in steps[0] for s in sums)


def main(argv):
    res = pathlib.Path(argv[0])

    def steps(name):
        text = (res / name).read_text("utf-8")
        return ["$ " + s for s in ("\n" + text).split("\n$ ")[1:]]

    mz_load, guac_load, guac_a, guac_b = steps("marquez/load.txt"), steps("guac/load.txt"), steps("guac/a.txt"), steps("guac/b.txt")
    mz_a, guac_c = steps("marquez/a.txt")[0], steps("guac/c.txt")
    ot = {q: steps("origin-trace/%s.txt" % q)[0] for q in "abcde"}
    one, none = "completed ingesting 1 documents of 1", "0 of 1 were successful"
    checks = {
        "Marquez takes the four events": mz_load[0].count("201") == 4,
        "Marquez lineage reaches the S3 export": '"id": "dataset:s3://example-raw:photos-2026-10/"' in mz_a,
        "Marquez lineage has no model": "vit-ft-photos" not in mz_a and MODEL not in mz_a,
        "Marquez keeps the digest facet": RAW in steps("marquez/b.txt")[0],
        "Marquez shows a failed and a completed run": '"FAILED"' in steps("marquez/c.txt")[0] and '"COMPLETED"' in steps("marquez/c.txt")[0],
        "Marquez returns the events it received": '"totalCount": 4' in steps("marquez/d.txt")[0],
        "GUAC refuses a named keyid": none in guac_load[0] and "threshold" in guac_load[0],
        "GUAC refuses the URI ending in /": none in guac_load[1] and "purl is missing name" in guac_load[1],
        "GUAC takes the training attestation": one in guac_load[2],
        "GUAC takes the adapted attestation": one in guac_load[3],
        "GUAC path reaches the model": all(d in guac_a[2] for d in (RAW, CLEAN, MODEL)),
        "GUAC refuses a changed payload": none in guac_b[0],
        "GUAC refuses a signed envelope without its key": none in guac_b[1],
        "GUAC takes an unsigned statement": one in guac_b[2],
        "GUAC returns both records of one subject": "adapted.json" in guac_b[3] and "adapted.statement.json" in guac_b[3],
        "GUAC's SLSA type has no signature field": '"origin"' in guac_b[4] and not any(w in guac_b[4].lower() for w in ("sign", "verif", "key")),
        "GUAC labels only what the user names": "badLink" not in guac_c[1] and RAW in guac_c[2] and MODEL not in guac_c[2],
        "GUAC records the digest of the document it read": guac_ref(steps("guac/d.txt")),
        "origin-trace reaches the model": "affected=3 needs_review=0" in ot["a"] and "sha256:a3bc7702f692" in ot["a"],
        "origin-trace lists 2 edges without a valid signature": "edges_without_valid_signed_evidence  2/7" in ot["b"],
        "origin-trace has 3 to review under the policy": "affected=0 needs_review=3" in ot["c"],
        "origin-trace re-reads 10 and skips 2": "verified 12 evidence: ok=10 skipped=2" in ot["d"],
        "origin-trace names one gap for 3 findings": "3 findings need review; 1 gap settles" in ot["e"],
    }
    for name, ok in checks.items():
        print("%s  %s" % ("ok  " if ok else "FAIL", name))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
