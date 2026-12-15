# Getting started: from zero to a first audit report in 15 minutes

Part A takes about 15 minutes. It installs a verified binary and produces an audit report on a bundled example. Part B connects your own pipeline (Airflow through OpenLineage, builds through GitHub artifact attestations); it takes longer, and it says plainly which joins are automatic and which are not.

Part A runs word for word in CI ([docs-test](../.github/workflows/docs-test.yml)) on Linux, macOS (Apple silicon) and Windows (PowerShell 7 and Windows PowerShell 5.1), with the latest release, whenever these pages change. Part B steps 5–7 were checked on 2026-12-03 against GitHub CLI 2.106.0, `actions/attest` v4.2.2, `apache-airflow-providers-openlineage` 2.21.1 and OpenLineage 1.55.0.

**You need:** `curl` and `git`; the [GitHub CLI](https://cli.github.com/) (`gh`), to check who built the binary; and, for the SBOM in step 2 and for listing IDs in step 7, [`jq`](https://jqlang.org/) (optional). On Windows, PowerShell has what `curl` and `sha256sum` do here; you still need `git` and `gh`.

## Part A: a verified binary and a first audit report

### 1. Download and check the binary (about 3 minutes)

The commands use the current release, v0.25.0; any [later release](https://github.com/Vdtry-06/origin-trace/releases/latest) works the same way. Each release has a binary per system, named `origin-trace_<tag>_<os>_<arch>`:

| System | `<os>` | `<arch>` |
|---|---|---|
| Linux on x86-64 | `linux` | `amd64` |
| Linux on ARM | `linux` | `arm64` |
| macOS on Apple silicon (M1 and later) | `darwin` | `arm64` |
| macOS on Intel | `darwin` | `amd64` |
| Windows | `windows` | `amd64` or `arm64`, with `.exe` |

On Linux and macOS, `uname -m` says which: `x86_64` is `amd64`, and `arm64` or `aarch64` is `arm64`. The commands below pick it for you. A terminal that runs under Rosetta on Apple silicon says `x86_64`; the `amd64` binary then runs too, under Rosetta.

<!-- doc-test: linux macos -->
```sh
TAG=v0.25.0
OS=$(uname -s | tr '[:upper:]' '[:lower:]')                 # linux or darwin
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')  # amd64 or arm64
FILE="origin-trace_${TAG}_${OS}_${ARCH}"
BASE=https://github.com/Vdtry-06/origin-trace/releases/download/$TAG
curl -sSfLO "$BASE/$FILE"
curl -sSfLO "$BASE/checksums.txt"
```

Check the download against `checksums.txt`. On Linux:

<!-- doc-test: linux -->
```sh
sha256sum -c checksums.txt --ignore-missing
```

On macOS, which has `shasum` instead of `sha256sum`:

<!-- doc-test: macos -->
```sh
grep "  $FILE\$" checksums.txt | shasum -a 256 -c
```

Expect `origin-trace_v0.25.0_linux_amd64: OK`, with your system's name.

**On macOS, download with `curl`, as above.** A file downloaded with a web browser is marked with the `com.apple.quarantine` attribute, and Gatekeeper then refuses to run it: the binary is not signed by Apple. If you downloaded it with a browser, check it as below first, then remove the mark:

```sh
xattr -d com.apple.quarantine "$FILE"
```

On Windows, in PowerShell (on arm64, write `arm64`):

<!-- doc-test: windows -->
```powershell
$TAG = "v0.25.0"
$FILE = "origin-trace_${TAG}_windows_amd64.exe"
$BASE = "https://github.com/Vdtry-06/origin-trace/releases/download/$TAG"
Invoke-WebRequest "$BASE/$FILE" -OutFile $FILE
Invoke-WebRequest "$BASE/checksums.txt" -OutFile checksums.txt
$want = (Select-String -Path checksums.txt -Pattern "  $([regex]::Escape($FILE))$").Line.Split(" ")[0]
if ((Get-FileHash $FILE -Algorithm SHA256).Hash.ToLower() -eq $want) { "${FILE}: OK" } else { "${FILE}: FAILED" }
```

The checksum only shows the download is intact: `checksums.txt` comes from the same release. To check **who built it**, verify the build provenance with the [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify):

<!-- doc-test: linux macos -->
```sh
gh attestation verify "$FILE" \
  --repo Vdtry-06/origin-trace \
  --signer-workflow Vdtry-06/origin-trace/.github/workflows/release.yml
```

In PowerShell:

<!-- doc-test: windows -->
```powershell
gh attestation verify $FILE --repo Vdtry-06/origin-trace --signer-workflow Vdtry-06/origin-trace/.github/workflows/release.yml
```

This checks the Sigstore signature, that the file's digest is a subject of the attestation, and that the attestation was produced by this repository's release workflow. `--signer-workflow` takes `[host/]<owner>/<repo>/<path to workflow>`. It passed if it exits 0: in a terminal it also says so, but when its output goes to a file or a pipe it prints nothing. On failure it prints why and exits 1.

### 2. Check the SBOM (about 1 minute)

Each binary comes with an SBOM, `<binary name>.spdx.json`, in **SPDX 2.3 JSON**. It is listed in `checksums.txt` and is a subject of the same provenance:

<!-- doc-test: linux macos -->
```sh
curl -sSfLO "$BASE/$FILE.spdx.json"
gh attestation verify "$FILE.spdx.json" --repo Vdtry-06/origin-trace
jq -r '.spdxVersion, (.packages[] | "\(.name) \(.versionInfo)")' "$FILE.spdx.json"
```

In PowerShell, without `jq`:

<!-- doc-test: windows -->
```powershell
Invoke-WebRequest "$BASE/$FILE.spdx.json" -OutFile "$FILE.spdx.json"
gh attestation verify "$FILE.spdx.json" --repo Vdtry-06/origin-trace
$s = Get-Content "$FILE.spdx.json" -Raw | ConvertFrom-Json
$s.spdxVersion; $s.packages | ForEach-Object { "$($_.name) $($_.versionInfo)" }
```

Expect `SPDX-2.3`, the module `github.com/Vdtry-06/origin-trace` at the release's version, and `stdlib` with the Go version; the other lines name the binary itself. The SBOM covers the Go binary only; see [verification](verification.md#sbom).

### 3. Install (about 1 minute)

On Linux and macOS, into `~/.local/bin`:

<!-- doc-test: linux macos -->
```sh
mkdir -p ~/.local/bin
install -m 0755 "$FILE" ~/.local/bin/origin-trace
export PATH="$HOME/.local/bin:$PATH"   # if it is not on your PATH yet
origin-trace version
```

Expect `v0.25.0`. The `export` lasts for this shell; to keep it, add the line to your shell's profile (`~/.bashrc`, `~/.zshrc`). On Windows:

<!-- doc-test: windows -->
```powershell
New-Item -ItemType Directory -Force "$HOME\bin" | Out-Null
Copy-Item $FILE "$HOME\bin\origin-trace.exe"
$env:PATH = "$HOME\bin;$env:PATH"   # this session; add it in Settings > Environment Variables to keep it
origin-trace version
```

### 4. A first audit report (about 5 minutes)

The repository's [OpenLineage example](../examples/openlineage/README.md) joins an Airflow export from Postgres to a signed preprocessing and training build. The report is written to your home directory, outside the clone, so the example's own `audit.html` stays as it is:

<!-- doc-test: linux macos -->
```sh
git clone --depth 1 https://github.com/Vdtry-06/origin-trace
cd origin-trace/examples/openlineage
origin-trace verify -g graph.json -trust ../slsa-build/trust.json -base ..
origin-trace coverage -g graph.json -trust ../slsa-build/trust.json -reverify -base ..
origin-trace audit -g graph.json \
  -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads" \
  -trust ../slsa-build/trust.json -reverify -base .. -format html -o "$HOME/audit.html"
echo $?   # 3: something is affected
```

In PowerShell:

<!-- doc-test: windows -->
```powershell
git clone --depth 1 https://github.com/Vdtry-06/origin-trace
cd origin-trace/examples/openlineage
origin-trace verify -g graph.json -trust ../slsa-build/trust.json -base ..
origin-trace coverage -g graph.json -trust ../slsa-build/trust.json -reverify -base ..
origin-trace audit -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads" -trust ../slsa-build/trust.json -reverify -base .. -format html -o "$HOME/audit.html"
$LASTEXITCODE   # 3: something is affected
```

What to expect:

- `verify` prints `verified 12 evidence: ok=10 skipped=2` and exits 0. `ok` means the source record was read again and matches the graph. The two `skipped` are the OpenLineage edges: OpenLineage events are not signed, so there is no signed record to check again ([what each result means](verification.md#re-verifying-recorded-evidence)).
- `coverage` prints a table of gaps, then the items behind each: the two OpenLineage edges have no valid signed evidence, and the two Postgres tables have neither a digest nor a recorded version.
- `audit` exits 3: something is affected.

Open `audit.html` in your home directory. It lists the three affected artifacts, each path hop by hop with its evidence and re-verified status. It also lists the three coverage gaps on those paths: the OpenLineage edge from `photo_uploads` is unsigned, and the table has neither a digest nor a recorded version. Last come the report's limits. [Audit](audit.md) explains every section and the exit codes.

## Part B: your own pipeline

### 5. Airflow: emit OpenLineage events to a file

Install the [OpenLineage provider](https://airflow.apache.org/docs/apache-airflow-providers-openlineage/stable/index.html) (2.21.1 needs Airflow 2.11 or later) and configure a transport. The provider takes the [OpenLineage client transport](https://openlineage.io/docs/client/python/configuration) as JSON in `[openlineage] transport` ([configuration reference](https://airflow.apache.org/docs/apache-airflow-providers-openlineage/stable/configurations-ref.html)). The `file` transport with `append` writes one event per line, which `import openlineage` reads:

```sh
pip install apache-airflow-providers-openlineage
export AIRFLOW__OPENLINEAGE__NAMESPACE=my_airflow_instance
export AIRFLOW__OPENLINEAGE__TRANSPORT='{"type": "file", "log_file_path": "/var/lib/airflow/openlineage/events.jsonl", "append": true}'
```

After some DAG runs:

```sh
origin-trace import openlineage /var/lib/airflow/openlineage/events.jsonl -into graph.json
```

What to expect, and what not to:

- Which datasets appear depends on the operators: the provider reports lineage for operators that support it. Check the events.
- Datasets get the ID `namespace/name`. A dataset becomes versioned (`namespace/name@version`) only if its events carry the [version facet](importing.md#dataset-versions); whether they do depends on the operator.
- OpenLineage events are not signed. Their edges are `unsigned`, and coverage lists them under `edges_without_valid_signed_evidence`.

**For a file the job writes, add its digest.** The provider does not emit the `originTrace_digest` facet; without it, the event names the file's location, not its content, and a build that names the file by digest gets only a version of that location: an event on the location makes what derives from the build needs review, not affected. Where your producer or a custom extractor builds the output dataset of an event, add the facet computed from the file it wrote. [`integrations/python/origin_trace_facet.py`](../integrations/python/origin_trace_facet.py) is one file, standard library only:

```python
from origin_trace_facet import digest_facets

# dataset: the output dataset of the event, as JSON (a dict)
dataset["facets"].update(digest_facets("/data/features.parquet"))  # adds "originTrace_digest"
```

Outside Python, `origin-trace facet digest /data/features.parquet` prints the same facet, keyed by the path. Both hash the file from one open descriptor and refuse links, directories and special files; see [the facet](importing.md#generating-the-predicate-and-the-facet).

### 6. GitHub Actions: attest what the build used

In the workflow that trains the model, write the build's SLSA predicate with `origin-trace predicate slsa`, then sign it with [`actions/attest`](https://github.com/actions/attest) (v4.2.2) as a custom predicate. Without a predicate input, `actions/attest` writes its own provenance, which names the workflow's source but not the data the build read.

```yaml
permissions:
  contents: read
  id-token: write          # OIDC token for the Sigstore signing certificate
  attestations: write      # store the attestation
  artifact-metadata: write # artifact storage record
steps:
  # … install origin-trace (step 1), train model.safetensors from features.parquet …
  - name: predicate
    run: |
      origin-trace predicate slsa \
        -build-type https://github.com/my-org/my-repo/blob/main/docs/train-build-type.md \
        -builder "https://github.com/${GITHUB_REPOSITORY}/.github/workflows/train.yml" \
        -dep-file data/features.parquet \
        -dep postgres://db.example.com:5432/shop.public.orders \
        -dataset-version postgres://db.example.com:5432/shop.public.orders=2026-11-28 \
        -dep "git+https://github.com/${GITHUB_REPOSITORY}@${GITHUB_REF}=gitCommit:${GITHUB_SHA}" \
        -param workflow=train.yml \
        -o predicate.json
  - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2
    with:
      subject-path: model.safetensors
      predicate-type: https://slsa.dev/provenance/v1
      predicate-path: predicate.json
```

A complete workflow, for reading only, is in [`examples/github-actions/train.yml`](../examples/github-actions/train.yml).

- `-dep-file` names a file by the path as typed, with its sha256. Use a path relative to the workspace: an absolute path is warned about, since it may reveal host or user names in a public attestation.
- `-dep` takes a URI, with a digest after a last `=<alg>:` when there is one. A warehouse table has no digest; `-dataset-version` records which version was read ([joining warehouse tables](importing.md#joining-warehouse-tables)).
- The predicate is **what the workflow says** it used. `builder.id` here names the workflow and is chosen by it, not attested by GitHub: whoever checks the attestation must accept this signer (the workflow's identity) for this builder, as SLSA requires.

To import the attestation, [download it](https://cli.github.com/manual/gh_attestation_download) and import the file as is. origin-trace reads the Sigstore bundles in it directly:

```sh
gh attestation download model.safetensors --repo my-org/my-repo   # writes sha256:<digest>.jsonl (sha256-<digest>.jsonl on Windows)
origin-trace import intoto sha256:*.jsonl -into graph.json -subject-kind model -dependency-kind dataset
```

Limits that apply here:

- **`origin-trace` alone cannot verify these signatures.** `actions/attest` signs keyless, with short-lived Sigstore certificates, and `origin-trace` verifies raw public keys only. The evidence is recorded as `unverified`. The separate `origin-trace-keyless` binary checks it and records the result: `origin-trace-keyless verify -g graph.json -trust trust.json -tuf -write`, with your workflow as a trusted identity in `trust.json` ([keyless signatures](verification.md#keyless-signatures), [example](../examples/keyless/README.md)). For a private repository, use `-trusted-root` with the output of `gh attestation trusted-root` instead of `-tuf`.
- According to the action's README, artifact attestations are available for public repositories on all current GitHub plans, and for private or internal ones only on GitHub Enterprise Cloud. See also [Using artifact attestations](https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds).

### 7. Join, check and audit

Run these where you ran the imports of steps 5 and 6: `graph.json` is the file their `-into graph.json` created, and both imports added to the same one.

```sh
origin-trace validate graph.json
origin-trace coverage -g graph.json
jq -r '.artifacts[] | select(.kind == "dataset") | .id' graph.json
origin-trace audit -g graph.json -e "dataset_right_revoked:<dataset ID>" -format html -o audit.html
```

`<dataset ID>` is the dataset's ID in `graph.json`, which the `jq` line lists. A dataset from OpenLineage has the ID `<namespace>/<name>`, as its events name it, for example `postgres://db.example.com:5432/shop.public.orders`; a versioned one ends in `@<version>`. Without `jq`, look for `"id"` in `graph.json`.

**How the OpenLineage part and the attested part join.**

- **By digest**, when the dataset carries the `originTrace_digest` facet (step 5) and the predicate names the same file with `-dep-file` or a digest (step 6). This is the strong join.
- **By place**, when the dataset is in a file or object store (S3, GCS, HDFS, Azure Blob, files) without the digest facet and the predicate names the same location ([places and uris](importing.md#places-and-uris)). The dataset is the place; the file the predicate names with a digest is a version of it, and one it names with `-dep` without a digest is the place itself, by name. Either is weaker than a digest: an event on the place makes the model needs review at most, and `coverage` and the audit report mark it.
- **By table name**, for a Postgres table named as OpenLineage names it ([joining warehouse tables](importing.md#joining-warehouse-tables)). Also a join by name. Without `-dataset-version`, an event on one version marks the model needs_review, since which version it read is not known.
- **Not at all** otherwise, for example for another warehouse. The graph then has two disconnected parts, and an event on the table will not reach the model. `coverage` and the audit report show this: models without recorded inputs, edges without signed evidence, datasets without a version.

For the whole path on real tools, see the [end-to-end test](../e2e/README.md). It runs Airflow, dbt and Postgres on GitHub Actions, from a source table to a signed model and an audit, and lists what the real integrations do with host names, ports and special table names.

## Next

To try origin-trace on one real case of your own for a week, see [running a pilot](pilot.md). It adds `import -report` and `origin-trace stats`, which write counts you can share without sharing your graph.
