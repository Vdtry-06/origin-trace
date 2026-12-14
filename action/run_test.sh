#!/usr/bin/env bash
# Offline tests for action/run.sh: input checks, platform names, checksum
# checks, the exit-code mapping and the step summary. CI runs it before the
# action itself (.github/workflows/action-test.yml).
set -u
here=$(cd "$(dirname "$0")" && pwd)
OT_SOURCE_ONLY=1 . "$here/run.sh"

fails_n=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails_n=$((fails_n + 1)); }
expect() { # name, want ("ok" or "fail"), command...
	local name=$1 want=$2
	shift 2
	if ("$@") >/dev/null 2>&1; then got=ok; else got=fail; fi
	[[ $got == "$want" ]] && pass "$name" || fail "$name (got $got, want $want)"
}

# Inputs that pass check_inputs; each case changes some.
base_inputs() {
	OT_GRAPH=g.json OT_EVENT=dataset_right_revoked:x OT_FAIL_ON=discrepancy
	OT_REVERIFY=false OT_KEYLESS=false OT_UPLOAD=true OT_ARTIFACT_NAME=origin-trace-audit
	OT_VERSION=v0.18.0 OT_BINARY_PATH= OT_KEYLESS_BINARY_PATH= OT_TRUST= OT_IMPORT_REPORT=
}
inputs() { (base_inputs; eval "$1"; check_inputs); }

expect "inputs: defaults" ok inputs ""
expect "inputs: no graph" fail inputs "OT_GRAPH="
expect "inputs: no event" fail inputs "OT_EVENT="
expect "inputs: fail-on affected" ok inputs "OT_FAIL_ON=affected"
expect "inputs: fail-on never" ok inputs "OT_FAIL_ON=never"
expect "inputs: fail-on unknown" fail inputs "OT_FAIL_ON=always"
expect "inputs: reverify yes" fail inputs "OT_REVERIFY=yes"
expect "inputs: reverify without trust" fail inputs "OT_REVERIFY=true"
expect "inputs: reverify with trust" ok inputs "OT_REVERIFY=true OT_TRUST=t.json"
expect "inputs: keyless without trust" fail inputs "OT_KEYLESS=true"
expect "inputs: keyless with trust" ok inputs "OT_KEYLESS=true OT_TRUST=t.json"
expect "inputs: keyless and reverify" fail inputs "OT_KEYLESS=true OT_REVERIFY=true OT_TRUST=t.json"
expect "inputs: no version" fail inputs "OT_VERSION="
expect "inputs: version without v" fail inputs "OT_VERSION=0.18.0"
expect "inputs: version with path" fail inputs "OT_VERSION=v0.18.0/../x"
expect "inputs: version with option" fail inputs "OT_VERSION=--help"
expect "inputs: version too old" fail inputs "OT_VERSION=v0.17.0"
expect "inputs: version newer" ok inputs "OT_VERSION=v1.2.10"
expect "inputs: binary-path, no version" ok inputs "OT_VERSION= OT_BINARY_PATH=/bin/ot"
expect "inputs: binary-path and keyless, no keyless binary" fail inputs "OT_BINARY_PATH=/bin/ot OT_KEYLESS=true OT_TRUST=t.json"
expect "inputs: both binary paths" ok inputs "OT_BINARY_PATH=/bin/ot OT_KEYLESS_BINARY_PATH=/bin/otk OT_KEYLESS=true OT_TRUST=t.json"
expect "inputs: artifact-name with .." fail inputs "OT_ARTIFACT_NAME=../x"
expect "inputs: artifact-name with /" fail inputs "OT_ARTIFACT_NAME=a/b"
expect "inputs: artifact-name starting with ." fail inputs "OT_ARTIFACT_NAME=.x"
expect "inputs: artifact-name empty" fail inputs "OT_ARTIFACT_NAME="

expect "inputs: import-report, v0.23.0" ok inputs "OT_VERSION=v0.23.0 OT_IMPORT_REPORT=r.json"
expect "inputs: import-report, v1.0.0" ok inputs "OT_VERSION=v1.0.0 OT_IMPORT_REPORT=r.json"
expect "inputs: import-report, v0.22.0" fail inputs "OT_VERSION=v0.22.0 OT_IMPORT_REPORT=r.json"
expect "inputs: import-report, binary-path (checked when run)" ok inputs "OT_VERSION= OT_BINARY_PATH=/bin/ot OT_IMPORT_REPORT=r.json"
msg=$( (base_inputs; OT_VERSION=v0.22.0 OT_IMPORT_REPORT=r.json; check_inputs) 2>&1)
[[ $msg == *"needs origin-trace v0.23.0 or later"* && $msg == *"uses v0.22.0"* && $msg == *"leave import-report out"* ]] &&
	pass "message: import-report with an old release says which and what to do" ||
	fail "message: import-report with an old release: $msg"
# One path per line: blank lines, CRs and surrounding spaces are dropped;
# spaces inside a path are kept.
got=$(OT_IMPORT_REPORT=$'a.json\r\n\n  dir with space/b.json  \n\t\n'; import_reports; printf '<%s>' "${REPORTS[@]}")
[[ $got == "<a.json><dir with space/b.json>" ]] && pass "import-report: one path per line" || fail "import-report: one path per line: $got"
got=$(OT_IMPORT_REPORT=; import_reports; echo "${#REPORTS[@]}")
[[ $got == 0 ]] && pass "import-report: empty gives none" || fail "import-report: empty: $got"
blank_reports_old() { (base_inputs; OT_VERSION=v0.22.0 OT_IMPORT_REPORT=$'\n  \n'; check_inputs); }
expect "inputs: import-report blank lines only, v0.22.0" ok blank_reports_old

msg=$( (base_inputs; OT_KEYLESS=true OT_REVERIFY=true OT_TRUST=t.json; check_inputs) 2>&1)
[[ $msg == *"counts every keyless record as unverified"* && $msg == *"set reverify: false"* ]] &&
	pass "message: keyless and reverify says why and what to use" ||
	fail "message: keyless and reverify: $msg"

expect "version: v0.18.0 >= v0.18.0" ok version_at_least v0.18.0 v0.18.0
expect "version: v0.18.1 >= v0.18.0" ok version_at_least v0.18.1 v0.18.0
expect "version: v0.9.0 < v0.18.0" fail version_at_least v0.9.0 v0.18.0
expect "version: v1.0.0 >= v0.18.0" ok version_at_least v1.0.0 v0.18.0

for c in "Linux X64 linux_amd64" "Linux ARM64 linux_arm64" "macOS X64 darwin_amd64" \
	"macOS ARM64 darwin_arm64" "Windows X64 windows_amd64.exe" "Windows ARM64 windows_arm64.exe"; do
	set -- $c
	got=$(platform "$1" "$2")
	[[ $got == "$3" ]] && pass "platform: $1 $2" || fail "platform: $1 $2 gave $got"
done
expect "platform: 32-bit" fail platform Linux X86
expect "platform: unknown OS" fail platform Plan9 X64
[[ $(asset origin-trace-keyless v0.18.0 linux_amd64) == origin-trace-keyless_v0.18.0_linux_amd64 ]] &&
	pass "asset name" || fail "asset name"

# Checksums against a directory of made-up release files.
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
printf 'binary\n' >"$dir/ot_linux"
printf 'other\n' >"$dir/ot_darwin"
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
{
	echo "$(sha "$dir/ot_linux")  ot_linux"
	echo "$(sha "$dir/ot_darwin")  ot_darwin"
	echo "$(sha "$dir/ot_darwin")  ot_dup"
	echo "$(sha "$dir/ot_darwin")  ot_dup"
} >"$dir/checksums.txt"
expect "checksum: match" ok check_checksum "$dir" ot_linux
printf 'binary!\n' >"$dir/ot_linux"
expect "checksum: one byte changed" fail check_checksum "$dir" ot_linux
expect "checksum: file not listed" fail check_checksum "$dir" ot_windows
expect "checksum: listed twice" fail check_checksum "$dir" ot_dup
expect "checksum: name is a prefix of a listed one" fail check_checksum "$dir" ot_

no_gh() { PATH="$dir/empty" require_gh; }
mkdir "$dir/empty"
expect "gh missing: stops" fail no_gh
msg=$( (PATH="$dir/empty" require_gh) 2>&1)
[[ $msg == *"does not skip that check"* ]] && pass "message: gh missing says the check is not skipped" ||
	fail "message: gh missing: $msg"

# fail-on x exit code, as in the table of docs/github-action.md.
for c in "discrepancy 0 ok" "discrepancy 3 ok" "discrepancy 4 fail" "discrepancy 1 fail" "discrepancy 2 fail" \
	"affected 0 ok" "affected 3 fail" "affected 4 fail" "affected 1 fail" "affected 2 fail" \
	"never 0 ok" "never 3 ok" "never 4 ok" "never 1 fail" "never 2 fail"; do
	set -- $c
	if fails "$1" "$2"; then got=fail; else got=ok; fi
	[[ $got == "$3" ]] && pass "fail-on $1, exit $2: $3" || fail "fail-on $1, exit $2: got $got"
done

for c in "0 0 0" "0 3 3" "0 4 4" "4 0 4" "4 3 4" "4 1 1" "4 2 2" "0 1 1" "1 0 1"; do
	set -- $c
	got=$(combine "$1" "$2")
	[[ $got == "$3" ]] && pass "combine keyless $1, audit $2: $3" || fail "combine keyless $1, audit $2: got $got"
done

SUMMARY_LIMIT=10
printf '0123456789' >"$dir/small.md"
[[ $(summary "$dir/small.md") == 0123456789 ]] && pass "summary: within limit, whole" || fail "summary: within limit"
printf '0123456789abc' >"$dir/big.md"
out=$(summary "$dir/big.md")
[[ $out == 0123456789* && $out == *"Report cut at 10 bytes of 13"* && $out != *abc* ]] &&
	pass "summary: over limit, cut with a note" || fail "summary: over limit: $out"

# What the script deletes. A sandbox with files that must survive; the
# script runs whole, in its own process, with a fake origin-trace.
sb="$dir/sandbox"
mkdir -p "$sb/work" "$sb/tmp/origin-trace-action/other" "$sb/tmp/origin-trace-action/mine"
touch "$sb/work/keep" "$sb/tmp/keep" "$sb/tmp/origin-trace-action/other/keep" "$sb/tmp/origin-trace-action/mine/stale"
printf '{}\n' >"$sb/work/graph.json"
cat >"$sb/fake-origin-trace" <<'EOF'
#!/usr/bin/env bash
# version prints $FAKE_VERSION (default dev). Otherwise logs its arguments to
# $FAKE_LOG when set, writes the report file (after -out, or after -o when
# -format is given) and exits 0.
[[ ${1:-} == version ]] && { echo "${FAKE_VERSION:-dev}"; exit 0; }
[[ -n ${FAKE_LOG:-} ]] && echo "$*" >>"$FAKE_LOG"
new=false
for a in "$@"; do [[ $a == -format ]] && new=true; done
while (($#)); do
	if [[ $1 == -out || ($1 == -o && $new == true) ]]; then shift; printf 'report\n' >"$1"; fi
	shift
done
EOF
cat >"$sb/fake-keyless" <<'EOF'
#!/usr/bin/env bash
# verify succeeds; verify -write fails.
for a in "$@"; do [[ $a == -write ]] && exit 1; done
exit 0
EOF
chmod +x "$sb/fake-origin-trace" "$sb/fake-keyless"
snapshot() { (cd "$sb" && find . | sort); }
run_main() { # extra env assignments...
	(cd "$sb/work" && env -i PATH="$PATH" OT_GRAPH="$sb/work/graph.json" OT_EVENT=dataset_right_revoked:x \
		OT_FAIL_ON=never OT_REVERIFY=false OT_KEYLESS=false OT_UPLOAD=false OT_ARTIFACT_NAME=mine \
		OT_BINARY_PATH="$sb/fake-origin-trace" "$@" bash "$here/run.sh") >/dev/null 2>&1
}
before=$(snapshot)
for c in "unset" "RUNNER_TEMP=" "RUNNER_TEMP=relative/tmp" "RUNNER_TEMP=."; do
	if [[ $c == unset ]]; then run_main; else run_main "$c"; fi
	rc=$?
	if ((rc != 0)) && [[ $(snapshot) == "$before" ]]; then
		pass "RUNNER_TEMP ${c#RUNNER_TEMP=}: stops, deletes and creates nothing"
	else
		fail "RUNNER_TEMP ${c#RUNNER_TEMP=}: exit $rc, sandbox changed: $(diff <(echo "$before") <(snapshot) | tr '\n' ' ')"
	fi
done
[[ ! -e /origin-trace-action && ! -e "$sb/work/origin-trace-action" ]] &&
	pass "RUNNER_TEMP unset: no origin-trace-action directory anywhere" || fail "an origin-trace-action directory was created"

run_main RUNNER_TEMP="$sb/tmp"
rc=$?
if ((rc == 0)) && [[ -f $sb/tmp/keep && -f $sb/tmp/origin-trace-action/other/keep && -f $sb/work/keep &&
	! -e $sb/tmp/origin-trace-action/mine/stale && -f $sb/tmp/origin-trace-action/mine/audit.json ]]; then
	pass "RUNNER_TEMP set: clears only origin-trace-action/<artifact-name>"
else
	fail "RUNNER_TEMP set: exit $rc; $(snapshot | tr '\n' ' ')"
fi

# keyless: when verify -write fails, the copy next to the graph is removed,
# and nothing else there.
run_main RUNNER_TEMP="$sb/tmp" OT_KEYLESS=true OT_TRUST="$sb/work/graph.json" OT_KEYLESS_BINARY_PATH="$sb/fake-keyless"
rc=$?
left=$(cd "$sb/work" && ls -A | tr '\n' ' ')
[[ $rc != 0 && $left == "graph.json keep " ]] && pass "keyless -write fails: its copy is removed, the graph kept" ||
	fail "keyless -write fails: exit $rc, left: $left"

# Output flags by version: -format/-o from v0.21.0, -o/-out before; a
# binary-path binary is asked its version, and a local build ("dev") gets
# the new flags.
for c in "v0.18.0 old" "v0.20.0 old" "v0.21.0 new" "v0.21.3 new" "v1.0.0 new" "dev new" "_ new"; do
	set -- $c
	v=${1#_}
	if new_output_flags "$v"; then got=new; else got=old; fi
	[[ $got == "$2" ]] && pass "output flags for '$v': $2" || fail "output flags for '$v': got $got"
done
for c in "v0.20.0 old" "v0.21.0 new" "dev new"; do
	set -- $c
	log="$sb/flags-$1.log"
	rm -f "$sb/tmp/origin-trace-action/mine/"audit.*
	run_main RUNNER_TEMP="$sb/tmp" FAKE_VERSION="$1" FAKE_LOG="$log"
	rc=$?
	if [[ $2 == new ]]; then
		want="-format json -o $sb/tmp/origin-trace-action/mine/audit.json"
		[[ $(grep -c -- '-format [a-z]* -o ' "$log") == 3 && $(grep -c -- ' -out ' "$log") == 0 ]]
	else
		want="-o json -out $sb/tmp/origin-trace-action/mine/audit.json"
		[[ $(grep -c -- '-o [a-z]* -out ' "$log") == 3 && $(grep -c -- '-format' "$log") == 0 ]]
	fi
	ok=$?
	if ((rc == 0 && ok == 0)) && grep -qF -- "$want" "$log" && [[ -f $sb/tmp/origin-trace-action/mine/audit.html ]]; then
		pass "binary $1: $2 output flags, three reports"
	else
		fail "binary $1: exit $rc; $(tr '\n' '|' <"$log")"
	fi
done

# import-report with a binary-path binary: passed to all three audits when
# the binary is v0.23.0 or later (or a local build); refused, before the
# audit runs, when it is older or a path is not a file.
printf '{}\n' >"$sb/work/r1.json"
printf '{}\n' >"$sb/work/r 2.json"
for c in "v0.23.0 ok" "dev ok" "v0.22.0 refused"; do
	set -- $c
	log="$sb/reports-$1.log"
	rm -f "$log"
	out=$(run_main RUNNER_TEMP="$sb/tmp" FAKE_VERSION="$1" FAKE_LOG="$log" OT_IMPORT_REPORT=$'r1.json\n\nr 2.json\n' 2>&1; echo "rc=$?")
	if [[ $2 == ok ]]; then
		[[ $out == *rc=0 && $(grep -c -- "-import-report r1.json -import-report r 2.json" "$log") == 3 ]]
	else
		[[ $out != *rc=0 && ! -s $log ]]
	fi && pass "import-report, binary $1: $2" || fail "import-report, binary $1: $out; $(tr '\n' '|' <"$log" 2>/dev/null)"
done
log="$sb/reports-missing.log"
out=$(run_main RUNNER_TEMP="$sb/tmp" FAKE_LOG="$log" OT_IMPORT_REPORT=missing.json 2>&1; echo "rc=$?")
[[ $out != *rc=0 && ! -s $log ]] && pass "import-report: a path that is not a file stops before the audit" ||
	fail "import-report: missing file: $out"
log="$sb/reports-none.log"
run_main RUNNER_TEMP="$sb/tmp" FAKE_LOG="$log"
[[ $? == 0 && $(grep -c -- "-import-report" "$log") == 0 ]] && pass "import-report: none, no flag" || fail "import-report: none"

# keyless with import reports: verify -write also writes a report, passed
# to the audit after the others, when origin-trace-keyless is v0.24.0 or
# later (or a local build); an older one writes none; without import
# reports, none is asked for.
cat >"$sb/fake-keyless-ok" <<'EOF'
#!/usr/bin/env bash
# version prints origin-trace-keyless $FAKE_KVERSION. verify logs its
# arguments to $FAKE_KLOG and writes the file after -report.
[[ ${1:-} == version ]] && { echo "origin-trace-keyless ${FAKE_KVERSION:-dev}"; exit 0; }
echo "$*" >>"$FAKE_KLOG"
while (($#)); do
	if [[ $1 == -report ]]; then shift; printf '{}\n' >"$1"; fi
	shift
done
exit 0
EOF
chmod +x "$sb/fake-keyless-ok"
kr="$sb/tmp/origin-trace-action/mine/import-keyless.json"
for c in "dev r1.json asked" "v0.24.0 r1.json asked" "v0.23.0 r1.json not" "dev _ not"; do
	set -- $c
	klog="$sb/k-$1-$2.log" log="$sb/a-$1-$2.log"
	rm -f "$klog" "$log" "$kr"
	touch "$klog" "$log"
	reports=${2#_}
	run_main RUNNER_TEMP="$sb/tmp" OT_KEYLESS=true OT_TRUST="$sb/work/graph.json" OT_KEYLESS_BINARY_PATH="$sb/fake-keyless-ok" \
		FAKE_KVERSION="$1" FAKE_KLOG="$klog" FAKE_LOG="$log" OT_IMPORT_REPORT="$reports"
	rc=$?
	if [[ $3 == asked ]]; then
		[[ $rc == 0 && $(grep -c -- "-write -report $kr" "$klog") == 1 && -f $kr &&
			$(grep -c -- "-import-report r1.json -import-report $kr" "$log") == 3 ]]
	else
		[[ $rc == 0 && $(grep -c -- "-report" "$klog") == 0 && $(grep -c -- "import-keyless" "$log") == 0 ]]
	fi && pass "keyless $1, import reports '${reports}': report $3" ||
		fail "keyless $1, import reports '${reports}': exit $rc; $(tr '\n' '|' <"$klog") $(tr '\n' '|' <"$log")"
done

# With a real binary (OT_TEST_BINARY, set in CI), the action's log has no
# deprecation warning.
if [[ -n ${OT_TEST_BINARY:-} ]]; then
	real_log="$sb/real.log"
	(cd "$here/.." && env -i PATH="$PATH" OT_GRAPH=examples/openlineage/graph.json \
		OT_EVENT=dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads \
		OT_FAIL_ON=never OT_REVERIFY=false OT_KEYLESS=false OT_UPLOAD=false OT_ARTIFACT_NAME=real \
		OT_BINARY_PATH="$OT_TEST_BINARY" RUNNER_TEMP="$sb/tmp" bash "$here/run.sh") >"$real_log" 2>&1
	rc=$?
	r="$sb/tmp/origin-trace-action/real"
	if ((rc == 0)) && ! grep -qi deprecated "$real_log" && [[ -s $r/audit.json && -s $r/audit.md && -s $r/audit.html ]]; then
		pass "real binary: three reports, no deprecation warning in the log"
	else
		fail "real binary: exit $rc; $(tr '\n' '|' <"$real_log")"
	fi
else
	echo "skip real binary: OT_TEST_BINARY not set"
fi

touch "$sb/work/.origin-trace-action.notours.json" "$sb/work/other.json"
remove_copy "$sb/work/.origin-trace-action.notours.json" 2>/dev/null
remove_copy "$sb/work/other.json" 2>/dev/null
[[ -f $sb/work/.origin-trace-action.notours.json && -f $sb/work/other.json ]] &&
	pass "remove_copy: refuses a name mktemp did not give" || fail "remove_copy removed a file it did not make"
expect "remove_copy: empty path stops" fail remove_copy ""

if ((fails_n > 0)); then
	echo "$fails_n failed"
	exit 1
fi
echo "all passed"
