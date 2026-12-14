#!/usr/bin/env bash
# The GitHub Action's work, run by action.yml. Inputs arrive as environment
# variables (OT_*), never interpolated into the script, as GitHub's
# security hardening guide recommends:
# https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions
# (read 2026-12-04).
#
# Release binaries are checked before use: their line in checksums.txt, then
# `gh attestation verify` against the release's attached provenance bundle,
# bound to this repository, the release workflow, the tag and a GitHub-hosted
# runner. Flags as in gh 2.106.0
# (https://cli.github.com/manual/gh_attestation_verify, read 2026-12-04).
#
# Sourced with OT_SOURCE_ONLY=1, it only defines its functions (for tests).
set -u

REPO="Vdtry-06/origin-trace"
SIGNER_WORKFLOW="Vdtry-06/origin-trace/.github/workflows/release.yml"
MIN_VERSION="v0.18.0"
# FLAGS_VERSION is the first release whose audit takes -format <format> and
# -o <file>; older releases take -o <format> -out <file>, which later
# releases still accept for a while with a deprecation warning.
FLAGS_VERSION="v0.21.0"
# IMPORT_REPORT_VERSION is the first release whose audit takes
# -import-report.
IMPORT_REPORT_VERSION="v0.23.0"
# KEYLESS_REPORT_VERSION is the first release whose origin-trace-keyless
# verify -write takes -report.
KEYLESS_REPORT_VERSION="v0.24.0"
# Largest audit summary written to $GITHUB_STEP_SUMMARY: GitHub refuses a
# step summary over 1 MiB, so keep room for the note.
SUMMARY_LIMIT=1000000

die() {
	echo "::error title=origin-trace::$*" >&2
	exit 1
}

# valid_version accepts vMAJOR.MINOR.PATCH only, so a version can never
# carry a path or an option into a URL or a command.
valid_version() {
	[[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
}

# version_at_least VERSION MIN: true when VERSION >= MIN (both valid).
version_at_least() {
	local a b i
	IFS=. read -r -a a <<<"${1#v}"
	IFS=. read -r -a b <<<"${2#v}"
	for i in 0 1 2; do
		((10#${a[i]} > 10#${b[i]})) && return 0
		((10#${a[i]} < 10#${b[i]})) && return 1
	done
	return 0
}

# is_bool accepts the two spellings of a boolean input.
is_bool() {
	[[ $1 == true || $1 == false ]]
}

# import_reports sets REPORTS to the paths in OT_IMPORT_REPORT, one per
# line; blank lines, a CR at the end of a line and spaces around a path are
# ignored.
import_reports() {
	local line
	REPORTS=()
	while IFS= read -r line || [[ -n $line ]]; do
		line=${line%$'\r'}
		line=${line#"${line%%[![:space:]]*}"}
		line=${line%"${line##*[![:space:]]}"}
		[[ -n $line ]] && REPORTS+=("$line")
	done <<<"${OT_IMPORT_REPORT:-}"
	return 0
}

# check_reports_version VERSION: with import reports, stops unless
# origin-trace VERSION takes audit -import-report. A version that is not a
# release (a local build prints "dev") is taken to be current.
check_reports_version() {
	((${#REPORTS[@]} > 0)) || return 0
	valid_version "$1" || return 0
	version_at_least "$1" "$IMPORT_REPORT_VERSION" ||
		die "input import-report needs origin-trace $IMPORT_REPORT_VERSION or later, whose audit takes -import-report; this run uses $1. Set version to $IMPORT_REPORT_VERSION or later, or leave import-report out"
}

# check_inputs refuses inputs that cannot work together, with the reason and
# what to use instead. Uses OT_* variables.
check_inputs() {
	local b
	[[ -n ${OT_GRAPH:-} ]] || die "input graph is required"
	[[ -n ${OT_EVENT:-} ]] || die "input event is required, as <type>:<target>"
	case ${OT_FAIL_ON:-} in
	discrepancy | affected | never) ;;
	*) die "input fail-on must be discrepancy, affected or never, not \"${OT_FAIL_ON:-}\"" ;;
	esac
	[[ ${OT_ARTIFACT_NAME:-} =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "input artifact-name may hold letters, digits, '.', '_' and '-' only, and must start with a letter or digit, not \"${OT_ARTIFACT_NAME:-}\""
	for b in OT_REVERIFY OT_KEYLESS OT_UPLOAD; do
		is_bool "${!b:-}" || die "input ${b#OT_} must be true or false, not \"${!b:-}\""
	done
	if [[ $OT_REVERIFY == true && -z ${OT_TRUST:-} ]]; then
		die "input reverify needs trust: re-verification checks signatures against a trust root"
	fi
	if [[ $OT_KEYLESS == true && -z ${OT_TRUST:-} ]]; then
		die "input keyless needs trust: a trust root with the identities you accept"
	fi
	if [[ $OT_KEYLESS == true && $OT_REVERIFY == true ]]; then
		die "inputs keyless and reverify cannot be used together: with reverify, origin-trace counts every keyless record as unverified, because only origin-trace-keyless can check it. With keyless: true the action already re-verifies all evidence with origin-trace-keyless before the audit; set reverify: false (or leave it out)"
	fi
	import_reports
	if [[ -n ${OT_BINARY_PATH:-} ]]; then
		if [[ $OT_KEYLESS == true && -z ${OT_KEYLESS_BINARY_PATH:-} ]]; then
			die "input binary-path is set, so keyless also needs keyless-binary-path"
		fi
		return 0
	fi
	[[ -n ${OT_VERSION:-} ]] || die "input version is required (for example v0.24.0), unless binary-path is set"
	valid_version "$OT_VERSION" || die "input version must look like v0.24.0, not \"$OT_VERSION\""
	version_at_least "$OT_VERSION" "$MIN_VERSION" || die "input version $OT_VERSION is older than $MIN_VERSION, the first release this action supports"
	check_reports_version "$OT_VERSION"
}

# new_output_flags VERSION: true when origin-trace VERSION takes -format and
# -o <file>. A version that is not a release (a local build prints "dev")
# is taken to be current.
# keyless_reports VERSION: whether origin-trace-keyless VERSION takes
# -report with -write (a version that is not a release, such as dev, is
# taken to).
keyless_reports() {
	valid_version "$1" || return 0
	version_at_least "$1" "$KEYLESS_REPORT_VERSION"
}
new_output_flags() {
	valid_version "$1" || return 0
	version_at_least "$1" "$FLAGS_VERSION"
}

# platform prints the release name suffix for a runner: <os>_<arch>[.exe].
platform() {
	local os arch
	case $1 in
	Linux) os=linux ;;
	macOS) os=darwin ;;
	Windows) os=windows ;;
	*) return 1 ;;
	esac
	case $2 in
	X64) arch=amd64 ;;
	ARM64) arch=arm64 ;;
	*) return 1 ;;
	esac
	if [[ $os == windows ]]; then
		echo "${os}_${arch}.exe"
	else
		echo "${os}_${arch}"
	fi
}

# asset NAME VERSION PLATFORM prints a release file name.
asset() {
	echo "${1}_${2}_${3}"
}

sha256_check() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum -c -
	else
		shasum -a 256 -c -
	fi
}

# check_checksum DIR FILE: FILE's line in DIR/checksums.txt must exist once
# and match.
check_checksum() {
	local dir=$1 file=$2 lines
	lines=$(awk -v f="$file" '$2 == f || $2 == "*" f' "$dir/checksums.txt")
	[[ -n $lines && $(printf '%s\n' "$lines" | wc -l) -eq 1 ]] || {
		echo "::error title=origin-trace::$file is not listed once in checksums.txt" >&2
		return 1
	}
	(cd "$dir" && printf '%s\n' "$lines" | sha256_check >/dev/null) || {
		echo "::error title=origin-trace::$file does not match checksums.txt" >&2
		return 1
	}
}

# require_gh stops when gh is missing: the attestation check is never skipped.
require_gh() {
	command -v gh >/dev/null 2>&1 || die "gh (GitHub CLI) is not installed on this runner. The action checks the provenance of the binaries it downloads with gh attestation verify, and does not skip that check. Use a GitHub-hosted runner, which has gh, or install gh before this step"
}

# check_attestation DIR FILE BUNDLE VERSION [WORKFLOW]: FILE's provenance in
# the release's bundle was signed by the release workflow of this
# repository, for the tag, on a GitHub-hosted runner. --bundle verifies
# offline from the attached bundle, so no token is needed.
check_attestation() {
	local dir=$1 file=$2 bundle=$3 version=$4 workflow=${5:-$SIGNER_WORKFLOW}
	gh attestation verify "$dir/$file" \
		--bundle "$dir/$bundle" \
		--repo "$REPO" \
		--signer-workflow "$workflow" \
		--source-ref "refs/tags/$version" \
		--deny-self-hosted-runners >/dev/null || {
		echo "::error title=origin-trace::$file: gh attestation verify failed: its provenance does not show it was built by $workflow from $REPO at $version" >&2
		return 1
	}
}

# download VERSION FILE DIR fetches one release file.
download() {
	local url="https://github.com/$REPO/releases/download/$1/$2"
	curl -fsSL --retry 3 --proto '=https' -o "$3/$2" "$url" || {
		echo "::error title=origin-trace::cannot download $url" >&2
		return 1
	}
}

# fetch_binary NAME VERSION PLATFORM DIR downloads NAME's binary for the
# platform, checks it, and prints its path.
fetch_binary() {
	local name=$1 version=$2 plat=$3 dir=$4 file bundle
	file=$(asset "$name" "$version" "$plat")
	bundle="${name}_${version}.intoto.jsonl"
	[[ -f $dir/checksums.txt ]] || download "$version" checksums.txt "$dir" || return 1
	download "$version" "$file" "$dir" || return 1
	download "$version" "$bundle" "$dir" || return 1
	check_checksum "$dir" "$file" || return 1
	check_attestation "$dir" "$file" "$bundle" "$version" || return 1
	chmod +x "$dir/$file"
	echo "$dir/$file"
}

# combine KEYLESS_EXIT AUDIT_EXIT: an error or usage error first, then a
# discrepancy (4) from either, then the audit's own result.
combine() {
	local k=$1 a=$2
	case $a in 1 | 2) echo "$a"; return ;; esac
	case $k in 0) ;; 4) echo 4; return ;; *) echo 1; return ;; esac
	echo "$a"
}

# fails FAIL_ON EXIT: true when the action must fail for this exit code.
fails() {
	case $2 in
	0) return 1 ;;
	3) [[ $1 == affected ]] ;;
	4) [[ $1 != never ]] ;;
	*) return 0 ;;
	esac
}

# describe EXIT prints what an exit code means.
describe() {
	case $1 in
	0) echo "no affected artifact" ;;
	1) echo "error" ;;
	2) echo "usage error" ;;
	3) echo "affected artifacts (or artifacts that need review)" ;;
	4) echo "discrepancy: the graph claims more than its source records support" ;;
	*) echo "unexpected exit code" ;;
	esac
}

# summary FILE: the Markdown report, cut short when GitHub would refuse it.
summary() {
	local size
	size=$(wc -c <"$1")
	if ((size <= SUMMARY_LIMIT)); then
		cat "$1"
	else
		head -c "$SUMMARY_LIMIT" "$1"
		printf '\n\n**Report cut at %d bytes of %d** (GitHub limits a step summary to 1 MiB). The full report is in the uploaded artifact.\n' "$SUMMARY_LIMIT" "$size"
	fi
}

# keyless_args GRAPH sets KARGS, the arguments of origin-trace-keyless
# verify for GRAPH.
keyless_args() {
	KARGS=(-g "$1" -trust "$OT_TRUST")
	if [[ -n ${OT_TRUSTED_ROOT:-} ]]; then
		KARGS+=(-trusted-root "$OT_TRUSTED_ROOT")
	else
		KARGS+=(-tuf)
	fi
	if [[ -n ${OT_BASE:-} ]]; then
		KARGS+=(-base "$OT_BASE")
	fi
}

# report_dir sets REPORT_DIR to $RUNNER_TEMP/origin-trace-action/<artifact-
# name>, empty. That directory is the only one the action ever clears: it
# stops, deleting nothing, unless RUNNER_TEMP is an absolute path and the
# name is a single plain path component.
report_dir() {
	local root
	[[ -n ${RUNNER_TEMP:-} ]] || die "RUNNER_TEMP is not set: this script runs inside a GitHub Actions job"
	local abs='^(/|[A-Za-z]:[\/])'
	[[ $RUNNER_TEMP =~ $abs ]] || die "RUNNER_TEMP is not an absolute path: \"$RUNNER_TEMP\""
	[[ ${OT_ARTIFACT_NAME:-} =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "artifact-name \"${OT_ARTIFACT_NAME:-}\" is not a plain name"
	root="${RUNNER_TEMP:?}/origin-trace-action"
	REPORT_DIR="$root/${OT_ARTIFACT_NAME:?}"
	case $REPORT_DIR in
	"$root"/[A-Za-z0-9]*) ;;
	*) die "refusing to clear $REPORT_DIR: not under $root" ;;
	esac
	rm -rf -- "${REPORT_DIR:?}"
	mkdir -p -- "$REPORT_DIR" || die "cannot create $REPORT_DIR"
}

# remove_copy deletes the copy of the graph that main made with mktemp, and
# nothing else: the name must be the one mktemp gave it.
remove_copy() {
	case ${1:?} in
	*/.origin-trace-action.??????) rm -f -- "$1" ;;
	*) echo "::warning title=origin-trace::not removing $1: not a copy this action made" >&2 ;;
	esac
}

main() {
	check_inputs

	local out bin keyless_bin plat dl
	report_dir
	out=$REPORT_DIR

	if [[ -n ${OT_BINARY_PATH:-} ]]; then
		bin=$OT_BINARY_PATH
		keyless_bin=${OT_KEYLESS_BINARY_PATH:-}
		echo "origin-trace: using $bin (binary-path; not downloaded, not checked)"
	else
		require_gh
		plat=$(platform "${RUNNER_OS:-}" "${RUNNER_ARCH:-}") || die "no origin-trace release binary for runner ${RUNNER_OS:-?} ${RUNNER_ARCH:-?}"
		dl=$(mktemp -d "${RUNNER_TEMP:?}/origin-trace-action/download.XXXXXX") || die "cannot create a download directory"
		bin=$(fetch_binary origin-trace "$OT_VERSION" "$plat" "$dl") || die "origin-trace $OT_VERSION: download or check failed (see above)"
		echo "origin-trace: $OT_VERSION, checksum and provenance verified"
		if [[ $OT_KEYLESS == true ]]; then
			keyless_bin=$(fetch_binary origin-trace-keyless "$OT_VERSION" "$plat" "$dl") || die "origin-trace-keyless $OT_VERSION: download or check failed (see above)"
			echo "origin-trace-keyless: $OT_VERSION, checksum and provenance verified"
		fi
	fi

	{
		echo "binary=$bin"
		echo "keyless-binary=${keyless_bin:-}"
	} >>"${GITHUB_OUTPUT:-/dev/null}"

	# The binary's version: the release asked for, or what a binary-path
	# binary says it is. It decides the output flags, and whether import
	# reports can be passed; both are checked before anything runs.
	local binver=${OT_VERSION:-} p
	if [[ -n ${OT_BINARY_PATH:-} ]]; then
		binver=$("$bin" version 2>/dev/null | head -n 1)
		check_reports_version "$binver"
	fi
	for p in ${REPORTS[@]+"${REPORTS[@]}"}; do
		[[ -f $p ]] || die "input import-report: no file at \"$p\""
	done

	# One timestamp for the three formats of the report.
	export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(date +%s)}

	local graph=$OT_GRAPH kexit=0 copy="" args=()
	if [[ $OT_KEYLESS == true ]]; then
		echo "::group::origin-trace-keyless verify"
		keyless_args "$OT_GRAPH"
		"$keyless_bin" verify "${KARGS[@]}" -o "$out/keyless-verify.json"
		kexit=$?
		echo "::endgroup::"
		case $kexit in 0 | 4) ;; *) die "origin-trace-keyless verify failed (exit $kexit)" ;; esac
		# Record the results in a copy next to the graph: sources are
		# relative to the graph's directory.
		copy=$(mktemp "$(dirname "$OT_GRAPH")/.origin-trace-action.XXXXXX") || die "cannot create a copy of $OT_GRAPH"
		cp "$OT_GRAPH" "$copy" || {
			remove_copy "$copy"
			die "cannot copy $OT_GRAPH"
		}
		# With import reports, -write writes one too, so that the chain of
		# reports leads to the copy the audit reads.
		local kreport=() kver=${OT_VERSION:-}
		if ((${#REPORTS[@]} > 0)); then
			[[ -n ${OT_KEYLESS_BINARY_PATH:-} ]] && kver=$("$keyless_bin" version 2>/dev/null | head -n 1 | sed 's/^origin-trace-keyless //')
			if keyless_reports "$kver"; then
				kreport=(-report "$out/import-keyless.json")
			else
				echo "note: origin-trace-keyless $kver writes no report with -write (needs $KEYLESS_REPORT_VERSION); the audit will find no import report that ends at the graph it reads"
			fi
		fi
		keyless_args "$copy"
		"$keyless_bin" verify "${KARGS[@]}" -write ${kreport[@]+"${kreport[@]}"} >/dev/null || {
			remove_copy "$copy"
			die "origin-trace-keyless verify -write failed"
		}
		((${#kreport[@]} > 0)) && REPORTS+=("$out/import-keyless.json")
		graph=$copy
	fi

	args=(-g "$graph" -e "$OT_EVENT")
	[[ -n ${OT_TRUST:-} ]] && args+=(-trust "$OT_TRUST")
	[[ $OT_REVERIFY == true ]] && args+=(-reverify)
	[[ -n ${OT_BASE:-} ]] && args+=(-base "$OT_BASE")

	# The import reports, then the output flags for the binary's version
	# (binver, above).
	local aexit f
	for p in ${REPORTS[@]+"${REPORTS[@]}"}; do
		args+=(-import-report "$p")
	done
	local -a o
	outflags() { # format, file: sets o to the flags that write format to file
		if new_output_flags "$binver"; then
			o=(-format "$1" -o "$2")
		else
			o=(-o "$1" -out "$2")
		fi
	}
	outflags json "$out/audit.json"
	"$bin" audit "${args[@]}" "${o[@]}"
	aexit=$?
	for f in md html; do
		outflags "$f" "$out/audit.$f"
		"$bin" audit "${args[@]}" "${o[@]}" 2>/dev/null
	done
	if [[ -n $copy ]]; then
		mv "$copy" "$out/graph.keyless.json"
	fi

	local code
	code=$(combine "$kexit" "$aexit")
	{
		echo "exit-code=$code"
		echo "report-dir=$out"
	} >>"${GITHUB_OUTPUT:-/dev/null}"
	if [[ -f $out/audit.md && -n ${GITHUB_STEP_SUMMARY:-} ]]; then
		summary "$out/audit.md" >>"$GITHUB_STEP_SUMMARY"
	fi

	echo "origin-trace: exit $code, $(describe "$code") (fail-on: $OT_FAIL_ON)"
	if fails "$OT_FAIL_ON" "$code"; then
		echo "::error title=origin-trace::exit $code: $(describe "$code")" >&2
		exit 1
	fi
	exit 0
}

if [[ ${OT_SOURCE_ONLY:-} != 1 ]]; then
	main
fi
