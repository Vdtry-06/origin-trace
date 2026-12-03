#!/bin/sh
# Fails when the commits since <base> add, modify or type-change a file in a
# way that could bring build output or other binaries into the repository:
#
#   - a binary file outside testdata/: any NUL byte, read from the blob
#     itself (.gitattributes is not consulted, so "binary" or "-diff" rules
#     cannot hide one);
#   - a file over 1 MiB outside testdata/, or over 5 MiB inside it;
#   - a symlink (mode 120000) or a submodule (mode 160000);
#   - a .gitattributes line that sends files to Git LFS (filter=lfs).
#
# Renames count as added files, so moving a file out of testdata/ is checked.
# A path git has to quote (tab, newline, quote, backslash) is refused.
#
# usage: check-added-files.sh <base>   (e.g. origin/main)
set -u
base=${1:?usage: check-added-files.sh <base>}
limit=1048576          # 1 MiB
testdata_limit=5242880 # 5 MiB
fail=0
err() {
	echo "::error file=$1::$2"
	fail=1
}
list=$(git -c core.quotepath=false diff --raw --no-renames --no-abbrev --diff-filter=AMT "$base...HEAD") || exit 1
tab=$(printf '\t')
while IFS="$tab" read -r meta path; do
	[ -n "$meta" ] || continue
	# meta is ":<old mode> <new mode> <old sha> <new sha> <status>".
	# shellcheck disable=SC2086
	set -- $meta
	mode=$2 sha=$4
	case "$path" in
	\"*)
		err "$path" "file name that git has to quote; rename it"
		continue
		;;
	esac
	case "$mode" in
	120000)
		err "$path" "symlink added or changed; the repository holds no symlinks"
		continue
		;;
	160000)
		err "$path" "submodule added or changed; the repository holds no submodules"
		continue
		;;
	esac
	size=$(git cat-file -s "$sha") || exit 1
	case "$path" in
	testdata/* | */testdata/*)
		if [ "$size" -gt "$testdata_limit" ]; then
			err "$path" "file over 5 MiB in testdata/ ($size bytes)"
		fi
		;;
	*)
		nul=$(git cat-file blob "$sha" | tr -dc '\000' | wc -c | tr -d ' ')
		if [ "$nul" -gt 0 ]; then
			err "$path" "binary file ($size bytes, contains NUL bytes); only testdata/ may hold binary files"
		elif [ "$size" -gt "$limit" ]; then
			err "$path" "file over 1 MiB ($size bytes); only testdata/ may hold such files"
		fi
		;;
	esac
	case "$path" in
	.gitattributes | */.gitattributes)
		if git diff --no-ext-diff --no-textconv --text "$base...HEAD" -- "$path" |
			grep -v '^+++' | grep '^+' | grep -q 'filter=lfs'; then
			err "$path" "adds a Git LFS rule (filter=lfs); files are committed as they are"
		fi
		;;
	esac
done <<LIST
$list
LIST
exit "$fail"
