#!/bin/sh
# Fails when the commits since <base> add a binary file, or a file over 1 MiB,
# outside a testdata/ directory: build outputs must never be committed.
# usage: check-added-files.sh <base>   (e.g. origin/main)
set -u
base=${1:?usage: check-added-files.sh <base>}
limit=1048576
fail=0
list=$(git -c core.quotepath=false diff --no-renames --numstat --diff-filter=A "$base...HEAD") || exit 1
while IFS="$(printf '\t')" read -r added _ path; do
	[ -n "$path" ] || continue
	case "$path" in
	testdata/* | */testdata/*) continue ;;
	esac
	size=$(git cat-file -s "HEAD:$path") || exit 1
	if [ "$added" = "-" ]; then
		echo "::error file=$path::binary file added ($size bytes); only testdata/ may hold binary files"
		fail=1
	elif [ "$size" -gt "$limit" ]; then
		echo "::error file=$path::file over 1 MiB added ($size bytes); only testdata/ may hold such files"
		fail=1
	fi
done <<LIST
$list
LIST
exit "$fail"
