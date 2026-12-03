#!/bin/sh
# Tests check-added-files.sh: each way around it must fail, and ordinary
# changes must pass. Runs in a throwaway repository.
# usage: sh .github/scripts/check-added-files_test.sh
set -u
check="$(cd "$(dirname "$0")" && pwd)/check-added-files.sh"
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/repo" && cd "$tmp/repo" || exit 1

g() {
	git -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false -c core.autocrlf=false "$@"
}
bytes() { # bytes <n> <char>: n copies of a character (NUL for "\000")
	head -c "$1" /dev/zero | tr '\000' "$2"
}

g init -q . && g checkout -q -b main || exit 1
printf 'hello\n' >a.txt
printf '* text=auto eol=lf\n' >.gitattributes
mkdir -p pkg/testdata
printf 'MZ\000\001\002' >pkg/testdata/blob.bin
g add -A && g commit -q -m base || exit 1

blob() { # blob <content>: a blob id for a symlink target or file
	printf '%s' "$1" | g hash-object -w --stdin
}

# Each case changes the work tree and stages what it wants committed.
ok_text() { printf 'more\n' >>a.txt && printf 'new\n' >"b c.txt" && g add -A; }
binary_added() { printf 'MZ\000\001' >tool.exe && g add -A; }
# "diff" makes git diff (and --numstat) treat the file as text.
binary_marked_text() { printf '*.dat diff\n' >>.gitattributes && printf 'a\000b\n' >data.dat && g add -A; }
binary_modified() { printf 'x\000y' >a.txt && g add -A; }
big_added() { bytes 1200000 x >big.txt && g add -A; }
big_modified() { bytes 1200000 x >>a.txt && g add -A; }
testdata_binary() { bytes 2000000 '\000' >pkg/testdata/x.bin && g add -A; }
testdata_too_big() { bytes 6000000 x >pkg/testdata/y.txt && g add -A; }
rename_out_of_testdata() { g mv pkg/testdata/blob.bin blob.bin; }
symlink_added() { g update-index --add --cacheinfo "120000,$(blob a.txt),link"; }
type_change_to_symlink() { g update-index --cacheinfo "120000,$(blob /etc/passwd),a.txt"; }
submodule_added() { g update-index --add --cacheinfo "160000,$(g rev-parse HEAD),vendor/mod"; }
lfs_added() { mkdir -p models && printf '*.bin filter=lfs diff=lfs merge=lfs -text\n' >models/.gitattributes && g add -A; }
lfs_modified() { printf '*.onnx filter=lfs diff=lfs merge=lfs -text\n' >>.gitattributes && g add -A; }
attributes_without_lfs() { printf '*.md text\n' >>.gitattributes && g add -A; }
real_symlink() { ln -s a.txt real-link && g add -A; }

failed=0
run() { # run <case> <expected exit>
	g checkout -q -f -B work main && g clean -q -fdx || exit 1
	"$1" || {
		echo "FAIL $1: setup failed"
		failed=1
		return
	}
	g commit -q --allow-empty -m "$1" || exit 1
	got=0
	sh "$check" main >"$tmp/out" 2>&1 || got=$?
	if [ "$got" -ne "$2" ]; then
		echo "FAIL $1: exit $got, want $2"
		sed 's/^/    /' "$tmp/out"
		failed=1
	else
		echo "ok   $1 (exit $got)"
	fi
}

run ok_text 0
run testdata_binary 0
run attributes_without_lfs 0
run binary_added 1
run binary_marked_text 1
run binary_modified 1
run big_added 1
run big_modified 1
run testdata_too_big 1
run rename_out_of_testdata 1
run symlink_added 1
run type_change_to_symlink 1
run submodule_added 1
run lfs_added 1
run lfs_modified 1

# A symlink made on disk, where the system can make one (Linux, macOS; not
# a default Windows checkout). The index cases above cover Windows.
g checkout -q -f -B work main && g clean -q -fdx
if ln -s a.txt probe 2>/dev/null && [ -L probe ]; then
	rm probe
	run real_symlink 1
else
	rm -f probe
	echo "skip real_symlink: cannot make a symlink here"
fi
exit "$failed"
