#!/bin/sh
# Prints the modules compiled into origin-trace-keyless and its tests on any
# released platform, one "path version" per line. CI compares this with
# modules.txt: a module that is not listed there needs the maintainer's
# approval first.
cd "$(dirname "$0")" || exit 1
for os in linux darwin windows; do
	for arch in amd64 arm64; do
		GOOS=$os GOARCH=$arch go list -deps -test \
			-f '{{with .Module}}{{if not .Main}}{{if not .Replace}}{{.Path}} {{.Version}}{{end}}{{end}}{{end}}' ./... || exit 1
	done
done | LC_ALL=C sort -u
