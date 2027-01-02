#!/bin/sh
# Checks that files left in build/ do not end up in the bundled binaries or the JAR.
# Run it from the repository root. It needs Git and Go, like the release build.
set -eu

build() {
    ./gradlew -q verifyUniversalJar -PbundleWireProxy=true "$@"
}
checksums() {
    cat build/wireproxy-resources/bin/*/*.sha256
}

build "$@"
before=$(checksums)

check() {
    build "$@"
    if grep -rlF "$marker" build/wireproxy-source build/wireproxy-resources; then
        echo "FAILED: the files above contain a marker from before the build" >&2
        exit 1
    fi
    if [ "$(checksums)" != "$before" ]; then
        echo "FAILED: the rebuilt binaries differ" >&2
        exit 1
    fi
}

marker=stale-file-marker-$$
# On its own first, since a changed source would rebuild the staged files anyway.
echo "$marker" > build/wireproxy-resources/bin/linux-amd64/extra
echo "$marker" > build/wireproxy-resources/extra
check "$@"

cat > build/wireproxy-source/zz_marker.go <<GO
package wireproxy

import "os"

func init() { _, _ = os.Stderr.WriteString("$marker") }
GO
# Ignored by wireproxy's .gitignore, so "git status" would not show it.
cp build/wireproxy-source/zz_marker.go build/wireproxy-source/zz_marker.conf
check "$@"
echo "Incremental build check passed"
