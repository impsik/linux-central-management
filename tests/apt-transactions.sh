#!/usr/bin/env bash
# Real dpkg/APT inside disposable offline containers. No portal or host package changes.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd agent && CGO_ENABLED=0 go test -c -tags aptintegration -o "$work/check" ./cmd/fleet-agent)
package() {
    local dir="$work/$1" pkg=$2 version=$3
    mkdir -p "$dir/DEBIAN"
    cat > "$dir/DEBIAN/control" <<CONTROL
Package: $pkg
Version: $version
Source: guardian-qa-source ($4)
Architecture: all
Maintainer: QA <test@example.invalid>
Description: Disposable APT test
$5
CONTROL
    dpkg-deb --root-owner-group -b "$dir" "$dir.deb" >/dev/null
}
package base guardian-qa '1:1.0-1' '1:1.0-1' ''
package candidate guardian-qa '1:2.0-2+b1' '1:2.0-2' 'Depends: guardian-dependency (= 2)'
package dependency guardian-dependency 2 2 ''
mkdir "$work/repo"
mv "$work"/{candidate,dependency}.deb "$work/repo/"
(cd "$work/repo" && dpkg-scanpackages . /dev/null > Packages)
for pair in debian:bookworm-slim,bookworm debian:trixie-slim,trixie debian:forky-slim,forky debian:sid-slim,sid ubuntu:24.04,noble ubuntu:26.04,resolute; do
    echo "Testing ${pair%,*}"
    docker run --rm --network none -i -e GUARDIAN_APT_FIXTURE=yes -e SUITE="${pair#*,}" \
      -v "$work:/fixture:ro" "${pair%,*}" sh -eu <<'INNER'
export LC_ALL=C
mkdir /repo
cp /fixture/repo/* /repo/
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list
echo 'deb [trusted=yes] file:/repo ./' > /etc/apt/sources.list
cd /repo
cat >Release <<META
Origin: Debian
Codename: $SUITE
Date: $(date -Ru)
SHA256:
 $(sha256sum Packages | cut -d' ' -f1) $(wc -c < Packages) Packages
META
# No system services run in these images.
printf '#!/bin/sh\necho NEEDRESTART-KSTA: 1\n' > /usr/local/bin/needrestart
chmod +x /usr/local/bin/needrestart
dpkg -i /fixture/base.deb
apt-mark hold guardian-qa
HELD=1 /fixture/check -test.v -test.run '^TestOfflineAptTransaction$'
test "$(dpkg-query -W -f='${Version}' guardian-qa)" = '1:1.0-1'
apt-mark unhold guardian-qa
/fixture/check -test.v -test.run '^TestOfflineAptTransaction$'
test "$(dpkg-query -W -f='${Version}' guardian-qa)" = '1:2.0-2+b1'
test "$(dpkg-query -W -f='${Version}' guardian-dependency)" = 2
apt-get -s check
INNER
done
