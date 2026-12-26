#!/bin/bash
# Destructive pruning is restricted to the disposable, networkless compiler container.
set -euo pipefail
umask 022
test -f /.dockerenv && test "$PWD" = /build && test "$(id -u)" = 0 || exit 1
test "$(cat /sys/class/net/lo/type)" = 772
test "$(ls /sys/class/net)" = lo
echo 'f179abe4440cd9a70e40485095c7c47f030eddae86623d2fdd7dc5159b2b298a  /var/lib/dpkg/status' | sha256sum -c -
cp /var/lib/dpkg/status initial.status
export DEBIAN_FRONTEND=noninteractive
dpkg -i headers.deb zlib1g.deb zlib1g-dev.deb seccomp.deb
apt-get -y --no-download purge curl git git-man libcurl3-gnutls libcurl4 libexpat1 \
    libldap-2.5-0 libsqlite3-0 libncurses-dev libncurses6 libncursesw6 dpkg-dev \
    libdpkg-perl libperl5.36 perl-modules-5.36 perl
# This single-use sysroot cannot compile NIS/RPC clients. libc6-dev normally includes
# that optional functionality via libnsl-dev. Do not reuse this stage as a general OS.
dpkg --ignore-depends=libnsl-dev --purge libnsl-dev libnsl2 libtirpc-dev libtirpc3 libtirpc-common \
    libgssapi-krb5-2 libk5crypto3 libkrb5-3 libkrb5support0
# Rebuild the fixed ACL library against bookworm libc. The newer distribution
# binary requires glibc 2.38. Keep the version and source visible to scanners.
dpkg -i attr.deb ssl.deb
tar xf acl.tar.xz
(
    cd acl-2.4.0
    ./configure --disable-static --prefix=/usr --libdir=/usr/lib/x86_64-linux-gnu
    make -j2 libacl.la
    lib=package/usr/lib/x86_64-linux-gnu
    mkdir -p "$lib" package/DEBIAN
    install -m 0644 .libs/libacl.so.1.2.2400 "$lib/"
    ln -s libacl.so.1.2.2400 "$lib/libacl.so.1"
    cat > package/DEBIAN/control <<'CONTROL'
Package: libacl1
Source: acl
Version: 2.4.0-0maz1
Section: libs
Priority: optional
Architecture: amd64
Multi-Arch: same
Depends: libc6 (>= 2.36)
Maintainer: MultiAgentZeta <build@example.invalid>
Description: ACL library for the ephemeral PostgREST builder
CONTROL
    dpkg-deb --build package acl.deb
    dpkg -i acl.deb
)
# Debian's XZ 5.8.5 binaries require a newer glibc. Build only the shared library,
# run its test suite, then remove the compression tools from this disposable stage.
tar xf xz.tar.xz
(
    cd xz-5.8.5
    ./configure --disable-static --disable-nls --disable-xz --disable-xzdec \
        --disable-lzmadec --disable-lzmainfo --disable-scripts --prefix=/usr \
        --libdir=/usr/lib/x86_64-linux-gnu
    make -j3 check
    lib=package/usr/lib/x86_64-linux-gnu
    mkdir -p "$lib" package/DEBIAN
    install -m 0644 src/liblzma/.libs/liblzma.so.5.8.5 "$lib/"
    ln -s liblzma.so.5.8.5 "$lib/liblzma.so.5"
    cat > package/DEBIAN/control <<'CONTROL'
Package: liblzma5
Source: xz-utils
Version: 5.8.5-0maz1
Section: libs
Priority: optional
Architecture: amd64
Multi-Arch: same
Depends: libc6 (>= 2.36)
Maintainer: MultiAgentZeta <build@example.invalid>
Description: XZ library for the ephemeral PostgREST builder
CONTROL
    dpkg-deb --build package lzma.deb
    dpkg -i lzma.deb
)
dpkg --purge xz-utils
test ! -e /usr/bin/xz
test ! -e /usr/lib/x86_64-linux-gnu/liblzma.so.5.4.1
# No general-purpose gzip or terminal utilities in the compilation stage.
# The application tar is expanded from verified gzip bytes by the build driver.
dpkg --force-remove-essential --purge gzip ncurses-bin
test ! -e /usr/bin/infocmp
test ! -e /bin/gzip
test ! -e /usr/bin/dpkg-source
test ! -e /usr/lib/systemd/systemd-homed
test ! -e /usr/lib/x86_64-linux-gnu/libacl.so.1.1.2301
if perl -MArchive::Tar -e 1 2>/dev/null; then exit 1; fi
dpkg -L linux-libc-dev > headers.list
if grep -Ev '^(/\.|/usr|/usr/(include|share|lib/linux/uapi)(/.*)?|/usr/lib(/linux)?)$' headers.list; then exit 1; fi
nm -g --defined-only /usr/lib/x86_64-linux-gnu/libz.a > zlib.symbols
nm -D --defined-only /usr/lib/x86_64-linux-gnu/libz.so.1 >> zlib.symbols
grep -q ' deflate$' zlib.symbols
if grep -q 'zipOpenNewFileInZip' zlib.symbols; then exit 1; fi
cp /var/lib/dpkg/status builder.status
