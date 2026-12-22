#!/bin/bash
# Executed inside the digest-pinned compiler container without networking or host mounts.
set -euo pipefail
export LC_ALL=C.UTF-8 SOURCE_DATE_EPOCH=1796896432 TZ=UTC
export CABAL_DIR=/build/cabal PATH=/build/pg/bin:$PATH
mkdir -p "$CABAL_DIR" postgrest
tar -xzf rest.tgz -C postgrest --strip-components=1
dpkg-deb -x ssl.deb /
tar -xjf postgres.tar.bz2
cd postgresql-15.20
./configure --prefix=/build/pg --without-readline --without-icu --with-openssl --without-zlib
for target in interfaces/libpq bin/pg_config include port common; do
  make -j3 -C "src/$target" install
done
cd /build/postgrest
# File-only repository. Every tarball and Cabal revision was authenticated by SHA-256 before entry.
cat > "$CABAL_DIR/config" <<'CFG'
repository hackage.haskell.org
  url: file:/build/
  secure: False
remote-repo-cache: /build/cabal/packages
CFG
cat > cabal.project.freeze <<'CFG'
constraints: warp == 3.4.17, scientific == 0.3.10.0, http2 == 5.4.14, fuzzyset < 0.3
CFG
cat >> cabal.project <<'CFG'

tests: False
optimization: False
package *
  ghc-options: -j1 -O0 -fobject-determinism
CFG
sed -i '/^executable postgrest$/a\  ghc-options: -optl-static -optl-lpgcommon -optl-lpgport -optl-lssl -optl-lcrypto -optl-ldl' postgrest.cabal
cabal update
cabal build --disable-tests -j3 exe:postgrest
cp "$(cabal list-bin exe:postgrest)" /build/rest
strip --strip-all --remove-section=.note.gnu.build-id /build/rest
if readelf -l /build/rest | grep 'INTERP'; then exit 1; fi
/build/rest --version
