#!/bin/bash
# Executed inside the digest-pinned compiler container without networking or host mounts.
set -euo pipefail
export LC_ALL=C.UTF-8 SOURCE_DATE_EPOCH=1796896432 TZ=UTC
export CABAL_DIR=/build/cabal PATH=/build/pg/bin:$PATH
mkdir -p "$CABAL_DIR" postgrest
bash minimize.sh
# Replace only the static RTS archive inside this disposable compiler. Compile
# a call against the GHC headers to catch an incompatible libffi ABI.
tar xf ffi.tar
(
    cd libffi-3.8.3
    # Upstream probes CPUID unless CFLAGS is explicit. Freeze the reviewed
    # Linux amd64 build across Intel and AMD workers.
    export CFLAGS='-O3 -fomit-frame-pointer -fstrict-aliasing -ffast-math -march=core2'
    ./configure --disable-shared --enable-static --disable-docs --disable-multi-os-directory
    make -j3
    rts=(/opt/ghc/9.12.4/lib/ghc-9.12.4/lib/*/rts-1.0.3)
    test "${#rts[@]}" = 1
    target=${rts[0]}/libCffi.a
    echo "0483f5af6743109a0a41a00b9eff1b92a5e24b03a32d1bac152cebdd8517d481  $target" | sha256sum -c -
    archive=(*-linux-gnu/.libs/libffi.a)
    test "${#archive[@]}" = 1
    echo "ab68bbb4713fb2e075abb9e1eadc01fd59c8fd85849357ba5dbc01c4a743ad55  ${archive[0]}" | sha256sum -c -
    install -m 0644 "${archive[0]}" "$target"
    test -f "${rts[0]}/include/ffi.h"
    cat > check.c <<'C'
#include <ffi.h>
static int twice(int x) { return x * 2; }
int main(void) {
    ffi_cif cif;
    ffi_type *types[] = { &ffi_type_sint };
    int x = 21;
    void *args[] = { &x };
    ffi_arg result = 0;
    if (ffi_prep_cif(&cif, FFI_DEFAULT_ABI, 1, &ffi_type_sint, types) != FFI_OK) return 1;
    ffi_call(&cif, FFI_FN(twice), &result, args);
    return result != 42;
}
C
    gcc -I"${rts[0]}/include" check.c "$target" -o check
    ./check
)
tar -xf rest.tar -C postgrest --strip-components=1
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
sed -i '/^executable postgrest$/a\  ghc-options: -optl-static -optl-Wl,-Map=/build/static.map -optl-lpgcommon -optl-lpgport -optl-lssl -optl-lcrypto -optl-ldl' postgrest.cabal
cabal update
cabal build --disable-tests -j3 exe:postgrest
cp "$(cabal list-bin exe:postgrest)" /build/rest
nm --defined-only /build/rest > /build/symbols
strip --strip-all --remove-section=.note.gnu.build-id /build/rest
if readelf -l /build/rest | grep 'INTERP'; then exit 1; fi
/build/rest --version
cd /build
# Positive control against the pinned GHC archive before checking the linked executable.
archive=(/opt/ghc/9.12.4/lib/ghc-9.12.4/lib/*/ghc-internal-*/libHSghc-internal-*[0-9a-f].a)
test "${#archive[@]}" = 1
nm --defined-only "${archive[0]}" > runtime.symbols
grep 'GHCziInternalziNumeric_readFloat_' runtime.symbols > numeric.symbols
grep -q 'GHCziInternalziNumeric_readFloat_info$' numeric.symbols
grep -q 'PostgREST' symbols
if grep -i 'Numeric_readFloat' symbols; then exit 1; fi
# Keep the linker's decision for each section, with readHex as a live
# control from the same object. Never infer exclusion from an empty match.
awk '
  /^Discarded input sections$/ { phase = "discarded"; next }
  /^Memory map$/ { phase = "linked"; next }
  /^ \.(text|data)\.ghczminternal_GHCziInternalziNumeric_read(Float|Hex)_(info|closure)$/ {
    section = $1
    if (getline != 1 || NF != 3 || $3 !~ /\/libHSghc-internal-[^/]+\.a\(Numeric\.o\)$/) exit 1
    print phase, section, $1, $2, $3
  }
' static.map > numeric.map
grep -q 'GHCziInternalziNumeric_readHex_info$' symbols
grep -q 'libpq.a(' static.map
awk -F'[(]' '/\.a\(/ {print $1}' static.map | awk '{print $NF}' | LC_ALL=C sort -u > linked.txt
# All non-Haskell archives in the link map are measured, including bundled libffi.
grep -v '/libHS' linked.txt | xargs -r sha256sum > native.sha256
