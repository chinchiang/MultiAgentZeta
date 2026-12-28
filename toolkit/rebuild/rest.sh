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
# This reviewed callback propagates the original verification result.
echo "db9c41db959ee96a25ffe52415f6ca3908e981940e154bdf5a0ebdeb25c31d76  src/interfaces/libpq/fe-secure-openssl.c" | sha256sum -c -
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
# Capture desugared Core before simplification, including generated expressions.
# Keep each compiler invocation separate, even for repeated module names.
driver=$(readlink -f "$(command -v ghc)")
test "$driver" = /opt/ghc/9.12.4/bin/ghc-9.12.4
mkdir /build/core
sed -i '/^exec "\$executablename"/i set -- "$@" -ddump-ds-preopt -ddump-to-file -dumpdir "$(mktemp -d /build/core/run.XXXXXXXX)"' "$driver"
mkdir /build/probe
(
    cd /build/probe
    printf '%s\n' 'module Probe where' 'import qualified Numeric' 'probe :: ReadS Double' 'probe = Numeric.readFloat' > Probe.hs
    ghc -O0 -c Probe.hs
    grep -w 'Numeric\.readFloat' /build/core/*/Probe.dump-ds-preopt
    mv /build/core/*/Probe.dump-ds-preopt .
)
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
# HSEC-2023-0007. The GHC interface exports an unfolding. Check resolved
# interface names as well as source text and the final symbol table.
echo "Checking GHC interface names" >&2
find /opt/ghc -type f -name '*.hi' -print0 > ghc-interfaces
find /build/cabal /build/postgrest/dist-newstyle -type f -name '*.hi' -print0 > app-interfaces
wc -c ghc-interfaces app-interfaces >&2
test -s app-interfaces
test -s ghc-interfaces
check_interfaces() {
    while IFS= read -r -d '' file; do
        if LC_ALL=C grep -aFq readFloat "$file"; then
            ghc --show-iface "$file" > interface.txt
            if grep -w 'readFloat' interface.txt >/dev/null; then
                printf '%s\n' "$file"
            else
                test "$?" = 1
            fi
        else
            test "$?" = 1
        fi
    done < "$1"
}
check_interfaces ghc-interfaces | LC_ALL=C sort > numeric-exports
cat numeric-exports >&2
test "$(wc -l < numeric-exports)" = 2
grep -Eq '/base-4\.21\.2\.0-[a-z0-9]+/Numeric.hi$' numeric-exports
grep -Eq '/ghc-internal-9\.1204\.0-[a-z0-9]+/GHC/Internal/Numeric.hi$' numeric-exports
# Re-exports also carry the name. Keep the observed dependency interfaces
# explicit. A new match (including any PostgREST module) needs review.
check_interfaces app-interfaces |
    sed -E 's@^/build/cabal/store/ghc-9\.12\.4-[a-z0-9]+/([^/]+)-[0-9a-f]{64}/lib/@\1/@' |
    LC_ALL=C sort > numeric-imports
diff -u - numeric-imports <<'EXPECTED'
base-compat-0.14.1/Numeric/Compat.hi
base-compat-0.14.1/Numeric/Compat/Repl.hi
base-compat-batteries-0.14.1/Numeric/Compat.hi
base-compat-batteries-0.14.1/Numeric/Compat/Repl/Batteries.hi
binary-parser-0.5.7.7/BinaryParser/Prelude.hi
bytestring-strict-builder-0.4.5.8/ByteString/StrictBuilder/Prelude.hi
bytestring-tree-builder-0.2.7.13/ByteString/TreeBuilder/Prelude.hi
deferred-folds-0.9.18.10/DeferredFolds/Prelude.hi
extra-1.8.1/Numeric/Extra.hi
fast-logger-3.2.9/System/Log/FastLogger/Imports.hi
focus-1.0.3.2/Focus/Prelude.hi
hasql-1.9.3.1/Hasql/Prelude.hi
hasql-dynamic-statements-0.3.1.8/Hasql/DynamicStatements/Prelude.hi
hasql-implicits-0.2.0.5/Hasql/Implicits/Prelude.hi
hasql-pool-1.3.0.4/Hasql/Pool/Prelude.hi
hasql-transaction-1.2.1/Hasql/Transaction/Private/Prelude.hi
http2-5.4.14/Imports.hi
list-t-1.0.5.7/ListT/Prelude.hi
neat-interpolation-0.5.1.4/NeatInterpolation/Prelude.hi
network-3.2.17.0/Network/Socket/Imports.hi
postgresql-binary-0.14.2/PostgreSQL/Binary/Prelude.hi
primitive-extras-0.10.2.2/PrimitiveExtras/Prelude.hi
ptr-0.16.8.8/Ptr/Prelude.hi
stm-hamt-1.2.2.1/StmHamt/Prelude.hi
text-builder-1.0.0.6/TextBuilder/Prelude.hi
text-builder-core-0.1.1.3/TextBuilderCore/Prelude.hi
warp-3.4.17/Network/Wai/Handler/Warp/Imports.hi
EXPECTED
echo 'HSEC-2023-0007 interface checks passed' >&2
find /build/core -name '*.dump-ds-preopt' -type f -printf '%f\n' | LC_ALL=C sort > core.modules
# The exact sorted multiset is also locked outside the disposable compiler.
test -s core.modules
export LC_ALL=C
tr '\0' '\n' < app-interfaces | sed -E 's@^.*/@@;s/\.hi$/.dump-ds-preopt/' | sort > required.modules
comm -23 required.modules core.modules > missing.modules
test ! -s missing.modules
grep -r -w --include='*.dump-ds-preopt' readFloat /build/core > core.hits || test "$?" = 1
test ! -s core.hits
echo 'HSEC-2023-0007 pre-optimization Core checks passed' >&2
for symbol in wcrtomb wcsrtombs X509v3_addr_validate_path X509_verify_cert SSL_set_verify verify_cb; do
    grep -q " $symbol$" symbols
done
# TK-SUP-002. Match unresolved callers in every linked precompiled GHC
# archive, using the generated caller (not the defining archive) as control.
nm -u probe/Probe.o > probe.refs
grep -q 'GHCziInternalziNumeric_readFloat_' probe.refs
grep '^/opt/ghc/.*libHS.*\.a$' linked.txt > prebuilt.paths
grep -q '/libHSghc-internal-' prebuilt.paths
xargs -r nm -A -u < prebuilt.paths > prebuilt.refs 2> nm-diagnostics
test -s prebuilt.refs
grep 'GHCziInternalziNumeric_readFloat_' prebuilt.refs > prebuilt.hits || test "$?" = 1
test ! -s prebuilt.hits
wc -l prebuilt.paths >&2
# Exercise the pinned libpq callback body with both verdicts and verify the
# statically linked glibc locale under the same LC_ALL as PostgREST.
cat > controls.c <<'C'
#include <langinfo.h>
#include <locale.h>
#include <openssl/x509_vfy.h>
#include <string.h>
#include <stdlib.h>
#include <wchar.h>
static int
C
sed -n '/^verify_cb(int ok, X509_STORE_CTX \*ctx)$/,/^}$/p' postgresql-15.20/src/interfaces/libpq/fe-secure-openssl.c >> controls.c
cat >> controls.c <<'C'
int main(void) {
    char buf[MB_LEN_MAX];
    if (verify_cb(0, NULL) != 0 || verify_cb(1, NULL) != 1) return 1;
    if (!setlocale(LC_ALL, "") || strcmp(nl_langinfo(CODESET), "UTF-8")) return 2;
    if (MB_CUR_MAX < 3 || wcrtomb(buf, 0x4e2d, NULL) != 3) return 3;
    return 0;
}
C
gcc -static -include limits.h -Werror controls.c -o controls
LC_ALL=C.UTF-8 ./controls
echo 'Precompiled references, libpq callback and UTF-8 controls passed' >&2
