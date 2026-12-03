#!/bin/sh
# Local OpenSSL build for this artifact. No system packages or sudo.
set -eu
umask 077
if [ "$#" -ne 2 ]; then
    echo "Usage: sh build-openssl.sh openssl-4.1.0.tar.gz NEW_ABSOLUTE_PREFIX" >&2
    exit 2
fi
tarball=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
prefix=$2
case "$prefix" in
    /*) ;;
    *) echo "Pass an absolute prefix path." >&2; exit 2 ;;
esac
if [ -e "$prefix" ] || [ -L "$prefix" ]; then
    echo "Refusing to overwrite $prefix" >&2
    exit 2
fi
expected=50c17baf54cb008f6ce42d50deb4b28050a1aad711636cabd4b241c7e90cc2fd
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$tarball" | awk '{print $1}')
else
    actual=$(shasum -a 256 "$tarball" | awk '{print $1}')
fi
[ "$actual" = "$expected" ] || { echo "OpenSSL tarball checksum mismatch." >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/gtr-openssl-build.XXXXXX")
echo "Building the pinned OpenSSL source in $work"
tar -xzf "$tarball" -C "$work"
cd "$work/openssl-4.1.0"
unset OPENSSL_CONF OPENSSL_MODULES SSLKEYLOGFILE
./Configure --prefix="$prefix" --openssldir="$prefix/ssl" --libdir=lib shared
make -j"${JOBS:-6}"
if [ "${FULL_OPENSSL_TESTS:-0}" = 1 ]; then
    make test HARNESS_JOBS="${JOBS:-6}"
fi
make install_sw
case "$(uname -s)" in
    Darwin) DYLD_LIBRARY_PATH="$prefix/lib" "$prefix/bin/openssl" version ;;
    *) LD_LIBRARY_PATH="$prefix/lib" "$prefix/bin/openssl" version ;;
esac
echo "Installation ready at $prefix. Source/build files remain under $work."
