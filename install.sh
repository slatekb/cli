#!/bin/sh
# Installs kb, the SlateKB command line, for the current user:
#
#   curl -fsSL https://slatekb.com/install.sh | sh
#
# Downloads the release for Linux or macOS (amd64/arm64), verifies its SHA-256
# before unpacking anything, and installs kb into ~/.local/bin.
#
#   SLATEKB_INSTALL_DIR    where kb goes (default: ~/.local/bin)
#   SLATEKB_RELEASES_URL   release base URL (default: GitHub Releases latest)
#   SLATEKB_VERSION        optional tag such as v0.6.0
set -eu

die() {
    printf 'install: %s\n' "$*" >&2
    exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$os" in
        Linux) os=linux ;;
        Darwin) os=darwin ;;
        *) return 1 ;;
    esac
    case "$arch" in
        x86_64 | amd64) arch=amd64 ;;
        aarch64 | arm64) arch=arm64 ;;
        *) return 1 ;;
    esac
    printf '%s_%s\n' "$os" "$arch"
}

fetch() {
    case "$1" in
        https://*) proto='=https' ;;
        *) proto='=http,https' ;;
    esac
    if have curl; then
        curl -fsSL --proto "$proto" --connect-timeout 15 --retry 2 -o "$2" "$1"
    elif have wget; then
        wget -q -O "$2" "$1"
    else
        die "curl or wget is needed"
    fi || die "could not download $1"
}

sha256_of() {
    if have sha256sum; then
        sha256sum "$1" | cut -d' ' -f1
    elif have shasum; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        die "sha256sum or shasum is needed to check the download"
    fi
}

main() {
    if [ -n "${SLATEKB_RELEASES_URL:-}" ]; then
        base=$SLATEKB_RELEASES_URL
    elif [ -n "${SLATEKB_VERSION:-}" ]; then
        ver_tag=$SLATEKB_VERSION
        case "$ver_tag" in
            v*) ;;
            *) ver_tag="v$ver_tag" ;;
        esac
        base="https://github.com/slatekb/cli/releases/download/$ver_tag"
    else
        base="https://github.com/slatekb/cli/releases/latest/download"
    fi
    base=${base%/}
    case "$base" in
        https://* | http://*) ;;
        *) die "SLATEKB_RELEASES_URL must be an http(s) address" ;;
    esac

    dir=${SLATEKB_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}
    os_arch=$(target) || die "there is no kb release for $(uname -s) $(uname -m)"

    tmp=$(mktemp -d "${TMPDIR:-/tmp}/slatekb-install.XXXXXX")
    staged=
    trap 'rm -rf "$tmp"; [ -z "$staged" ] || rm -f "$staged"' EXIT
    trap 'exit 1' HUP INT TERM

    fetch "$base/checksums.txt" "$tmp/checksums.txt"
    match=$(awk -v suffix="_${os_arch}.tar.gz" '
        {
            f = $2
            sub(/^\*/, "", f)
            if (index(f, "kb_") == 1 && length(f) > length(suffix) && substr(f, length(f) - length(suffix) + 1) == suffix) {
                print tolower($1) " " f
            }
        }
    ' "$tmp/checksums.txt")

    [ -n "$match" ] || die "release has no build for $os_arch yet"
    lines=$(printf '%s\n' "$match" | wc -l | tr -d ' ')
    [ "$lines" -eq 1 ] || die "checksums.txt has no single entry for $os_arch"

    want=${match%% *}
    file=${match#* }
    case "$want" in
        *[!0-9a-f]*) die "checksums.txt has an invalid checksum for $file" ;;
    esac
    [ "${#want}" -eq 64 ] || die "checksums.txt has an invalid checksum for $file"

    version=${file#kb_}
    version=${version%_"${os_arch}".tar.gz}
    case "$version" in
        [0-9]*) ;;
        *) die "checksums.txt names no valid version in $file" ;;
    esac

    printf 'Installing kb %s (%s)\n' "$version" "$os_arch"
    fetch "$base/$file" "$tmp/$file"
    got=$(sha256_of "$tmp/$file")
    [ "$got" = "$want" ] || die "checksum mismatch for $file (expected $want, got $got); nothing was installed"

    tar -xzf "$tmp/$file" -C "$tmp" kb || die "$file does not hold kb"
    [ -f "$tmp/kb" ] && [ ! -L "$tmp/kb" ] || die "$file does not hold kb"

    mkdir -p "$dir" || die "cannot create $dir"
    staged=$dir/.kb-install-$$
    cp "$tmp/kb" "$staged" || die "cannot write to $dir"
    chmod 755 "$staged"
    ran=$("$staged" version) || die "the downloaded kb does not run on this system"
    case "$ran" in
        "kb $version" | "kb $version "*) ;;
        *) die "the download is '$ran', not kb $version" ;;
    esac
    mv -f "$staged" "$dir/kb"
    staged=

    "$dir/kb" version
    printf 'Installed to %s\n' "$dir/kb"
    # shellcheck disable=SC2016
    case ":${PATH:-}:" in
        *":$dir:"*) ;;
        *) printf 'Add it to your PATH:  export PATH="%s:$PATH"\n' "$dir" ;;
    esac
    printf 'Next:  kb login   (or: kb init --url https://slatekb.com --token-stdin)\n'
}

main
