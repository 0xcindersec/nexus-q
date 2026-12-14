#!/bin/sh
# Print a stable identifier for the Debian Bookworm apt indices used by
# the runtime image.
#
# The identifier is derived only from the official InRelease metadata
# for bookworm, bookworm-updates and bookworm-security after each
# clearsigned file has been verified with gpgv against the Debian
# archive keyring. The keyring must already be installed through a
# trusted operating-system package (for example Ubuntu's signed
# `debian-archive-keyring` package in GitHub Actions, or Debian's own
# package locally); this script never downloads a trust key. It also
# pins the expected Debian 12 archive/security primary and signing
# subkey fingerprints, and requires each InRelease signature to come
# from the expected signing subkey. Any missing tool/keyring, unknown
# fingerprint, bad signature, wrong signer or wrong codename fails
# closed with no identifier printed.
#
# Passing the identifier as a Docker build argument invalidates the
# runtime apt layer exactly when Debian publishes updated signed
# package metadata -- without an artificial daily cache bust and
# without hiding security updates behind a reused BuildKit layer.
# This script only reads public Debian metadata. It does not log in
# to any registry and does not push anything.
set -eu

keyring="${DEBIAN_ARCHIVE_KEYRING:-/usr/share/keyrings/debian-archive-keyring.gpg}"

# Official Debian 12/bookworm archive keys, announced by Debian:
# https://lists.debian.org/debian-devel-announce/2023/03/msg00001.html
archive_primary_fpr="B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8"
archive_signing_fpr="4CB50190207B4758A3F73A796ED0E7B82643E131"
security_primary_fpr="05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"
security_signing_fpr="B0CAB9266E8C3929798B3EEEBDE6D2B9216EC7A8"

fail() {
    printf 'apt-security-index-id: %s\n' "$1" >&2
    exit 1
}

for tool in curl gpg gpgv sha256sum; do
    command -v "$tool" >/dev/null 2>&1 \
        || fail "required tool not found: $tool"
done

test -r "$keyring" || fail "Debian archive keyring not readable: $keyring (install the debian-archive-keyring package through your OS package manager)"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

# The installed keyring is trusted because it arrived through the OS
# package manager's signed repositories. Pinning the fingerprints here
# additionally fails closed if that keyring is stale, substituted, or
# does not contain the Debian 12 keys this image relies on.
keyring_fprs="$tmp_dir/keyring-fingerprints"
gpg --batch --quiet --show-keys --with-colons --with-fingerprint \
    "$keyring" >"$tmp_dir/keyring-list" \
    || fail "could not read Debian archive keyring: $keyring"
awk -F: '$1 == "fpr" { print $10 }' "$tmp_dir/keyring-list" \
    >"$keyring_fprs"
for expected_fpr in \
    "$archive_primary_fpr" \
    "$archive_signing_fpr" \
    "$security_primary_fpr" \
    "$security_signing_fpr"
do
    grep -qx "$expected_fpr" "$keyring_fprs" \
        || fail "Debian archive keyring lacks expected fingerprint $expected_fpr"
done

for entry in \
    "bookworm https://deb.debian.org/debian/dists/bookworm/InRelease $archive_signing_fpr" \
    "bookworm-security https://security.debian.org/debian-security/dists/bookworm-security/InRelease $security_signing_fpr" \
    "bookworm-updates https://deb.debian.org/debian/dists/bookworm-updates/InRelease $archive_signing_fpr"
do
    # Intentional word splitting: each entry is
    # "<suite> <url> <expected-signing-fingerprint>".
    # shellcheck disable=SC2086
    set -- $entry
    suite="$1"
    url="$2"
    expected_signer="$3"
    inrelease_file="$tmp_dir/$suite.InRelease"
    status_file="$tmp_dir/$suite.gpgv-status"

    curl --fail --silent --show-error --location \
        --retry 3 --retry-delay 2 \
        "$url" --output "$inrelease_file" \
        || fail "could not download $url"
    test -s "$inrelease_file" || fail "empty InRelease for $suite"

    # Verify the clearsignature before trusting any field in the file.
    # gpgv status output records the exact signing-key fingerprint in
    # VALIDSIG; require the Debian 12 signing subkey for this archive,
    # not merely any key present in the keyring.
    # Stable-suite InRelease files can carry additional signatures
    # (for example the next release's archive key and the stable
    # release key) that an older installed keyring may not contain.
    # Those extra signatures do not weaken the expected Debian 12
    # signature, so do not rely on gpgv's aggregate exit code alone:
    # require a VALIDSIG from the exact expected signing subkey and
    # reject any BADSIG. Missing/expired/revoked expected signatures
    # produce no such VALIDSIG and therefore fail closed.
    gpgv --keyring "$keyring" --status-fd 3 \
        "$inrelease_file" 3>"$status_file" \
        2>"$tmp_dir/$suite.gpgv-log" || true
    if grep -q '^\[GNUPG:\] BADSIG ' "$status_file"; then
        cat "$tmp_dir/$suite.gpgv-log" >&2 || true
        fail "bad signature in $suite InRelease"
    fi
    awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $3 }' \
        "$status_file" >"$tmp_dir/$suite.signers"
    if ! grep -qx "$expected_signer" "$tmp_dir/$suite.signers"; then
        cat "$tmp_dir/$suite.gpgv-log" >&2 || true
        fail "expected signer $expected_signer did not validly sign $suite InRelease"
    fi

    # Only now inspect signed fields. Codename equals the suite name
    # for all three suites, while Suite changes over time
    # (stable/oldstable/...), so Codename is the stable field.
    grep -qx "Codename: $suite" "$inrelease_file" \
        || fail "unexpected Codename in verified $suite InRelease"
done

# Filenames sort deterministically as bookworm, bookworm-security,
# bookworm-updates. Hash the per-file hashes of the verified
# InRelease files so the output is a single opaque identifier
# suitable for a Docker build argument.
(
    cd "$tmp_dir"
    sha256sum bookworm.InRelease bookworm-security.InRelease \
        bookworm-updates.InRelease
) | sha256sum | cut -d ' ' -f 1
