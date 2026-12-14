#!/bin/sh
# Print a stable identifier for the Debian Bookworm apt indices used by
# the runtime image.
#
# The identifier is the SHA-256 of the per-suite SHA-256 hashes of the
# official Release files for bookworm, bookworm-updates and
# bookworm-security. It changes only when one of those signed apt
# indices changes, so passing it as a Docker build argument invalidates
# the runtime apt layer exactly when Debian publishes updated package
# metadata -- without an artificial daily cache bust and without
# hiding security updates behind a reused BuildKit layer.
#
# This script only reads public Debian metadata. It does not log in to
# any registry and does not push anything.
set -eu

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

for entry in \
    "bookworm https://deb.debian.org/debian/dists/bookworm/Release" \
    "bookworm-security https://security.debian.org/debian-security/dists/bookworm-security/Release" \
    "bookworm-updates https://deb.debian.org/debian/dists/bookworm-updates/Release"
do
    # Intentional word splitting: each entry is "<suite> <url>". The
    # Release Codename equals the suite name for all three suites,
    # while Suite itself changes over time (stable/oldstable/...), so
    # Codename is the stable field to verify.
    # shellcheck disable=SC2086
    set -- $entry
    suite="$1"
    url="$2"
    release_file="$tmp_dir/$suite.Release"

    curl --fail --silent --show-error --location \
        --retry 3 --retry-delay 2 \
        "$url" --output "$release_file"
    test -s "$release_file"
    grep -qx "Codename: $suite" "$release_file"
done

# Filenames sort deterministically as bookworm, bookworm-security,
# bookworm-updates. Hash the per-file hashes so the output is a single
# opaque identifier suitable for a Docker build argument.
(
    cd "$tmp_dir"
    sha256sum bookworm.Release bookworm-security.Release \
        bookworm-updates.Release
) | sha256sum | cut -d ' ' -f 1
