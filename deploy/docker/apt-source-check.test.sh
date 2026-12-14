#!/bin/sh
# Fixture tests for apt-source-check.sh. No Docker or network needed.
set -eu

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
checker="$script_dir/apt-source-check.sh"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

expect_pass() {
    name="$1"
    root="$tmp_dir/$name"
    if ! "$checker" "$root"; then
        printf 'FAIL (expected pass): %s\n' "$name" >&2
        exit 1
    fi
    printf 'ok pass: %s\n' "$name"
}

expect_fail() {
    name="$1"
    root="$tmp_dir/$name"
    if "$checker" "$root" 2>/dev/null; then
        printf 'FAIL (expected failure): %s\n' "$name" >&2
        exit 1
    fi
    printf 'ok fail: %s\n' "$name"
}

make_root() {
    mkdir -p "$tmp_dir/$1/etc/apt/sources.list.d"
}

# Active traditional entry, with options.
make_root traditional-active
cat >"$tmp_dir/traditional-active/etc/apt/sources.list.d/debian.list" <<'EOF'
deb http://deb.debian.org/debian bookworm main
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian-security bookworm-security main
EOF
expect_pass traditional-active

# Commented traditional entry must not count.
make_root traditional-commented
cat >"$tmp_dir/traditional-commented/etc/apt/sources.list" <<'EOF'
deb http://deb.debian.org/debian bookworm main
# deb http://deb.debian.org/debian-security bookworm-security main
EOF
expect_fail traditional-commented

# deb-src alone does not enable binary security updates.
make_root traditional-src-only
cat >"$tmp_dir/traditional-src-only/etc/apt/sources.list" <<'EOF'
deb-src http://deb.debian.org/debian-security bookworm-security main
EOF
expect_fail traditional-src-only

# Active deb822 stanza.
make_root deb822-active
cat >"$tmp_dir/deb822-active/etc/apt/sources.list.d/debian.sources" <<'EOF'
Types: deb
URIs: http://deb.debian.org/debian
Suites: bookworm bookworm-updates
Components: main

Types: deb
URIs: http://deb.debian.org/debian-security
Suites: bookworm-security
Components: main
EOF
expect_pass deb822-active

# Disabled deb822 stanza must not count.
make_root deb822-disabled
cat >"$tmp_dir/deb822-disabled/etc/apt/sources.list.d/debian.sources" <<'EOF'
Types: deb
URIs: http://deb.debian.org/debian-security
Suites: bookworm-security
Components: main
Enabled: no
EOF
expect_fail deb822-disabled

# Commented deb822 suite must not count.
make_root deb822-commented
cat >"$tmp_dir/deb822-commented/etc/apt/sources.list.d/debian.sources" <<'EOF'
Types: deb
URIs: http://deb.debian.org/debian
# Suites: bookworm-security
Suites: bookworm
Components: main
EOF
expect_fail deb822-commented

printf 'apt-source-check fixtures: all passed\n'
