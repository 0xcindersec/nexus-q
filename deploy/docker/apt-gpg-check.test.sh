#!/bin/sh
# Fixture tests for apt-gpg-check.sh. No Docker, network or trusted
# keys are needed: status transcripts are synthetic, and the
# fingerprint-enumeration test uses a fake gpg that only asserts the
# requested options and prints canned --with-colons output.
set -eu

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
checker="$script_dir/apt-gpg-check.sh"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

primary="1111111111111111111111111111111111111111"
signer="2222222222222222222222222222222222222222"
primary_keyid="1111111111111111"
signer_keyid="2222222222222222"
other_primary="3333333333333333333333333333333333333333"
other_keyid="3333333333333333"
now_epoch=2000000000

valid_line="[GNUPG:] VALIDSIG $signer 2033-05-18 2000000000 0 4 0 22 10 01 $primary"

expect_status_pass() {
    name="$1"
    file="$tmp_dir/$name.status"
    if ! "$checker" status "$file" "$signer" "$primary" "$now_epoch"; then
        printf 'FAIL (expected pass): %s\n' "$name" >&2
        exit 1
    fi
    printf 'ok pass: %s\n' "$name"
}

expect_status_fail() {
    name="$1"
    file="$tmp_dir/$name.status"
    if "$checker" status "$file" "$signer" "$primary" "$now_epoch" 2>/dev/null; then
        printf 'FAIL (expected failure): %s\n' "$name" >&2
        exit 1
    fi
    printf 'ok fail: %s\n' "$name"
}

# Expected signature plus additional signatures from other keys,
# including their expired/revoked/expired-signature states. The
# expected signature is valid and current, so this must pass.
cat >"$tmp_dir/valid-with-extra-signatures.status" <<EOF
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $other_primary 0
[GNUPG:] EXPKEYSIG $other_keyid Other <other@example.invalid>
[GNUPG:] REVKEYSIG $other_keyid Other <other@example.invalid>
[GNUPG:] EXPSIG $other_keyid Other <other@example.invalid>
[GNUPG:] KEYEXPIRED 1900000000
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $primary 0
[GNUPG:] GOODSIG $signer_keyid Expected <expected@example.invalid>
$valid_line
EOF
expect_status_pass valid-with-extra-signatures

# Each dangerous state for the expected signer must fail even when a
# VALIDSIG for that signer is also present.
for code in EXPKEYSIG REVKEYSIG EXPSIG ERRSIG; do
    name="expected-signer-$code"
    cat >"$tmp_dir/$name.status" <<EOF
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $primary 0
[GNUPG:] $code $signer_keyid Expected <expected@example.invalid>
$valid_line
EOF
    expect_status_fail "$name"
done

# Dangerous states keyed by the expected primary must also fail.
for code in EXPKEYSIG REVKEYSIG EXPSIG; do
    name="expected-primary-$code"
    cat >"$tmp_dir/$name.status" <<EOF
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $primary 0
[GNUPG:] $code $primary_keyid Expected <expected@example.invalid>
$valid_line
EOF
    expect_status_fail "$name"
done

# KEYEXPIRED/KEYREVOKED have no key ID; association comes from the
# preceding KEY_CONSIDERED primary.
for code in KEYEXPIRED KEYREVOKED; do
    name="expected-$code"
    cat >"$tmp_dir/$name.status" <<EOF
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $primary 0
[GNUPG:] $code 1900000000
$valid_line
EOF
    expect_status_fail "$name"
done

# An unattributed KEYEXPIRED cannot be proven to belong to another
# key, so it fails closed.
cat >"$tmp_dir/unattributed-keyexpired.status" <<EOF
[GNUPG:] KEYEXPIRED 1900000000
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $primary 0
$valid_line
EOF
expect_status_fail unattributed-keyexpired

# Any BADSIG fails closed, even alongside the expected VALIDSIG.
cat >"$tmp_dir/badsig.status" <<EOF
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $other_primary 0
[GNUPG:] BADSIG $other_keyid Other <other@example.invalid>
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $primary 0
$valid_line
EOF
expect_status_fail badsig

# No expected VALIDSIG, wrong primary, and a VALIDSIG whose signature
# expiry has been reached all fail.
cat >"$tmp_dir/no-validsig.status" <<EOF
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $primary 0
[GNUPG:] GOODSIG $signer_keyid Expected <expected@example.invalid>
EOF
expect_status_fail no-validsig

cat >"$tmp_dir/wrong-primary.status" <<EOF
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $other_primary 0
[GNUPG:] VALIDSIG $signer 2033-05-18 2000000000 0 4 0 22 10 01 $other_primary
EOF
expect_status_fail wrong-primary

cat >"$tmp_dir/expired-validsig.status" <<EOF
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED $primary 0
[GNUPG:] VALIDSIG $signer 2033-05-18 1900000000 1999999999 4 0 22 10 01 $primary
EOF
expect_status_fail expired-validsig

# Fingerprint enumeration must explicitly request subkey fingerprints
# and return both primary and subkey fpr records. The fake gpg fails
# if either option is missing; it trusts no key material.
mkdir -p "$tmp_dir/bin"
cat >"$tmp_dir/bin/gpg" <<EOF
#!/bin/sh
set -eu
seen_fingerprint=0
seen_subkey_fingerprint=0
for arg in "\$@"; do
    case "\$arg" in
        --with-fingerprint) seen_fingerprint=1 ;;
        --with-subkey-fingerprint) seen_subkey_fingerprint=1 ;;
    esac
done
test "\$seen_fingerprint" -eq 1
test "\$seen_subkey_fingerprint" -eq 1
printf '%s\n' \
    'pub:u:255:22:$primary_keyid:1900000000:::u:::cC:::::ed25519:::0:' \
    'fpr:::::::::$primary:' \
    'sub:u:255:22:$signer_keyid:1900000000::::::s:::::ed25519::' \
    'fpr:::::::::$signer:'
EOF
chmod +x "$tmp_dir/bin/gpg"
printf 'not-a-real-keyring\n' >"$tmp_dir/keyring.gpg"
PATH="$tmp_dir/bin:$PATH" "$checker" fingerprints "$tmp_dir/keyring.gpg" \
    >"$tmp_dir/fingerprints"
grep -qx "$primary" "$tmp_dir/fingerprints"
grep -qx "$signer" "$tmp_dir/fingerprints"
printf 'ok pass: subkey-fingerprint-enumeration\n'

printf 'apt-gpg-check fixtures: all passed\n'
