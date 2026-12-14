#!/bin/sh
# Small, testable GnuPG checks used by apt-security-index-id.sh.
#
# Subcommands:
#   fingerprints <keyring>
#       Print every primary and subkey fingerprint in the keyring.
#       Both --with-fingerprint and --with-subkey-fingerprint are
#       passed explicitly: a single --with-fingerprint does not
#       guarantee subkey fingerprints on every GnuPG version.
#
#   status <status-file> <expected-signer-fpr> <expected-primary-fpr>
#          [now-epoch]
#       Accept a gpgv --status-fd transcript only if the expected
#       signing subkey produced a VALIDSIG for the expected primary
#       and no expired/revoked/expired-signature state is associated
#       with that signer or primary. VALIDSIG alone is not enough:
#       GnuPG can emit it together with EXPKEYSIG, REVKEYSIG or
#       EXPSIG. Any BADSIG fails closed. Additional signatures from
#       other keys are tolerated only when the expected Debian 12
#       signature itself is present, current and not revoked; their
#       EXPKEYSIG/REVKEYSIG/EXPSIG/ERRSIG states are ignored only
#       when their key ID is neither the expected signer nor the
#       expected primary. KEYEXPIRED/KEYREVOKED carry no key ID, so
#       they are associated with the preceding KEY_CONSIDERED primary;
#       an unattributed one fails closed.
set -eu

fail() {
    printf 'apt-gpg-check: %s\n' "$1" >&2
    exit 1
}

command_name="${1:-}"
case "$command_name" in
    fingerprints)
        test "$#" -eq 2 || fail "usage: $0 fingerprints <keyring>"
        keyring="$2"
        test -r "$keyring" || fail "keyring not readable: $keyring"
        command -v gpg >/dev/null 2>&1 || fail "required tool not found: gpg"
        tmp_file="$(mktemp)"
        trap 'rm -f "$tmp_file"' EXIT INT TERM
        gpg --batch --quiet --show-keys --with-colons \
            --with-fingerprint --with-subkey-fingerprint \
            "$keyring" >"$tmp_file" \
            || fail "could not read keyring: $keyring"
        awk -F: '$1 == "fpr" && $10 != "" { print $10 }' "$tmp_file"
        ;;
    status)
        test "$#" -eq 4 || test "$#" -eq 5 \
            || fail "usage: $0 status <status-file> <expected-signer-fpr> <expected-primary-fpr> [now-epoch]"
        status_file="$2"
        expected_signer="$3"
        expected_primary="$4"
        now_epoch="${5:-$(date +%s)}"
        test -r "$status_file" || fail "status file not readable: $status_file"
        case "$expected_signer" in
            *[!0-9A-F]*|'') fail "invalid expected signer fingerprint" ;;
        esac
        case "$expected_primary" in
            *[!0-9A-F]*|'') fail "invalid expected primary fingerprint" ;;
        esac
        test "${#expected_signer}" -eq 40 \
            || fail "invalid expected signer fingerprint length"
        test "${#expected_primary}" -eq 40 \
            || fail "invalid expected primary fingerprint length"
        case "$now_epoch" in
            *[!0-9]*|'') fail "invalid now-epoch" ;;
        esac
        signer_keyid="$(printf '%s' "$expected_signer" | cut -c 25-40)"
        primary_keyid="$(printf '%s' "$expected_primary" | cut -c 25-40)"
        awk \
            -v expected_signer="$expected_signer" \
            -v expected_primary="$expected_primary" \
            -v signer_keyid="$signer_keyid" \
            -v primary_keyid="$primary_keyid" \
            -v now_epoch="$now_epoch" '
            BEGIN {
                valid_expected = 0
                dangerous_expected = 0
                bad_signature = 0
                current_primary = ""
                reason = ""
            }
            $1 != "[GNUPG:]" { next }
            {
                code = $2
                if (code == "NEWSIG") {
                    current_primary = ""
                } else if (code == "KEY_CONSIDERED") {
                    current_primary = $3
                } else if (code == "BADSIG") {
                    bad_signature = 1
                    reason = "BADSIG present"
                } else if (code == "EXPKEYSIG" || code == "REVKEYSIG" || \
                           code == "EXPSIG" || code == "ERRSIG") {
                    if ($3 == signer_keyid || $3 == primary_keyid) {
                        dangerous_expected = 1
                        reason = code " for expected signer/primary"
                    }
                } else if (code == "KEYEXPIRED" || code == "KEYREVOKED" || \
                           code == "SIGEXPIRED") {
                    if (current_primary == expected_primary) {
                        dangerous_expected = 1
                        reason = code " for expected primary"
                    } else if (current_primary == "") {
                        dangerous_expected = 1
                        reason = "unattributed " code
                    }
                } else if (code == "VALIDSIG") {
                    if ($3 == expected_signer) {
                        if ($12 != expected_primary) {
                            dangerous_expected = 1
                            reason = "VALIDSIG primary mismatch"
                        } else if ($6 != 0 && $6 <= now_epoch) {
                            dangerous_expected = 1
                            reason = "VALIDSIG signature expiry reached"
                        } else {
                            valid_expected = 1
                        }
                    }
                }
            }
            END {
                if (bad_signature) {
                    print "apt-gpg-check: " reason > "/dev/stderr"
                    exit 1
                }
                if (dangerous_expected) {
                    print "apt-gpg-check: " reason > "/dev/stderr"
                    exit 1
                }
                if (!valid_expected) {
                    print "apt-gpg-check: expected VALIDSIG not found" > "/dev/stderr"
                    exit 1
                }
            }
        ' "$status_file"
        ;;
    *)
        fail "usage: $0 fingerprints <keyring> | status <status-file> <expected-signer-fpr> <expected-primary-fpr> [now-epoch]"
        ;;
esac
