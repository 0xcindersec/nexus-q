#!/bin/sh
# Verify that bookworm-security is present in an *active* APT source.
#
# A commented-out mention must not satisfy this check. Both source
# formats are parsed:
#   - traditional one-line entries in sources.list and *.list files
#     (`deb [options] URI bookworm-security components...`), and
#   - deb822 stanzas in *.sources files (Types/URIs/Suites/Enabled).
#
# Usage: apt-source-check.sh [root-prefix]
# The optional prefix exists for fixture tests; production use checks
# /etc/apt under the default root "/".
set -eu

root="${1:-/}"
case "$root" in
    /) apt_dir="/etc/apt" ;;
    *) apt_dir="${root%/}/etc/apt" ;;
esac

fail() {
    printf 'apt-source-check: %s\n' "$1" >&2
    exit 1
}

test -d "$apt_dir" || fail "APT configuration directory not found: $apt_dir"

# Traditional format: an active line is a non-comment `deb` entry whose
# suite field is exactly bookworm-security and whose URI is a real
# repository URI. `deb-src` alone does not enable binary updates.
check_traditional() {
    file="$1"
    test -f "$file" || return 1
    awk '
        function valid_uri(uri) {
            return uri ~ /^(https?|ftp|file):\/\// || uri ~ /^cdrom:/
        }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (line == "" || line ~ /^#/) next
            n = split(line, fields, /[[:space:]]+/)
            if (fields[1] != "deb") next
            i = 2
            if (fields[i] ~ /^\[/) {
                while (i <= n && fields[i] !~ /\]$/) i++
                i++
            }
            uri = fields[i]
            suite = fields[i + 1]
            if (valid_uri(uri) && suite == "bookworm-security") found = 1
        }
        END { exit(found ? 0 : 1) }
    ' "$file"
}

# deb822 format: evaluate each stanza. The suite is enabled only when
# Types includes deb, Suites includes bookworm-security, URIs contains
# a valid repository URI, and Enabled is absent or explicitly true.
check_deb822() {
    file="$1"
    test -f "$file" || return 1
    awk '
        function trim(value) {
            sub(/^[[:space:]]+/, "", value)
            sub(/[[:space:]]+$/, "", value)
            return value
        }
        function contains(list, wanted,    count, parts, i) {
            count = split(list, parts, /[[:space:]]+/)
            for (i = 1; i <= count; i++) {
                if (parts[i] == wanted) return 1
            }
            return 0
        }
        function valid_uri_list(list,    count, parts, i) {
            count = split(list, parts, /[[:space:]]+/)
            for (i = 1; i <= count; i++) {
                if (parts[i] ~ /^(https?|ftp|file):\/\// || parts[i] ~ /^cdrom:/) {
                    return 1
                }
            }
            return 0
        }
        function evaluate(    enabled) {
            if (types == "" && uris == "" && suites == "") return
            enabled = (enabled_value == "" || \
                enabled_value == "yes" || enabled_value == "true")
            if (enabled && contains(types, "deb") && \
                    contains(suites, "bookworm-security") && \
                    valid_uri_list(uris)) {
                found = 1
            }
            types = ""; uris = ""; suites = ""; enabled_value = ""
            current_field = ""
        }
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*$/ { evaluate(); next }
        /^[[:space:]]/ {
            # Continuation of the previous deb822 field.
            value = trim($0)
            if (current_field == "types") types = types " " value
            else if (current_field == "uris") uris = uris " " value
            else if (current_field == "suites") suites = suites " " value
            else if (current_field == "enabled") enabled_value = tolower(value)
            next
        }
        {
            colon = index($0, ":")
            if (colon == 0) {
                current_field = ""
                next
            }
            field = tolower(trim(substr($0, 1, colon - 1)))
            value = trim(substr($0, colon + 1))
            current_field = field
            if (field == "types") types = value
            else if (field == "uris") uris = value
            else if (field == "suites") suites = value
            else if (field == "enabled") enabled_value = tolower(value)
        }
        END {
            evaluate()
            exit(found ? 0 : 1)
        }
    ' "$file"
}

if check_traditional "$apt_dir/sources.list"; then
    exit 0
fi

for file in "$apt_dir"/sources.list.d/*.list; do
    test -e "$file" || continue
    if check_traditional "$file"; then
        exit 0
    fi
done

for file in "$apt_dir"/sources.list.d/*.sources; do
    test -e "$file" || continue
    if check_deb822 "$file"; then
        exit 0
    fi
done

fail "bookworm-security is not enabled in any active APT source under $apt_dir"
