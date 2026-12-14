#!/bin/sh
set -eu

# Pass through explicit commands (for example `docker run IMAGE nexusq
# vault status /var/lib/nexusq/vault.nqx`) without provisioning state.
if [ "$#" -gt 0 ] && [ "$1" != "nexusq-server" ]; then
    exec "$@"
fi

vault_path="${NEXUSQ_VAULT_PATH:-/var/lib/nexusq/vault.nqx}"
cert_file="${NEXUSQ_TLS_CERT_FILE:-/var/lib/nexusq/tls/cert.pem}"
key_file="${NEXUSQ_TLS_KEY_FILE:-/var/lib/nexusq/tls/key.pem}"
password_file="${NEXUSQ_VAULT_PASSWORD_FILE:-/run/secrets/nexusq_vault_password}"

mkdir -p "$(dirname "$vault_path")" "$(dirname "$cert_file")" "$(dirname "$key_file")"

if [ ! -f "$vault_path" ]; then
    if [ ! -r "$password_file" ]; then
        echo "nexusq-entrypoint: vault does not exist and vault password secret is not readable" >&2
        echo "nexusq-entrypoint: mount it at $password_file (see docs/DOCKER.md)" >&2
        exit 1
    fi
    echo "nexusq-entrypoint: creating vault at $vault_path"
    nexusq vault create "$vault_path" --label docker --password-file "$password_file"
fi

if [ -f "$cert_file" ] && [ ! -f "$key_file" ]; then
    echo "nexusq-entrypoint: TLS certificate exists but key is missing" >&2
    exit 1
fi
if [ ! -f "$cert_file" ] && [ -f "$key_file" ]; then
    echo "nexusq-entrypoint: TLS key exists but certificate is missing" >&2
    exit 1
fi

if [ ! -f "$cert_file" ]; then
    echo "nexusq-entrypoint: generating local self-signed TLS certificate for localhost"
    umask 077
    openssl req -x509 -newkey ed25519 \
        -keyout "$key_file" \
        -out "$cert_file" \
        -days 365 -nodes \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        >/dev/null 2>&1
    chmod 0600 "$key_file"
    chmod 0644 "$cert_file"
    echo "nexusq-entrypoint: verify/pin this certificate fingerprint before trusting clients:"
    openssl x509 -in "$cert_file" -noout -fingerprint -sha256
fi

# The server enforces mode 0400/0600 for the TLS key on Unix. Do not
# silently chmod an operator-supplied key here; fail in the server with
# its explicit error instead.
exec nexusq-server
