#!/bin/sh
# Smoke-test the already-built nexusq-server:local image with the local
# Compose example. This script never builds or pushes an image. It
# verifies startup, health/readiness, and that recreating the container
# without deleting the volume preserves the exact vault bytes and TLS
# certificate fingerprint.
set -eu

cd "$(dirname "$0")/../.."

mkdir -p secrets
umask 077
if [ ! -s secrets/server_token.txt ]; then
  openssl rand -hex 32 > secrets/server_token.txt
fi
if [ ! -s secrets/vault_password.txt ]; then
  printf '%s' 'ci-only-vault-password' > secrets/vault_password.txt
fi
# Compose file secrets preserve host ownership/permissions and ignore
# uid/gid/mode attributes, so prepare them for UID/GID 10001 exactly as
# docs/DOCKER.md requires. Never make secrets world-readable.
sudo chown 10001:10001 secrets/server_token.txt secrets/vault_password.txt
sudo chmod 0400 secrets/server_token.txt secrets/vault_password.txt

docker compose config --quiet
# Cleanup runs only when this script exits, after every check below; the
# volume is never removed between the two starts.
trap 'docker compose logs nexusq-server || true; docker compose down -v' EXIT

wait_ready() {
  attempt=1
  while [ "$attempt" -le 30 ]; do
    if curl --fail --silent --insecure https://127.0.0.1:8443/health >/dev/null \
      && curl --fail --silent --insecure https://127.0.0.1:8443/readyz >/dev/null; then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 2
  done
  echo "container did not become healthy" >&2
  return 1
}

cert_fingerprint() {
  docker compose exec -T nexusq-server \
    openssl x509 -in /var/lib/nexusq/tls/cert.pem \
    -noout -fingerprint -sha256
}

vault_present() {
  docker compose exec -T nexusq-server \
    sh -c 'test -s /var/lib/nexusq/vault.nqx'
}

vault_sha256() {
  docker compose exec -T nexusq-server \
    sh -c "openssl dgst -sha256 -r /var/lib/nexusq/vault.nqx | cut -d ' ' -f 1"
}

# First start: creates the vault and TLS pair in the volume.
docker compose up -d --no-build
wait_ready
vault_present
vault_hash_before="$(vault_sha256)"
fingerprint_before="$(cert_fingerprint)"
echo "initial certificate $fingerprint_before"

# Recreate the container without removing the named volume, then prove
# the exact same vault and certificate survived. The vault hash itself
# is compared only; it is never printed.
docker compose up -d --no-build --force-recreate
wait_ready
vault_present
vault_hash_after="$(vault_sha256)"
if [ "$vault_hash_before" != "$vault_hash_after" ]; then
  echo "vault contents changed across container recreate" >&2
  exit 1
fi
echo "vault contents unchanged across container recreate"
fingerprint_after="$(cert_fingerprint)"
echo "certificate after recreate $fingerprint_after"
if [ "$fingerprint_before" != "$fingerprint_after" ]; then
  echo "TLS certificate changed across container recreate" >&2
  exit 1
fi
echo "vault and TLS certificate persisted across container recreate"
