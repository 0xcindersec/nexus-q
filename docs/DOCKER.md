# Docker and Compose

This guide covers the container deployment added for issue #241: a
multi-stage `Dockerfile` for `nexusq-server` plus the `nexusq` CLI, a
local Compose example for a single host (phase 2a), and the manual
GHCR publication workflow prepared in phase 2b.

Merging the phase 2b workflow does **not** publish an image. The first
official image, `ghcr.io/lecodev-26/nexusq-server`, will be published
only with a future real release, from its annotated tag, after the
pre-configured and verified `ghcr-production` environment approval
described below and explicit publication authorisation. It will
never be published from `main` as `4.2.0` or `latest`. Kubernetes,
Helm, Docker Hub, and `nexusq-proxy` remain separate phases.

## Builder compiler

The image is built with the official pinned builder from
[TOOLCHAIN_POLICY.md](TOOLCHAIN_POLICY.md): Rust 1.100.1 via
`rust:1.100.1-bookworm` pinned by multiarch digest. That builder is
newer than the workspace MSRV (Rust 1.88); CI separately guarantees
MSRV compatibility. Image labels and
`/usr/local/share/nexusq/rustc-version.txt` record the exact
compiler and builder digest. Official CI/GHCR builds also supply
the Cargo.lock hash and source revision labels. A plain local
`docker compose up --build` leaves those two labels as `unknown`
unless you export them first; `unknown` means local provenance is
incomplete, not that the values were verified:

```sh
export IMAGE_REVISION="$(git rev-parse HEAD)"
export CARGO_LOCK_SHA256="$(sha256sum Cargo.lock | cut -d ' ' -f 1)"
docker compose up --build -d
```

## Security model

The container keeps the server's anti-plaintext bind guard fully in
force:

- Inside the container, `nexusq-server` binds `0.0.0.0:8443`.
- Native TLS 1.3 is enabled with `NEXUSQ_TLS_CERT_FILE` and
  `NEXUSQ_TLS_KEY_FILE`; hybrid `X25519MLKEM768` is offered first.
- Compose publishes the port only as `127.0.0.1:8443:8443` on the host.
- `NEXUSQ_TRUSTED_TLS_TERMINATION` is **not** set. It must not be used
  as a bypass when no trusted TLS terminator actually exists.
- If TLS files are removed or disabled, the server refuses the
  non-loopback container bind instead of serving plaintext HTTP.

On first start the entrypoint generates a local self-signed Ed25519
certificate for `localhost` / `127.0.0.1` in the data volume and logs
its SHA-256 fingerprint. Pin or explicitly trust that fingerprint in
clients. `curl -k` is acceptable only for a first local health check;
it is not a production trust decision. For a real hostname, replace
the generated pair with an operator-supplied certificate and key
(Ed25519, ECDSA P-256/P-384, or RSA-2048+; key mode `0400`/`0600`).

Secrets are mounted as files, never baked into the image. With local
Compose `file:` secrets, Docker Compose preserves the host files'
ownership and permissions; it does not apply `uid`, `gid`, or `mode`
attributes for this deployment mode. The host files must therefore be
prepared for the container user before startup, as shown below:

- `NEXUSQ_SERVER_TOKEN_FILE` points to the bearer-token secret. The
  server also still supports `NEXUSQ_SERVER_TOKEN`, but refuses to
  start if both are set. On Unix the token file must be mode
  `0400`/`0600`, contain valid UTF-8, and hold at least 32 bytes after
  one optional trailing newline is stripped.
- The vault password is read by the CLI with `--password-file` only
  when the vault is first created.

## Base-image security updates

The runtime stage stays on Debian 12 Bookworm with the
`debian:bookworm-slim` digest pinned in the `Dockerfile`. That digest
can predate later Debian security fixes, and installing
`ca-certificates`, `curl`, and `openssl` alone would not upgrade
packages already present in the base layer. The runtime build
therefore verifies that `bookworm-security` is present in an active
APT source (traditional or deb822 format; commented-out or disabled
entries do not count), runs `apt-get update`, applies a non-interactive
`apt-get dist-upgrade --no-install-recommends --no-remove`, and only
then installs the runtime tools. `--no-remove` fails the build rather
than removing packages to satisfy an upgrade. The distribution,
non-root user, entrypoint, healthcheck, and TLS behaviour do not
change.

BuildKit cache invalidation is controlled by the Debian indices
themselves, not by a calendar date.
`deploy/docker/apt-security-index-id.sh` downloads the official
`InRelease` files for `bookworm`, `bookworm-updates`, and
`bookworm-security` and cryptographically verifies each clearsigned
file with `gpgv` before trusting it. The Debian archive keyring must
already be installed through a trusted OS package
(`debian-archive-keyring` from Ubuntu's signed repositories in GitHub
Actions, or Debian's own package locally); the script never downloads
a trust key. It pins the expected Debian 12 archive/security primary
and signing-subkey fingerprints, explicitly enumerates subkey
fingerprints with `--with-subkey-fingerprint`, and requires all four
pinned fingerprints to be present in the installed keyring. For each
suite it requires a current `VALIDSIG` from the expected signing
subkey for the expected primary and rejects any `BADSIG` plus
`EXPKEYSIG`, `REVKEYSIG`, `EXPSIG`, `ERRSIG`, `KEYEXPIRED`, or
`KEYREVOKED` associated with that signer or primary; `VALIDSIG` alone
is not accepted, because GnuPG can emit it together with expired or
revoked states. Additional signatures from other keys are tolerated
only when the expected Debian 12 signature itself passes those checks.
It fails closed if the keyring or verification is unavailable. Only then
does it verify codenames and print a SHA-256 identifier over the
verified `InRelease` files. CI and the manual image workflow pass it
as the `APT_SECURITY_INDEX_ID` build argument; the `Dockerfile`
references it in the runtime apt layer and records it in the
`io.nexusq.apt-security-index-id` image label. While the Debian
indices are unchanged, the apt layer can be reused. As soon as Debian
publishes new package metadata, the identifier changes, that layer is
rebuilt, and the security upgrade runs again instead of being hidden
behind a stale cached layer.

For a controlled local rebuild with the same mechanism, first ensure
the Debian archive keyring is installed through your OS package
manager (for example `sudo apt-get install debian-archive-keyring` on
Debian/Ubuntu), then:

```sh
export APT_SECURITY_INDEX_ID="$(deploy/docker/apt-security-index-id.sh)"
docker compose build --pull
docker compose up -d
```

For a one-off build that bypasses cache entirely:

```sh
docker build --no-cache --pull -t nexusq-server:local .
```

The apt archive is mutable even though the base digest is pinned, so
builds on different dates can legitimately produce different image
digests when Debian publishes fixes. That is why the publication
workflow smoke-tests, scans, and generates the SBOM for the exact
per-architecture digest it promotes, and why provenance/SBOM
attestations and digest pinning identify the exact result. The Trivy
gate remains blocking for fixable `HIGH`/`CRITICAL` findings; security
updates are applied in the image rather than excepted in the scanner.

## Prerequisites

- Docker Engine with Compose v2.
- A checkout of this repository.

Until the first authorised GHCR publication, Compose builds
`nexusq-server:local` from the checkout. After that publication, the
published-image example in `compose.ghcr.yaml` can be used with a tag
pinned by digest, as described below.

## Create local secrets

From the repository root:

```sh
mkdir -p secrets
umask 077
openssl rand -hex 32 > secrets/server_token.txt
printf '%s' 'choose-a-strong-vault-password' > secrets/vault_password.txt
sudo chown 10001:10001 secrets/server_token.txt secrets/vault_password.txt
sudo chmod 0400 secrets/server_token.txt secrets/vault_password.txt
```

Replace the example vault password with a real one and store it in
your password manager. The `secrets/` directory is git-ignored and
docker-ignored; never commit these files.

The `chown` step is required because the server runs as UID/GID
`10001:10001`, while local Compose file secrets keep host ownership
and mode. Do not work around this with world-readable permissions.

Rootless Docker and user namespaces can map container UID `10001` to a
different host UID. In that case, assign the host files to the mapped
host UID/GID that corresponds to container `10001:10001`, still with
mode `0400` (or `0600` for the token), or use a platform secret
mechanism that mounts the files with the correct container ownership.
The requirement inside the container does not change: only UID/GID
`10001:10001` should be able to read the secrets, and the token file
must be mode `0400`/`0600`.

## Start

```sh
docker compose up --build -d
docker compose ps
docker compose logs -f nexusq-server
```

First start performs, in order:

1. Create `/var/lib/nexusq/vault.nqx` with the CLI if it does not
   exist, using the mounted vault-password secret.
2. Generate the local TLS certificate/key pair if neither exists.
3. Start `nexusq-server` as UID/GID `10001:10001`.

Check health from the host:

```sh
curl -k https://127.0.0.1:8443/health
curl -k https://127.0.0.1:8443/readyz
```

For authenticated calls, send the token from the secret file without
printing it into shell history, for example by loading it in your
client's secret mechanism. The API itself is documented in
[SERVER.md](SERVER.md) and [API.md](API.md).

## Configuration

The Compose example sets:

| Variable | Value | Purpose |
| --- | --- | --- |
| `NEXUSQ_VAULT_PATH` | `/var/lib/nexusq/vault.nqx` | Persistent vault in the named volume. |
| `NEXUSQ_SERVER_ADDR` | `0.0.0.0:8443` | Container-interface bind, protected by native TLS. |
| `NEXUSQ_SERVER_TOKEN_FILE` | `/run/secrets/nexusq_server_token` | Bearer token secret file. |
| `NEXUSQ_VAULT_PASSWORD_FILE` | `/run/secrets/nexusq_vault_password` | First-start vault creation only. |
| `NEXUSQ_TLS_CERT_FILE` | `/var/lib/nexusq/tls/cert.pem` | TLS certificate. |
| `NEXUSQ_TLS_KEY_FILE` | `/var/lib/nexusq/tls/key.pem` | TLS private key, mode `0600`. |
| `RUST_LOG` | `nexusq_server=info` | Log filter. Secrets are never logged. |

Other server variables are documented in [SERVER.md](SERVER.md).
Do not change the published port to `8443:8443` or `0.0.0.0:8443:8443`
unless you have deliberately designed the network boundary, replaced
the self-signed certificate with a trusted one, and reviewed who can
reach `/health`, `/readyz`, and `/metrics`.

## Persistence

State lives in the named volume `nexusq-data`, mounted at
`/var/lib/nexusq`:

- `vault.nqx` — the encrypted vault.
- `tls/cert.pem` and `tls/key.pem` — local TLS identity.

Stopping or recreating the container preserves the volume:

```sh
docker compose down
docker compose up -d
```

`docker compose down -v` deletes the volume, including the vault and
TLS key. Only use it when you intentionally want a fresh deployment
and have a verified backup elsewhere.

Back up the volume with your normal encrypted backup procedure. A
minimal offline copy is:

```sh
docker compose stop nexusq-server
docker run --rm \
  -v nexusq-data:/data:ro \
  -v "$PWD:/backup" \
  debian:bookworm-slim \
  tar -C /data -czf /backup/nexusq-data-backup.tgz .
docker compose start nexusq-server
```

Treat the archive as secret material: it contains the vault and TLS
private key. Encrypt it before moving it off the host.

## Update

```sh
git pull
export APT_SECURITY_INDEX_ID="$(deploy/docker/apt-security-index-id.sh)"
docker compose build --pull
docker compose up -d
docker compose logs -f nexusq-server
curl -k https://127.0.0.1:8443/readyz
```

The named volume and secret files are preserved across image updates.
Back up the volume before updating across a release boundary.

## Recovery

- **Forgotten bearer token:** replace `secrets/server_token.txt` with
  a new token of at least 32 bytes and recreate the container with
  `docker compose up -d --force-recreate`. Clients must use the new
  token. The vault password is separate and unchanged.
- **Forgotten vault password:** there is no reset or backdoor. Restore
  a vault backup whose password you know, or start again with a new
  volume and accept the data loss.
- **Lost or compromised TLS key:** stop the service, remove
  `tls/cert.pem` and `tls/key.pem` from the volume (or install a new
  operator pair), then start again. Clients must pin/trust the new
  fingerprint. If the key may have been exposed, also rotate the
  bearer token.
- **Corrupt or missing vault:** stop the service, restore the volume
  backup, verify file ownership is UID/GID `10001:10001`, then start
  and check `/readyz` before accepting traffic.
- **Container exits immediately:** run `docker compose logs
  nexusq-server`. Common causes are missing secret files, secret files
  not owned by the host UID/GID mapped to container `10001:10001`, a
  token shorter than 32 bytes, only one TLS file present, or a TLS key
  with permissions other than `0400`/`0600`.

## Running the CLI

The image includes the CLI for vault initialisation and inspection:

```sh
docker compose run --rm nexusq-server \
  nexusq vault status /var/lib/nexusq/vault.nqx
```

Do not run a second server against the same vault while the Compose
service is running.

## Published GHCR image (after first authorised release)

The manual workflow `.github/workflows/publish-image.yml` prepares the
official multi-architecture image:

```text
ghcr.io/lecodev-26/nexusq-server
```

Publication rules:

- Manual `workflow_dispatch` only; no automatic publication on push,
  pull request, or release creation.
- `dry-run` builds, smoke-tests, scans, and generates SBOMs for native
  `linux/amd64` and `linux/arm64` with a read-only token, no GHCR
  login, and no push.
- `publish` is allowed only from an annotated `vX.Y.Z` tag newer than
  `4.2.0` whose commit is already an ancestor of `origin/main`, with the
  Cargo version and published GitHub Release matching,
  exact confirmation text, and approval through the `ghcr-production`
  environment **after that environment has been pre-configured and
  verified as described below**. Declaring `environment: ghcr-production`
  in YAML does not by itself guarantee manual approval: if the
  environment does not already exist, GitHub may create it without
  required reviewers, in which case the approval job could run without
  the intended human gate.
- Each architecture is built natively, smoke-tested including vault/TLS
  persistence, scanned with Trivy, and SBOMed before promotion. The
  workflow refuses promotion if the pushed platform digest differs from
  the tested/scanned digest, or if either architecture fails.
- Final tags are `vX.Y.Z` and `sha-<full-commit-sha>`. Existing semver
  or sha tags are never overwritten. `latest` moves only for a verified
  stable release when explicitly requested; prereleases never move it.
  Movement of `latest` is monotonic: before creating the manifest, the
  workflow resolves the current `latest` index digest and then inspects
  only that immutable `<image>@<digest>` reference — never the mutable
  `latest` tag again — to verify that it contains exactly the
  `linux/amd64` and `linux/arm64` platform manifests and to read the
  `org.opencontainers.image.version` label from both platform image
  configs. This avoids a TOCTOU race if `latest` moves mid-check. Both architectures must report the same
  stable version, and the candidate version must be strictly newer in
  semantic-version order. Equal or older candidates are refused. If
  `latest` does not exist yet, as shown unequivocally by a registry
  manifest-unknown/404 response, the first assignment is allowed. Any
  other failure to determine the current digest or version reliably —
  including missing or inconsistent labels, a prerelease label,
  unexpected platforms, or registry/auth/network errors — fails closed
  before the manifest is created.
- GitHub Artifact Attestations provide build provenance for the
  multiarch index and SBOM attestations for each platform digest.
  Cosign and SARIF upload are intentionally not part of v1; scan
  reports are stored as workflow artifacts.

### Required `ghcr-production` environment protection

Before any `publish` run, a repository administrator must create and
protect the `ghcr-production` environment in GitHub settings. Do not
publish while this protection is missing or unverified, and do not claim
that manual approval is effective until the configuration has been
checked.

Required configuration:

- The environment `ghcr-production` already exists before the first
  publish attempt; it must not be left for the workflow to auto-create.
- At least one required reviewer is configured, so the
  `publish-approval` job waits for explicit human approval.
- Deployment branches and tags are restricted to release tags only
  (for example `v*.*.*`, or the narrowest release-tag pattern GitHub
  allows for this repository). Branches, including `main`, must not be
  allowed to deploy to this environment.
- No environment secrets are required for GHCR publication in v1; the
  workflow uses the job-scoped `GITHUB_TOKEN` with minimum permissions.

Pre-publish verification checklist:

1. Open repository **Settings → Environments → `ghcr-production`**.
2. Confirm **Required reviewers** is enabled and names the intended
   reviewer(s).
3. Confirm **Deployment branches and tags** allows only release tags
   and does not allow `main` or other branches.
4. Record evidence of the check (screenshot or dated checklist note in
   the release record) before dispatching `publish`.
5. During the run, confirm the `publish-approval` job actually pauses
   for reviewer approval. If it does not pause, stop: do not approve or
   continue publication until the environment protection is fixed and
   re-verified.

This repository change does not create or modify GitHub environments or
protections; that configuration is a separate manual administrator step.

### Dry-run validation boundary

Green pull-request CI does **not** mean this manual workflow has been
executed in `dry-run` mode. The PR checks validate the existing Rust,
Clippy, Docker/Compose smoke, and audit jobs; they do not dispatch
`publish-image.yml`.

The first functional dry-run must be dispatched manually from `main`
after this workflow is merged, using `mode=dry-run`, empty
`confirm_publish`, and `publish_latest=false`. That run must demonstrate
native amd64/arm64 build, smoke, scan, and SBOM generation with no GHCR
login and no push. Only after that dry-run evidence exists should the
workflow be considered functionally validated; real publication still
waits for a future release and explicit authorisation.

After the first publication, prefer digest pinning:

```sh
export NEXUSQ_IMAGE=ghcr.io/lecodev-26/nexusq-server:vX.Y.Z@sha256:<index-digest>
docker pull "$NEXUSQ_IMAGE"
docker compose -f compose.ghcr.yaml up -d
```

Verify provenance before trusting a digest:

```sh
gh attestation verify \
  oci://ghcr.io/lecodev-26/nexusq-server@sha256:<index-digest> \
  --repo lecodev-26/nexus-q
```

Attestation proves workflow origin for that digest; it does not prove
the code is vulnerability-free. Keep using the loopback-only Compose
boundary, file secrets, non-root user, and native TLS model above.

Update by changing `NEXUSQ_IMAGE` to the new verified tag+digest,
backing up the volume first, then recreating the container. Roll back
by setting `NEXUSQ_IMAGE` back to the previous verified digest and
recreating; do not rely on a mutable tag alone. If a published image
is found unsafe, maintainers should publish an advisory and prefer a
patch release over silently overwriting a semver tag. Moving `latest`
back to an older verified digest is an emergency procedure separate
from this workflow: the monotonic guard deliberately refuses to do it
by re-running an older release with `publish_latest=true`. Any such
emergency move requires separate explicit maintainer authorisation,
records the old and new digests, and should be followed by a newer
patch release that restores normal monotonic publication.

The first GHCR publication may create the package with private
visibility. Maintainers must review package visibility and repository
linkage manually and verify anonymous pull before announcing the image
as publicly available. This workflow does not change package
visibility or repository protections.

## What is intentionally not included

- No automatic GHCR publication and no Docker Hub publication.
- No Kubernetes manifests or Helm chart.
- No `nexusq-proxy` image or service.
- No automatic exposure beyond host loopback.
