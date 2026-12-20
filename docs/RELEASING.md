# Container Images & Releasing

## Container Image Flavors

Pre-built multi-arch (`linux/amd64`, `linux/arm64`) distroless images are published to `ghcr.io/harismawan/axle` in two flavors and run as non-root UID `65532`:

- `ghcr.io/harismawan/axle:<version>` — full build including `axle kube` (`k8s`) and `axle pangolin` (`pangolin`) control planes (default).
- `ghcr.io/harismawan/axle:<version>-standalone` — minimal standalone YAML/static/L4 gateway built with `ENABLE_K8S=false` (`--no-default-features`, omitting both `k8s` and `pangolin`).

The image uses `gcr.io/distroless/cc-debian13:nonroot` (no shell or `curl`) and intentionally omits a Docker `HEALTHCHECK` because Kubernetes probes `/__health` natively via `httpGet` on `admin:9090` and hardcoding a single port would conflict between default `server.listen` (`8080`) and `server.admin_listen` (`9090`).

## Verifying Release Signatures

Release archives are published with `checksums.txt` and a keyless Cosign Sigstore bundle (`checksums.txt.sigstore.json`). Container image manifest index digests are also signed keyless with Cosign.

You can pass `--verify-sig` (or `AXLE_VERIFY_SIG=1`) to `install.sh` to verify `checksums.txt` with `cosign` automatically before installation, or verify manually:

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/harismawan/axle/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt
```

## Cutting a Release

Releases are triggered automatically by pushing a semver tag (`vX.Y.Z` or `vX.Y.Z-rc.1`) to `main`:

1. Bump `version` in `Cargo.toml` and `ARG VERSION` in `Dockerfile`, then refresh `Cargo.lock` (`cargo check`). For stable releases (non-prerelease), also bump the pinned image tags in `deploy/k8s/deployment.yaml`, `deploy/k8s/kustomization.yaml`, `deploy/k8s/controller/deployment.yaml`, `deploy/k8s/controller/kustomization.yaml`, and `deploy/pangolin/docker-compose.yml` (verified automatically by `release.yml`).
2. Move entries in `CHANGELOG.md` from `## [Unreleased]` into a new `## [X.Y.Z] - YYYY-MM-DD` section.
3. Commit and merge to `main`.
4. Tag and push the release commit:
   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```

The `Release` workflow verifies the tag matches `Cargo.toml`, `CHANGELOG.md`, `Dockerfile`, and (for stable tags) all K8s/Compose manifests, runs the full CI verification matrix (default, `k8s`-only, `pangolin`-only, and `--no-default-features` with `--locked`), builds prebuilt binaries for both full and `-standalone` flavors (LLVM PGO-optimized on native hosts: `linux/x86_64` static musl, `linux/arm64` static musl, `macos/arm64`; standard release cross-compile for `macos/x86_64`) with `checksums.txt` + `checksums.txt.sigstore.json`, builds native `linux/amd64` and `linux/arm64` container images with provenance and SBOM attestations, publishes merged manifest lists (`X.Y.Z`, `X.Y`, `X`, `sha-<short>`, `latest` and `-standalone` counterparts; floating `X.Y`, `X`, and `latest` tags are skipped on prereleases) to `ghcr.io/harismawan/axle`, signs the index digests keyless with Cosign, and creates the GitHub Release.
