# Noctuai On-Premise Deployment & OT Security Audit Manifests (`v2.2.0`)

Pre-trial inspectable **Docker Compose stacks**, Dual-NIC bootstrap scripts, declarative **Milestone / Bosch BVMS / Genetec / Modbus TCP** bridge configurations, output-muted **30-Day Shadow-Mode** overlay, **CycloneDX 1.5 SBOM**, and **Ed25519 (`k2026-prod-01`)** cryptographic verification manifests for the **[Noctuai](https://noctuai.com/)** on-premise industrial video analytics platform.

Full Deployment Guide: **[noctuai.com/docs/quickstart-deployment](https://noctuai.com/docs/quickstart-deployment/)** · Latest Release: **[`v2.2.0` Release Notes](https://github.com/Noctuai/noctuai-deploy/releases/tag/v2.2.0)** · Request Free 30-Day Trial Key: **[noctuai.com/pricing](https://noctuai.com/pricing/)**

---

## 1. Verify Detached `Ed25519` Signatures (`k2026-prod-01`)

Pinned Ed25519 Public Key (`k2026-prod-01`):
`dbac50d666eee1672425429569a3592def48ad06421708ec7221a15cddb11af2`

```bash
# Verify full installer archive manifest (online.tar.gz & airgap.tar.zst)
openssl pkeyutl -verify -pubin -inkey noctuai-k2026-prod-01.pub.pem \
  -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig

# Verify detached Ed25519 signature & SHA-256 digests of all scripts/compose files in this repository
openssl pkeyutl -verify -pubin -inkey noctuai-k2026-prod-01.pub.pem \
  -rawin -in DOWNLOADS.sha256 -sigfile DOWNLOADS.sha256.sig
sha256sum -c DOWNLOADS.sha256
```

---

## 2. Repository Contents

| File | Description |
| :--- | :--- |
| `docker-compose.yml` | Hardened 10-service non-root stack (`read_only: true`, `cap_drop: ALL`, `no-new-privileges`, zero `docker.sock`, HTTPS `:8443` & least-privilege MQTT mTLS `:8883` with per-service ACLs, `--profile prompt-ai` with `NVIDIA_VLM_GPU_ID`, `--profile multi-gpu` / `gpu4`) |
| `docker-compose.bridges.yml` | Vendor-maintained OT bridge containers for **Bosch BVMS** (`OPC UA :4840` / `RCP+ :5322`), **Genetec WebSDK**, and **Modbus TCP** (`:1502` PLC Slave or `ADAM-6060` / `ioLogik` relays) |
| `bridges-mapping.yaml` | Declarative FAT/SAT I/O matrix mapping camera UUIDs & longitudinal tunnel near/far sub-zones to BVMS Virtual Inputs (`11..511`, `VI 512` fault) and PLC Modbus Coils (`00011..00522`, 512 zones) |
| `docker-compose.shadow.yml` | Zero-impact **30-Day Visual Web UI Shadow-Mode** (`0` VMS/SCADA/Modbus/messenger writes + live `:8443` bbox UI + 1-click SAT Summary PDF export) |
| `docker-compose.ha.yml` | Dual-Hot `Active-Active` HA cluster deduplication overlay (`10 s` MQTT Leader Lease + `:50051` mTLS cross-node bus) |
| `docker-compose.sso.yml` | Enterprise `OIDC / Entra ID / Keycloak` SSO & MFA ingress override (`oauth2-proxy` preserving Dual-NIC bind isolation) |
| `docker-compose.secrets.yml` | Optional Docker/Swarm file-backed secrets overlay (`*_FILE` paths mounted read-only; zero plaintext credentials in `docker inspect`) |
| `docker-compose.multicast.yml` | Optional `macvlan` NIC 1 UDP Multicast camera-VLAN overlay for high-density RTSP multicast feeds |
| `install-online.sh` / `load-airgap-images.sh` | Root-once host UID/GID alignment (`10001/101/1883/999/1000`), CSPRNG secret & fail-closed per-service `0600` 397-day RSA-3072 SAN TLS generation (`--ca-dir` HA enrollment / offline-CA leaf renewal, `--bridges[=bvms,modbus,genetec]` with TLS pre-flight), automatic GPU VRAM Stage-3 detection (`--stage3 auto|on|off`: `1× ≥ 16 GB` shared or `≥ 2× 8 GB` dedicated `NVIDIA_VLM_GPU_ID` using self-contained `nct-prompt-worker:2.0.1` image; single `8–12 GB` GPU → 2-stage standard), and pre-`docker load` `images.sha256` verification |
| `images.sha256`, `sbom-sample.cdx.json` & `noctuai-v2.2.0-trivy-vex-summary.json` | Immutable OCI registry `@sha256:` manifest digests (all 16 images), air-gap `.tar.zst` tarball checksums, CycloneDX 1.5 SBOM, and Trivy 0.62.1 VEX summary (`16/16` containers at `0` total `CRITICAL` and `0` fixable `CRITICAL/HIGH` CVEs; `15/16` at `0 C / 0 H`) |

## License

Deployment manifests, scripts, and templates in this repository are licensed under the **Apache License 2.0** ([`LICENSE`](./LICENSE)). Noctuai runtime container images and encrypted AI model weights are licensed under the [Noctuai End User License Agreement (EULA)](https://noctuai.com/eula/).
