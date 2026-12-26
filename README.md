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
sha256sum -c DOWNLOADS.sha256 --ignore-missing
```

---

## 2. Repository Contents

| File | Description |
| :--- | :--- |
| `docker-compose.yml` | Hardened 10-service non-root stack (`read_only: true`, `cap_drop: ALL`, `no-new-privileges`, zero `docker.sock`, HTTPS `:8443` & least-privilege MQTT mTLS `:8883` with per-service ACLs, `MILESTONE_MIP_GRANT_TYPE`/`USERNAME`/`PASSWORD` + `MILESTONE_TLS_CA_CERT`, `NCT_PARTNER_CONTACT_LABEL`, `--profile prompt-ai` with `HF_HUB_OFFLINE=1`/`TRANSFORMERS_OFFLINE=1` & `NVIDIA_VLM_GPU_ID`, `--profile multi-gpu` / `gpu3` / `gpu4`) |
| `docker-compose.bridges.yml` | Vendor-maintained OT bridge containers for **Bosch BVMS** (`OPC UA :4840` client-only with `BVMS_OPCUA_NODEID_TEMPLATE` / Partner-Desk SDK `:5322` with `BVMS_SDK_BEARER_TOKEN`), **Genetec WebSDK**, and **Modbus TCP** (`--profile modbus` `client_coils` with `0` host ports; opt-in `--profile modbus-server` `tcp_server` on `:1502/:502`) |
| `bridges-mapping.yaml` | Declarative FAT/SAT I/O matrix mapping camera UUIDs & longitudinal tunnel near/far sub-zones (including two-tier `requireCrossValidation: true` Confirmed-Pair Priority-1 escalation alongside single-cam OR Pre-Alarms) to BVMS Virtual Inputs (`11..511`, `VI 512` fault) and PLC Modbus Coils (`00011..00522`, 512 zones) |
| `docker-compose.shadow.yml` | Zero-impact **30-Day Visual Web UI Shadow-Mode** (`0` VMS/SCADA/Modbus/messenger writes, including explicit bridge-muting overrides across `nct-bvms-bridge`, `nct-genetec-bridge`, `nct-modbus-bridge`, and `nct-modbus-server`, + live `:8443` bbox UI + 1-click SAT Summary PDF export) |
| `docker-compose.ha.yml` | Dual-Hot `Active-Active` HA cluster deduplication overlay (`10 s` MQTT Leader Lease + `:50051` mTLS cross-node bus with optional dedicated `CLUSTER_BIND_IP` VLAN segregation + full standalone/layered `BVMS_*`/`GENETEC_*`/`MODBUS_*` bridge `.env` parity + `ha-watcher` peer auth across all HA bridges and multi-GPU workers) |
| `docker-compose.sso.yml` | Enterprise `OIDC / Entra ID / Keycloak` SSO & MFA ingress override (`oauth2-proxy` preserving Dual-NIC bind isolation) |
| `docker-compose.secrets.yml` | Default-enabled Docker/Swarm file-backed secrets overlay (`0400`/`0440` `*_FILE` & Spring Boot `configtree:/run/secrets/`; `postgres_password` isolated to `postgres`, full `JDBC_PASSWORD`/`DB_PASSWORD` parity, plus `milestone_mip_client_secret`, `milestone_mip_password`, `bvms_sdk_bearer_token`, `config_sync_api_key`, and `ha_mqtt_password`; zero plaintext credentials in `docker inspect`) |
| `docker-compose.sso.secrets.yml` | Optional companion file-backed secrets overlay for `docker-compose.sso.yml` (`0400` UID `65532:65532` `oidc_client_secret` & `oauth2_cookie_secret` without `profiles:` blackhole in any `-f` order) |
| `docker-compose.multicast.yml` | Optional `macvlan` NIC 1 UDP Multicast camera-VLAN overlay for high-density RTSP multicast feeds (with L2 vs. L3 routed Camera VLAN / IGMP-Querier / PIM-SM guidance and `macvlan` `DOCKER-USER` bypass -> switch-port ACL warning) |
| `install-online.sh` / `load-airgap-images.sh` / `initdb.sh` | Root-once host UID/GID alignment (`10001/101/1883/999/1000/65532`), RHEL / Rocky Linux 9 SELinux `Enforcing` auto-detection (`chcon -Rt container_file_t` across host bind mounts), non-root `--dry-run` Change Advisory Board (CAB) preview (`0` files modified), least-privilege PostgreSQL DDL/DML role separation (`flyway_user` DB owner vs. DML-only `app_user`), CSPRNG secret & fail-closed per-service `0600` 397-day RSA-3072 SAN TLS + distinct per-bridge mTLS client cert generation (`bvms-client`, `genetec-client`, `modbus-client`), `--ca-dir` HA enrollment / offline-CA leaf renewal, `--ha` + `--node-id` / `--role` / `--peer-ip` / `--ha-secret-file` two-node bootstrap, `--partner-managed` & `--partner-contact` white-label flags, idempotent default-enabled `0400` file-backed secrets (`--no-secrets-files` to opt out) with automatic `COMPOSE_FILE` & `COMPOSE_PROFILES` persistence in `.env`, dynamic `--print-firewall-rules` (`NOCTUAI_EGRESS` inserted at `DOCKER-USER 1` before `RETURN`, `NCT_INTERNAL_SUBNET`, inbound NIC-1 drop, RTSP `:554`/RTSPS `:322`, optional NIC-2 `:443`, persistence & `macvlan` note), `--bridges[=bvms,genetec,modbus,modbus-server]`, `--sso`, `--tunnel` (`3.2 FPS`), explicit opt-in Stage-3 (`--stage3 off|on|auto`, default `off` for `0 C / 0 H` across all `15/15` active containers), and pre-`docker load` `images.sha256` verification |
| `images.sha256`, `images.sha256.sig`, `sbom-sample.cdx.json`, `noctuai-v2.2.0-trivy-vex-summary.json` & `noctuai-v2.2.0-openvex.json` | Immutable OCI registry `@sha256:` manifest digests (all 16 images) + detached Ed25519 signature (`k2026-prod-01`), air-gap `.tar.zst` tarball checksums, CycloneDX 1.5 SBOM, Trivy 0.62.1 VEX summary (`16/16` containers at `0` total `CRITICAL` and `0` fixable `CRITICAL/HIGH` CVEs; `15/15` default 2-stage images on Alpine / Ubuntu 24.04 at `0 C / 0 H`), and machine-readable OpenVEX `v0.2.0` (`trivy image --severity CRITICAL,HIGH --vex noctuai-v2.2.0-openvex.json --exit-code 1` exits `0`) |

## License

Deployment manifests, scripts, and templates in this repository are licensed under the **Apache License 2.0** ([`LICENSE`](./LICENSE)). Noctuai runtime container images and encrypted AI model weights are licensed under the [Noctuai End User License Agreement (EULA)](https://noctuai.com/eula/).
