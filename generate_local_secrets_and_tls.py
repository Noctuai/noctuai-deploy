#!/usr/bin/env python3
"""Noctuai On-Premise Bootstrap — CSPRNG Secrets, Least-Privilege MQTT ACLs, `0400` Secret Files & Local X.509 CA/TLS Generator (`v2.2.0`).

Runs strictly locally during initial installation (`install-online.sh` or `load-airgap-images.sh`).
Makes zero network calls and generates:
1. Per-host CSPRNG database, JWT, operator, HA config-sync, and per-service MQTT credentials (`integrator`, `self_serve`,
   `bvms-bridge`, `genetec-bridge`, `modbus-bridge`, `ha-watcher`, `scada_ro`).
2. Optional `0400` file-backed secrets (`--secrets-dir ./secrets` + `--scrub-env-secrets`) for `docker-compose.secrets.yml`
   & `docker-compose.sso.secrets.yml` (`*_FILE` & Spring Boot `configtree:/run/secrets/`) so credentials never appear in `docker inspect`.
3. Least-privilege Mosquitto `acl` (`0` `#` root wildcards for bridges, self-serve API, HA watcher, or external SCADA).
4. Local Root CA (`./certs/ca.crt`) + least-privilege 397-day leaf keypairs (`gateway`, `mqtt`, `cluster`, `client`,
   `bvms-client`, `genetec-client`, `modbus-client`, `sso`).
"""
from __future__ import annotations

import argparse
import ipaddress
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
from typing import Dict

SECRET_ENV_TO_FILENAME: Dict[str, str] = {
    "POSTGRES_PASSWORD": "postgres_password",
    "FLYWAY_PASSWORD": "flyway_password",
    "APP_PASSWORD": "app_password",
    "JWT_SECRET": "jwt_secret",
    "ADMIN_PASSWORD": "admin_password",
    "SELF_SERVE_MQTT_PASSWORD": "self_serve_mqtt_password",
    "BVMS_MQTT_PASSWORD": "bvms_mqtt_password",
    "GENETEC_MQTT_PASSWORD": "genetec_mqtt_password",
    "MODBUS_MQTT_PASSWORD": "modbus_mqtt_password",
    "HA_MQTT_PASSWORD": "ha_mqtt_password",
    "MQTT_SCADA_RO_PASSWORD": "mqtt_scada_ro_password",
    "NCT_CONFIG_SYNC_API_KEY": "config_sync_api_key",
}

# Optional external integration secrets backed by 0400 files when --secrets-dir is active
# (populated from .env if set; otherwise provisioned safely so Compose bind-mounts never fail)
OPTIONAL_SECRET_ENV_TO_FILENAME: Dict[str, str] = {
    "MILESTONE_MIP_CLIENT_SECRET": "milestone_mip_client_secret",
    "MILESTONE_MIP_PASSWORD": "milestone_mip_password",
    "BVMS_PASSWORD": "bvms_password",
    "BVMS_SDK_BEARER_TOKEN": "bvms_sdk_bearer_token",
    "GENETEC_PASSWORD": "genetec_password",
    "OIDC_CLIENT_SECRET": "oidc_client_secret",
    "OAUTH2_COOKIE_SECRET": "oauth2_cookie_secret",
}

LEAST_PRIVILEGE_MOSQUITTO_ACL = """# Noctuai v2.2.0 Least-Privilege Mosquitto MQTT ACL
# Zero '#' root wildcards on bridges, self-serve control-plane, HA watcher, or external SCADA accounts.

user integrator
topic readwrite alarming/#
topic readwrite reporting/#
topic readwrite alarming.fire-smoke
topic readwrite alarming.fire-smoke-tunnel
topic readwrite alarming.flare-inspection
topic readwrite alarming.intruder-detection
topic readwrite alarming.ppe
topic readwrite alarming.fall-detection
topic readwrite reporting.fire-smoke
topic readwrite reporting.fire-smoke-tunnel
topic readwrite reporting.flare-inspection
topic readwrite reporting.intruder-detection
topic readwrite reporting.ppe
topic readwrite noctuai/v2/ha/#

user self_serve
topic read alarming/#
topic readwrite alarming.fire-smoke
topic readwrite alarming.fire-smoke-tunnel
topic readwrite alarming.flare-inspection
topic readwrite alarming.intruder-detection
topic readwrite alarming.ppe
topic readwrite alarming.fall-detection
topic write noctuai/v2/events/#
topic write noctuai/v2/notifications/#
topic write noctuai/v2/health/#
topic write noctuai/v2/flare/#

user bvms-bridge
topic read noctuai/v2/events/#
topic read noctuai/v2/health/#
topic read noctuai/v2/flare/#
topic read noctuai/v2/ha/lease/#
topic write noctuai/v2/ha/lease/bvms/#
topic write noctuai/v2/bridges/bvms/status

user genetec-bridge
topic read noctuai/v2/events/#
topic read noctuai/v2/health/#
topic read noctuai/v2/flare/#
topic read noctuai/v2/ha/lease/#
topic write noctuai/v2/ha/lease/genetec/#
topic write noctuai/v2/bridges/genetec/status

user modbus-bridge
topic read noctuai/v2/events/#
topic read noctuai/v2/health/#
topic read noctuai/v2/flare/#
topic read noctuai/v2/ha/lease/#
topic write noctuai/v2/ha/lease/modbus/#
topic write noctuai/v2/bridges/modbus/status

user ha-watcher
topic read noctuai/v2/events/#
topic read noctuai/v2/health/#
topic readwrite noctuai/v2/ha/lease/#
topic write noctuai/v2/ha/status/#

user scada_ro
topic read noctuai/v2/events/#
topic read noctuai/v2/notifications/#
topic read noctuai/v2/health/#
topic read noctuai/v2/flare/#
"""


def detect_default_lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        return None
    return None


def generate_secrets_in_env(
    env_path: Path,
    bind_ip: str | None = None,
    secrets_dir: Path | None = None,
    scrub_env_secrets: bool = False,
) -> Dict[str, str]:
    if not env_path.exists():
        raise FileNotFoundError(f"Missing environment file: {env_path}")

    lines = env_path.read_text(encoding="utf-8").splitlines()
    updated: list[str] = []
    resolved_secrets: Dict[str, str] = {}

    for line in lines:
        stripped = line.strip()
        if bind_ip and line.startswith("GATEWAY_BIND_IP="):
            updated.append(f"GATEWAY_BIND_IP={bind_ip}")
        elif bind_ip and line.startswith("MQTT_BIND_IP="):
            updated.append(f"MQTT_BIND_IP={bind_ip}")
        elif bind_ip and line.startswith("MODBUS_BIND_IP="):
            updated.append(f"MODBUS_BIND_IP={bind_ip}")
        elif bind_ip and line.startswith("GATEWAY_BIND_ADDRESS="):
            updated.append(f"GATEWAY_BIND_ADDRESS={bind_ip}")
        elif bind_ip and line.startswith("MQTT_BIND_ADDRESS="):
            updated.append(f"MQTT_BIND_ADDRESS={bind_ip}")
        elif "=REPLACE_WITH_64_HEX_CSPRNG_SECRET" in line or "=REPLACE_WITH_GENERATED_64_HEX_JWT_SECRET" in line:
            key = line.split("=", 1)[0].strip()
            val = secrets.token_hex(32)
            resolved_secrets[key] = val
            updated.append(f"{key}=" if (secrets_dir is not None and scrub_env_secrets and key in SECRET_ENV_TO_FILENAME) else f"{key}={val}")
        elif (
            "=REPLACE_WITH_CSPRNG_SECRET" in line
            or "=REPLACE_WITH_ADMIN_PASSWORD" in line
            or "=REPLACE_WITH_GENERATED_" in line
        ):
            key = line.split("=", 1)[0].strip()
            val = secrets.token_urlsafe(24)
            resolved_secrets[key] = val
            updated.append(f"{key}=" if (secrets_dir is not None and scrub_env_secrets and key in SECRET_ENV_TO_FILENAME) else f"{key}={val}")
        else:
            if stripped and not stripped.startswith("#") and "=" in stripped:
                k, v = stripped.split("=", 1)
                k = k.strip()
                if (k in SECRET_ENV_TO_FILENAME or k in OPTIONAL_SECRET_ENV_TO_FILENAME) and v:
                    resolved_secrets[k] = v
                    if secrets_dir is not None and scrub_env_secrets:
                        updated.append(f"{k}=")
                        continue
            updated.append(line)

    # Ensure all least-privilege MQTT account secrets exist even when upgrading an older .env.template
    existing_keys = {
        ln.split("=", 1)[0].strip()
        for ln in updated
        if ln.strip() and not ln.lstrip().startswith("#") and "=" in ln
    }
    for req_key, fname in SECRET_ENV_TO_FILENAME.items():
        if req_key == "FLYWAY_PASSWORD" and "FLYWAY_PASSWORD" not in existing_keys:
            resolved_secrets.setdefault("FLYWAY_PASSWORD", resolved_secrets.get("APP_PASSWORD") or secrets.token_urlsafe(24))
            continue
        if req_key not in resolved_secrets:
            val = secrets.token_hex(32) if req_key == "JWT_SECRET" else secrets.token_urlsafe(24)
            resolved_secrets[req_key] = val
            if req_key not in existing_keys:
                updated.append(f"{req_key}=" if (secrets_dir is not None and scrub_env_secrets) else f"{req_key}={val}")

    if secrets_dir is not None:
        secrets_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(secrets_dir, 0o700)
        for env_key, fname in SECRET_ENV_TO_FILENAME.items():
            sec_file = secrets_dir / fname
            if not sec_file.exists():
                sec_val = resolved_secrets.get(env_key) or (
                    secrets.token_hex(32) if env_key == "JWT_SECRET" else secrets.token_urlsafe(24)
                )
                sec_file.write_text(sec_val + "\n", encoding="utf-8")
                os.chmod(sec_file, 0o400)
        for env_key, fname in OPTIONAL_SECRET_ENV_TO_FILENAME.items():
            sec_file = secrets_dir / fname
            if not sec_file.exists():
                sec_val = resolved_secrets.get(env_key, "")
                if not sec_val and env_key == "OAUTH2_COOKIE_SECRET":
                    # 32-byte ASCII hex secret accepted natively by oauth2-proxy --cookie-secret-file
                    sec_val = secrets.token_hex(16)
                sec_file.write_text((sec_val + "\n") if sec_val else "", encoding="utf-8")
                os.chmod(sec_file, 0o400)

    env_path.write_text("\n".join(updated) + "\n", encoding="utf-8")
    os.chmod(env_path, 0o600)
    return resolved_secrets


def sign_leaf_cert(
    certs_dir: Path,
    name: str,
    cn: str,
    ca_crt: Path,
    ca_key: Path,
    eku: str,
    san_csv: str | None,
    mode: int,
    force_renew: bool = False,
) -> None:
    key_path = certs_dir / f"{name}.key"
    csr_path = certs_dir / f"{name}.csr"
    crt_path = certs_dir / f"{name}.crt"
    ext_path = certs_dir / f"{name}.ext"
    if crt_path.exists() and key_path.exists() and not force_renew:
        return

    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:3072", "-nodes",
            "-keyout", str(key_path), "-out", str(csr_path),
            "-subj", f"/CN={cn}/O=Noctuai On-Premise",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    ext_lines = [
        "basicConstraints=CA:FALSE",
        "keyUsage=digitalSignature,keyEncipherment",
        f"extendedKeyUsage={eku}",
    ]
    if san_csv:
        ext_lines.append(f"subjectAltName={san_csv}")
    ext_path.write_text("\n".join(ext_lines) + "\n", encoding="utf-8")

    # 397-day leaf lifetime satisfies modern Chromium/Safari <= 398-day TLS leaf enforcement
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(csr_path),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(crt_path), "-days", "397", "-sha256", "-extfile", str(ext_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    csr_path.unlink(missing_ok=True)
    ext_path.unlink(missing_ok=True)
    os.chmod(key_path, mode)
    os.chmod(crt_path, 0o644)


def generate_local_tls(
    certs_dir: Path,
    extra_san: str | None = None,
    ca_key_dir: Path | None = None,
    shared_ca_dir: Path | None = None,
    renew_leaves: bool = False,
) -> None:
    certs_dir.mkdir(parents=True, exist_ok=True)
    if shared_ca_dir is not None:
        src_ca_crt = shared_ca_dir / "ca.crt"
        src_ca_key = shared_ca_dir / "ca.key"
        if not (src_ca_crt.is_file() and src_ca_key.is_file()):
            raise FileNotFoundError(
                f"--ca-dir must contain both ca.crt and ca.key for shared-CA enrollment or offline-CA leaf renewal: {shared_ca_dir}"
            )
        ca_crt = certs_dir / "ca.crt"
        if renew_leaves and ca_crt.exists() and ca_crt.read_bytes() != src_ca_crt.read_bytes():
            raise RuntimeError(
                f"Refusing --renew-leaf-certs: {src_ca_crt} does not match existing {ca_crt}. "
                "Supply the exact Root CA pair that signed the deployed trust store."
            )
        if not (ca_crt.exists() and ca_crt.samefile(src_ca_crt)):
            shutil.copy2(src_ca_crt, ca_crt)
            os.chmod(ca_crt, 0o644)
        ca_key = src_ca_key
    else:
        private_ca_dir = ca_key_dir if ca_key_dir is not None else certs_dir.parent / ".ca-private"
        private_ca_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(private_ca_dir, 0o700)
        ca_key = private_ca_dir / "ca.key"
        ca_crt = certs_dir / "ca.crt"

    if not shutil.which("openssl"):
        raise RuntimeError("openssl binary is required on the host to generate local TLS certs.")

    leaf_names = (
        "gateway",
        "mqtt",
        "cluster",
        "client",
        "bvms-client",
        "genetec-client",
        "modbus-client",
        "sso",
    )
    needs_signing = renew_leaves or any(
        not ((certs_dir / f"{name}.crt").exists() and (certs_dir / f"{name}.key").exists())
        for name in leaf_names
    )

    if ca_crt.exists() and not ca_key.exists():
        if not needs_signing:
            return
        raise RuntimeError(
            f"Existing Root CA certificate found at {ca_crt}, but private key {ca_key} is missing "
            "(likely moved offline per the post-install security notice). Refusing to overwrite ca.crt "
            "because regenerating the Root CA would break existing VMS/SCADA/HA trust stores. "
            f"Temporarily mount your offline CA key and pass --ca-dir <MOUNTED_CA_DIR> (or restore ca.key into {ca_key.parent}), "
            f"or install corporate PKI leaf certificates directly into {certs_dir}."
        )
    if ca_key.exists() and not ca_crt.exists():
        raise RuntimeError(
            f"Existing Root CA private key found at {ca_key}, but certificate {ca_crt} is missing. "
            "Refusing to overwrite ca.key silently; restore matching ca.crt or remove both files explicitly before bootstrapping a new CA."
        )

    if not ca_crt.exists() and not ca_key.exists():
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:4096", "-sha256", "-days", "3650",
                "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt),
                "-subj", "/CN=Noctuai-Local-OT-CA/O=Noctuai On-Premise",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.chmod(ca_key, 0o600)
        os.chmod(ca_crt, 0o644)
        print(
            f"[SECURITY NOTICE] Generated local Root CA key at {ca_key}. "
            "After enrolling any HA peer node (--ca-dir) and verifying TLS leaf certs, "
            "move ca.key to offline encrypted storage (or supply corporate PKI via --ca-dir) "
            "before trusting ca.crt in operator Windows Root stores. "
            "Future --renew-leaf-certs runs will fail closed while ca.key is offline until mounted via --ca-dir."
        )

    hostname = socket.gethostname() or "noctuai-appliance"
    san_entries = [
        "DNS:localhost",
        f"DNS:{hostname}",
        "DNS:nct-mosquitto",
        "DNS:mosquitto",
        "DNS:nct-gateway",
        "DNS:nct-api-gateway",
        "DNS:nct-backend",
        "DNS:oauth2-proxy",
        "IP:127.0.0.1",
    ]
    detected_ip = detect_default_lan_ip()
    if detected_ip:
        san_entries.append(f"IP:{detected_ip}")

    if extra_san:
        for item in extra_san.split(","):
            clean = item.strip()
            if not clean:
                continue
            try:
                ipaddress.ip_address(clean)
                tok = f"IP:{clean}"
            except ValueError:
                tok = f"DNS:{clean}"
            if tok not in san_entries:
                san_entries.append(tok)

    san_csv = ",".join(san_entries)
    sign_leaf_cert(certs_dir, "gateway", hostname, ca_crt, ca_key, "serverAuth", san_csv, 0o600, force_renew=renew_leaves)
    sign_leaf_cert(certs_dir, "mqtt", f"{hostname}-mqtt", ca_crt, ca_key, "serverAuth,clientAuth", san_csv, 0o600, force_renew=renew_leaves)
    sign_leaf_cert(certs_dir, "cluster", f"{hostname}-cluster-bus", ca_crt, ca_key, "serverAuth,clientAuth", san_csv, 0o600, force_renew=renew_leaves)
    sign_leaf_cert(certs_dir, "client", "noctuai-core-client", ca_crt, ca_key, "clientAuth", None, 0o600, force_renew=renew_leaves)
    sign_leaf_cert(certs_dir, "bvms-client", "noctuai-bvms-bridge", ca_crt, ca_key, "clientAuth", None, 0o600, force_renew=renew_leaves)
    sign_leaf_cert(certs_dir, "genetec-client", "noctuai-genetec-bridge", ca_crt, ca_key, "clientAuth", None, 0o600, force_renew=renew_leaves)
    sign_leaf_cert(certs_dir, "modbus-client", "noctuai-modbus-bridge", ca_crt, ca_key, "clientAuth", None, 0o600, force_renew=renew_leaves)
    sign_leaf_cert(certs_dir, "sso", f"{hostname}-sso", ca_crt, ca_key, "serverAuth", san_csv, 0o600, force_renew=renew_leaves)
    # Note: `gateway.crt` / `gateway.key` (0600 101:101) are authoritative; no duplicate root-owned `tls.key` copy is created.


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate local CSPRNG secrets, 0400 secret files, least-privilege MQTT ACLs, and TLS certs for Noctuai.")
    parser.add_argument("--env-file", type=Path, default=Path("./.env"))
    parser.add_argument("--certs-dir", type=Path, default=Path("./certs"))
    parser.add_argument("--ca-key-dir", type=Path, default=Path("./.ca-private"))
    parser.add_argument(
        "--ca-dir",
        type=Path,
        default=None,
        help="Optional shared Root CA directory (containing ca.crt & ca.key) for Active-Active HA secondary node enrollment.",
    )
    parser.add_argument("--san", type=str, default=None, help="Optional comma-separated host LAN IPs or DNS FQDNs.")
    parser.add_argument("--bind-ip", type=str, default=None, help="Optional NIC 2 management IP for GATEWAY_BIND_IP and MQTT_BIND_IP.")
    parser.add_argument(
        "--secrets-dir",
        type=Path,
        default=None,
        help="Optional directory for 0400 file-backed secrets (used with -f docker-compose.secrets.yml / systemd LoadCredential).",
    )
    parser.add_argument(
        "--scrub-env-secrets",
        action="store_true",
        help="When --secrets-dir is active, blank out plaintext password values in .env so docker inspect carries zero secrets.",
    )
    parser.add_argument(
        "--renew-leaf-certs",
        action="store_true",
        help="Rotate 397-day leaf TLS certificates (gateway, mqtt, cluster, client, sso) against existing ca.crt without modifying .env secrets.",
    )
    args = parser.parse_args()

    combined_san = ",".join(x for x in [args.san, args.bind_ip] if x) or None
    if not args.renew_leaf_certs:
        generate_secrets_in_env(
            args.env_file,
            bind_ip=args.bind_ip,
            secrets_dir=args.secrets_dir,
            scrub_env_secrets=args.scrub_env_secrets,
        )
    generate_local_tls(
        args.certs_dir,
        extra_san=combined_san,
        ca_key_dir=args.ca_key_dir,
        shared_ca_dir=args.ca_dir,
        renew_leaves=args.renew_leaf_certs,
    )

    mosq_dir = args.env_file.resolve().parent / "mosquitto" / "config"
    mosq_dir.mkdir(parents=True, exist_ok=True)
    mosq_conf = mosq_dir / "mosquitto.conf"
    if not mosq_conf.exists():
        mosq_conf.write_text(
            "listener 8883\n"
            "cafile /mosquitto/certs/ca.crt\n"
            "certfile /mosquitto/certs/mqtt.crt\n"
            "keyfile /mosquitto/certs/mqtt.key\n"
            "tls_version tlsv1.2\n"
            "ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256\n"
            "require_certificate true\n"
            "use_identity_as_username false\n"
            "allow_anonymous false\n"
            "password_file /mosquitto/config/passwd\n"
            "acl_file /mosquitto/config/acl\n",
            encoding="utf-8",
        )
        os.chmod(mosq_conf, 0o640)
    mosq_acl = mosq_dir / "acl"
    if not mosq_acl.exists():
        mosq_acl.write_text(LEAST_PRIVILEGE_MOSQUITTO_ACL, encoding="utf-8")
        os.chmod(mosq_acl, 0o640)
    mosq_passwd = mosq_dir / "passwd"
    if not mosq_passwd.exists():
        mosq_passwd.touch()
        os.chmod(mosq_passwd, 0o640)


if __name__ == "__main__":
    main()
