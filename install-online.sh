#!/usr/bin/env bash
# Noctuai On-Premise Stack — Self-Serve Bootstrap (v2.2.0)
# Generates local secrets (`POSTGRES_PASSWORD`, `APP_PASSWORD`, `MQTT_SCADA_RO_PASSWORD`, `JWT_SECRET`)
# Must run with root privileges (`sudo ./install-online.sh`) so Linux host mounts receive
# exact non-root container UIDs/GIDs (10001 engine/API, 101 nginx, 1883 mosquitto, 999 postgres, 1000 kafka, 65532 oauth2-proxy).
set -euo pipefail
umask 027

print_firewall_rules() {
  local _fw_subnet="$(grep -m1 '^NCT_INTERNAL_SUBNET=' ./.env 2>/dev/null | cut -d= -f2- | tr -d '[:space:]' || true)"
  _fw_subnet="${_fw_subnet:-172.29.40.0/24}"
  cat <<FWEOF
# Noctuai Dual-NIC OT Egress Lockdown (DOCKER-USER -> NOCTUAI_EGRESS chain BEFORE Docker's trailing RETURN)
# Active internal bridge subnet (from ./.env NCT_INTERNAL_SUBNET): ${_fw_subnet}
# Replace <NIC1_CAM>, <NIC2_OT>, and <PLC_MASTER_IP> with your host interfaces/IPs:
iptables -N NOCTUAI_EGRESS 2>/dev/null || true
iptables -F NOCTUAI_EGRESS
iptables -C DOCKER-USER -j NOCTUAI_EGRESS 2>/dev/null || iptables -I DOCKER-USER 1 -j NOCTUAI_EGRESS
iptables -A NOCTUAI_EGRESS -i <NIC1_CAM> -m conntrack --ctstate NEW -j DROP
# If using --bridges=modbus-server (:1502/:502), restrict inbound PLC Master source IP on NIC 2:
iptables -A NOCTUAI_EGRESS -i <NIC2_OT> -p tcp -m multiport --dports 1502,502 ! -s <PLC_MASTER_IP> -j DROP
iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC1_CAM> -p tcp -m multiport --dports 554,322 -j ACCEPT
iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC1_CAM> -d 224.0.0.0/4 -p udp -j ACCEPT
# Optional NIC 1: uncomment if polling ONVIF PTZ MoveStatus over HTTP/HTTPS (:80/:443) on tunnel/yard PTZ cameras:
# iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC1_CAM> -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC2_OT> -p tcp -m multiport --dports 4840,4590,5322,8883,9090,50051 -j ACCEPT
iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC2_OT> -p tcp --dport 502 -j ACCEPT
# Optional NIC 2: uncomment if using Milestone MIP REST API or OIDC/SSO IdP over HTTPS :443:
# iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC2_OT> -p tcp --dport 443 -j ACCEPT
# Optional NIC 2: uncomment if using Active-Active HA config sync (gitops_json_pull to peer :8443):
# iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC2_OT> -d <HA_PEER_IP> -p tcp --dport 8443 -j ACCEPT
# Optional NIC 2: uncomment if using offline LAN SMTP notifications (:25/:465/:587):
# iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC2_OT> -d <LAN_SMTP_IP> -p tcp -m multiport --dports 25,465,587 -j ACCEPT
# Optional NIC 2: uncomment if resolving internal OT FQDNs (e.g. node-b.ot.local / OIDC IdP) via internal DNS :53:
# iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC2_OT> -d <OT_DNS_IP> -p udp --dport 53 -j ACCEPT
# iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -o <NIC2_OT> -d <OT_DNS_IP> -p tcp --dport 53 -j ACCEPT
iptables -A NOCTUAI_EGRESS -s ${_fw_subnet} -j DROP
iptables -A NOCTUAI_EGRESS -j RETURN
# IPv6 parity (block unexpected IPv6 container egress/ingress if IPv6 is enabled on host interfaces):
ip6tables -N NOCTUAI_EGRESS6 2>/dev/null || true
ip6tables -F NOCTUAI_EGRESS6
ip6tables -C DOCKER-USER -j NOCTUAI_EGRESS6 2>/dev/null || ip6tables -I DOCKER-USER 1 -j NOCTUAI_EGRESS6
ip6tables -A NOCTUAI_EGRESS6 -i <NIC1_CAM> -m conntrack --ctstate NEW -j DROP
ip6tables -A NOCTUAI_EGRESS6 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip6tables -A NOCTUAI_EGRESS6 -i br-+ -j DROP
ip6tables -A NOCTUAI_EGRESS6 -i docker0 -j DROP
ip6tables -A NOCTUAI_EGRESS6 -j RETURN
# Verify NOCTUAI_EGRESS sits at line 1 BEFORE Docker's trailing RETURN (IPv4 & IPv6):
# iptables -L DOCKER-USER -v -n --line-numbers && iptables -L NOCTUAI_EGRESS -v -n --line-numbers && ip6tables -L NOCTUAI_EGRESS6 -v -n --line-numbers
# Persist rules across reboots via iptables-persistent / netfilter-persistent (Debian/Ubuntu) or nftables.service (RHEL; inet filter).
# Note: --multicast (macvlan on NIC 1) bypasses host DOCKER-USER; enforce equivalent L2/L3 switch-port ACLs on NIC 1.
FWEOF
}

if [[ "${1:-}" == "--print-firewall-rules" ]]; then
  print_firewall_rules
  exit 0
fi

validate_ipv4() {
  local ip="$1" oct
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  IFS='.' read -r -a _octs <<< "$ip"
  for oct in "${_octs[@]}"; do
    (( 10#$oct >= 0 && 10#$oct <= 255 )) || return 1
  done
  return 0
}

LICENSE_SRC=""
LICENSE_STDIN="false"
HOST_SAN="${NCT_HOST_SAN:-}"
BIND_IP=""
BRIDGE_PROFILES=""
SHARED_CA_DIR=""
STAGE3_MODE_CLI=""
HA_NODE_ID=""
HA_ROLE=""
HA_PEER_IP=""
HA_SECRET_FILE=""
PARTNER_MANAGED="false"
PARTNER_CONTACT=""
PRINT_FIREWALL_RULES="false"
DRY_RUN="false"
ALLOW_UNPINNED="false"
ALLOW_UNSIGNED="false"
USE_SECRETS_FILES="true"
ENABLE_MULTICAST="false"
ENABLE_HA="false"
ENABLE_SSO="false"
ENABLE_TUNNEL="false"
ENABLE_SHADOW="false"
READONLY_LICENSE="false"
GPU_SHARD_COUNT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --license-file)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--license-file requires a path argument" >&2; exit 2; }
      LICENSE_SRC="$2"
      shift 2
      ;;
    --license-stdin)
      LICENSE_STDIN="true"
      shift 1
      ;;
    --san)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--san requires a hostname or IP argument" >&2; exit 2; }
      HOST_SAN="$2"
      shift 2
      ;;
    --bind-ip)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--bind-ip requires an IPv4 address argument" >&2; exit 2; }
      validate_ipv4 "$2" || { echo "Invalid IPv4 address for --bind-ip: $2" >&2; exit 2; }
      BIND_IP="$2"
      shift 2
      ;;
    --ca-dir)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--ca-dir requires a shared Root CA directory containing ca.crt & ca.key" >&2; exit 2; }
      SHARED_CA_DIR="$2"
      shift 2
      ;;
    --node-id)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--node-id requires a node identifier (e.g. node-b)" >&2; exit 2; }
      HA_NODE_ID="$2"
      shift 2
      ;;
    --role)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--role requires primary or secondary" >&2; exit 2; }
      case "$2" in primary|secondary) HA_ROLE="$2" ;; *) echo "Unsupported --role value: $2 (valid: primary, secondary)" >&2; exit 2 ;; esac
      shift 2
      ;;
    --peer-ip)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--peer-ip requires peer NIC-2 IPv4 or hostname" >&2; exit 2; }
      HA_PEER_IP="$2"
      shift 2
      ;;
    --ha-secret-file)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--ha-secret-file requires a path to the shared ha_mqtt_password file" >&2; exit 2; }
      HA_SECRET_FILE="$2"
      shift 2
      ;;
    --partner-managed)
      PARTNER_MANAGED="true"
      shift 1
      ;;
    --partner-contact=*)
      PARTNER_MANAGED="true"
      PARTNER_CONTACT="${1#--partner-contact=}"
      shift 1
      ;;
    --partner-contact)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--partner-contact requires a partner L1 support label" >&2; exit 2; }
      PARTNER_MANAGED="true"
      PARTNER_CONTACT="$2"
      shift 2
      ;;
    --print-firewall-rules)
      PRINT_FIREWALL_RULES="true"
      shift 1
      ;;
    --dry-run)
      DRY_RUN="true"
      shift 1
      ;;
    --stage3=*)
      STAGE3_MODE_CLI="${1#--stage3=}"
      case "$STAGE3_MODE_CLI" in
        auto|on|off) ;;
        *) echo "Unsupported --stage3 value: $STAGE3_MODE_CLI (valid: auto, on, off)" >&2; exit 2 ;;
      esac
      shift 1
      ;;
    --stage3)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--stage3 requires a value: auto, on, or off" >&2; exit 2; }
      STAGE3_MODE_CLI="$2"
      case "$STAGE3_MODE_CLI" in
        auto|on|off) ;;
        *) echo "Unsupported --stage3 value: $STAGE3_MODE_CLI (valid: auto, on, off)" >&2; exit 2 ;;
      esac
      shift 2
      ;;
    --bridges=*)
      BRIDGE_PROFILES="${1#--bridges=}"
      [[ -n "$BRIDGE_PROFILES" ]] || { echo "--bridges= requires comma-separated profiles (bvms,genetec,modbus,modbus-server,all-bridges)" >&2; exit 2; }
      shift 1
      ;;
    --bridges)
      if [[ $# -ge 2 && "${2:-}" != --* ]]; then
        BRIDGE_PROFILES="$2"
        shift 2
      else
        BRIDGE_PROFILES="all-bridges"
        shift 1
      fi
      ;;
    --allow-unpinned)
      ALLOW_UNPINNED="true"
      shift 1
      ;;
    --allow-unsigned)
      ALLOW_UNSIGNED="true"
      shift 1
      ;;
    --secrets-files)
      USE_SECRETS_FILES="true"
      shift 1
      ;;
    --no-secrets-files)
      USE_SECRETS_FILES="false"
      shift 1
      ;;
    --multicast)
      ENABLE_MULTICAST="true"
      shift 1
      ;;
    --ha)
      ENABLE_HA="true"
      shift 1
      ;;
    --sso)
      ENABLE_SSO="true"
      shift 1
      ;;
    --tunnel)
      ENABLE_TUNNEL="true"
      shift 1
      ;;
    --shadow)
      ENABLE_SHADOW="true"
      shift 1
      ;;
    --readonly-license|--read-only-license)
      READONLY_LICENSE="true"
      shift 1
      ;;
    --multi-gpu)
      GPU_SHARD_COUNT="2"
      shift 1
      ;;
    --gpus=*)
      GPU_SHARD_COUNT="${1#--gpus=}"
      case "$GPU_SHARD_COUNT" in 1|2|3|4) ;; *) echo "Unsupported --gpus value: $GPU_SHARD_COUNT (valid: 1, 2, 3, 4)" >&2; exit 2 ;; esac
      shift 1
      ;;
    --gpus)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--gpus requires a value: 1, 2, 3, or 4" >&2; exit 2; }
      GPU_SHARD_COUNT="$2"
      case "$GPU_SHARD_COUNT" in 1|2|3|4) ;; *) echo "Unsupported --gpus value: $GPU_SHARD_COUNT (valid: 1, 2, 3, 4)" >&2; exit 2 ;; esac
      shift 2
      ;;
    *)
      echo "Unknown option: $1 (supported: --license-file, --license-stdin, --san, --bind-ip, --ca-dir, --stage3 off|on|auto, --gpus 1|2|3|4, --multi-gpu, --shadow, --readonly-license, --bridges[=bvms,modbus,modbus-server,genetec], --ha, --node-id, --role, --peer-ip, --ha-secret-file, --partner-managed, --partner-contact, --print-firewall-rules, --dry-run, --sso, --tunnel, --secrets-files, --no-secrets-files, --multicast, --allow-unpinned, --allow-unsigned)" >&2
      exit 2
      ;;
  esac
done

if [[ "$PRINT_FIREWALL_RULES" == "true" ]]; then
  print_firewall_rules
  exit 0
fi

if [[ "$DRY_RUN" == "true" ]]; then
  _SELINUX_STATE="$(getenforce 2>/dev/null || echo 'Disabled/NotPresent')"
  cat <<DRYEOF
# Noctuai On-Premise Installer — Change Advisory Board (CAB) Dry-Run Plan (0 files modified)
Mode:             Online OCI Pull (registry.noctuai.com @sha256-pinned)
Bind IP (NIC 2):  ${BIND_IP:-127.0.0.1 (default loopback)}
Stage-3 Mode:     ${STAGE3_MODE_CLI:-off (default 2-stage 0 C / 0 H)}
Tunnel Profile:   ${ENABLE_TUNNEL} | GPU Shards: ${GPU_SHARD_COUNT:-1} | Shadow Mode: ${ENABLE_SHADOW} | Read-Only License: ${READONLY_LICENSE}
Active-Active HA: ${ENABLE_HA} (${HA_ROLE:-standalone} ${HA_NODE_ID:-node-a})
OIDC SSO (:443):  ${ENABLE_SSO} | File-Backed 0400 Secrets: ${USE_SECRETS_FILES} | Multicast NIC 1: ${ENABLE_MULTICAST}
Partner Managed:  ${PARTNER_MANAGED} ${PARTNER_CONTACT:+(${PARTNER_CONTACT})}
Bridges Enabled:  ${BRIDGE_PROFILES:-none}
Host SELinux:     ${_SELINUX_STATE} (auto-applies chcon -Rt container_file_t when Enforcing)
Planned Mounts:   ./self-serve ./models ./vpa-data (10001:10001), ./certs (101/1883/10001/65532 0600),
                  ./nct-pgdata (999:999), ./kafka_data (1000:1000), ./mosquitto (1883:1883), ./.ca-private (0700)
DRYEOF
  exit 0
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Run with root privileges (e.g. sudo ./install-online.sh) so host mounts receive non-root container UIDs (10001/101/1883/999/1000/65532)." >&2
  exit 1
fi

for req in docker python3 openssl; do
  command -v "$req" >/dev/null 2>&1 || { echo "Missing required host tool: $req" >&2; exit 1; }
done

if [[ "$LICENSE_STDIN" == "true" ]]; then
  mkdir -p ./self-serve
  cat > ./self-serve/license.key
fi

COMPOSE_BRIDGE_ARGS=(-f docker-compose.yml)
if [[ -n "$BRIDGE_PROFILES" ]]; then
  COMPOSE_BRIDGE_ARGS+=(-f docker-compose.bridges.yml)
  IFS=',' read -r -a _PROFS <<< "$BRIDGE_PROFILES"
  for _p in "${_PROFS[@]}"; do
    case "$_p" in
      bvms|genetec|modbus|modbus-server|all-bridges) COMPOSE_BRIDGE_ARGS+=(--profile "$_p") ;;
      *) echo "Unsupported bridge profile: $_p (valid: bvms, genetec, modbus, modbus-server, all-bridges)" >&2; exit 2 ;;
    esac
  done
fi
[[ "$ENABLE_HA" == "true" && -f ./docker-compose.ha.yml ]] && COMPOSE_BRIDGE_ARGS+=(-f docker-compose.ha.yml)
[[ "$ENABLE_SSO" == "true" && -f ./docker-compose.sso.yml ]] && COMPOSE_BRIDGE_ARGS+=(-f docker-compose.sso.yml)
[[ "$USE_SECRETS_FILES" == "true" && -f ./docker-compose.secrets.yml ]] && COMPOSE_BRIDGE_ARGS+=(-f docker-compose.secrets.yml)
[[ "$ENABLE_SSO" == "true" && "$USE_SECRETS_FILES" == "true" && -f ./docker-compose.sso.secrets.yml ]] && COMPOSE_BRIDGE_ARGS+=(-f docker-compose.sso.secrets.yml)
[[ "$ENABLE_MULTICAST" == "true" && -f ./docker-compose.multicast.yml ]] && COMPOSE_BRIDGE_ARGS+=(-f docker-compose.multicast.yml)
[[ "$ENABLE_SHADOW" == "true" && -f ./docker-compose.shadow.yml ]] && COMPOSE_BRIDGE_ARGS+=(-f docker-compose.shadow.yml)
if [[ -n "$GPU_SHARD_COUNT" && "$GPU_SHARD_COUNT" != "1" ]]; then
  COMPOSE_BRIDGE_ARGS+=(--profile multi-gpu)
  [[ "$GPU_SHARD_COUNT" == "3" ]] && COMPOSE_BRIDGE_ARGS+=(--profile gpu3)
  [[ "$GPU_SHARD_COUNT" == "4" ]] && COMPOSE_BRIDGE_ARGS+=(--profile gpu4)
fi

mkdir -p ./self-serve ./certs ./.ca-private ./models ./vpa-data/output/reports ./mosquitto/config ./nct-pgdata ./kafka_data
chmod 0700 ./.ca-private

if [[ -n "$LICENSE_SRC" ]]; then
  [[ -f "$LICENSE_SRC" ]] || { echo "License file not found: $LICENSE_SRC" >&2; exit 2; }
  if [[ ! "$LICENSE_SRC" -ef ./self-serve/license.key ]]; then
    cp "$LICENSE_SRC" ./self-serve/license.key
  fi
fi

if [[ -f ./self-serve/license.key ]]; then
  # Readable exclusively by non-root UID 10001 (nct-vision-engine / nct-self-serve-api / nct-backend)
  chown 10001:10001 ./self-serve ./self-serve/license.key
  chmod 0400 ./self-serve/license.key
fi

GEN_SCRIPT="./generate_local_secrets_and_tls.py"
[[ -f "./scripts/generate_local_secrets_and_tls.py" ]] && GEN_SCRIPT="./scripts/generate_local_secrets_and_tls.py"

SECRETS_GEN_ARGS=()
[[ "$USE_SECRETS_FILES" == "true" ]] && SECRETS_GEN_ARGS=(--secrets-dir ./secrets --scrub-env-secrets)

if [[ ! -f ./.env ]]; then
  cp ./.env.template ./.env
  python3 "$GEN_SCRIPT" --env-file ./.env --certs-dir ./certs --ca-key-dir ./.ca-private "${SECRETS_GEN_ARGS[@]}" ${SHARED_CA_DIR:+--ca-dir "$SHARED_CA_DIR"} ${HOST_SAN:+--san "$HOST_SAN"} ${BIND_IP:+--bind-ip "$BIND_IP"}
  chmod 0600 ./.env
else
  if [[ -n "$BIND_IP" ]]; then
    _ESC_BIND_IP="$(printf '%s' "$BIND_IP" | sed -e 's/[&/\]/\\&/g')"
    sed -i "s/^GATEWAY_BIND_IP=.*/GATEWAY_BIND_IP=${_ESC_BIND_IP}/; s/^MQTT_BIND_IP=.*/MQTT_BIND_IP=${_ESC_BIND_IP}/; s/^MODBUS_BIND_IP=.*/MODBUS_BIND_IP=${_ESC_BIND_IP}/" ./.env
  fi
  if [[ "$USE_SECRETS_FILES" == "true" ]]; then
    python3 "$GEN_SCRIPT" --env-file ./.env --certs-dir ./certs --ca-key-dir ./.ca-private --secrets-dir ./secrets --scrub-env-secrets ${SHARED_CA_DIR:+--ca-dir "$SHARED_CA_DIR"} ${HOST_SAN:+--san "$HOST_SAN"} ${BIND_IP:+--bind-ip "$BIND_IP"}
    chmod 0600 ./.env
  fi
fi

# Active-Active HA secondary/primary identity, peer endpoint, and shared ha-watcher secret injection
FORCE_MOSQ_PASSWD="false"
if [[ -n "$HA_NODE_ID" ]]; then
  _ESC_NODE="$(printf '%s' "$HA_NODE_ID" | sed -e 's/[&|\\]/\\&/g')"
  sed -i "s|^NCT_NODE_ID=.*|NCT_NODE_ID=${_ESC_NODE}|" ./.env
fi
if [[ -n "$HA_ROLE" ]]; then
  sed -i "s|^NCT_CLUSTER_ROLE=.*|NCT_CLUSTER_ROLE=${HA_ROLE}|" ./.env
fi
if [[ -n "$HA_PEER_IP" ]]; then
  _ESC_PEER="$(printf '%s' "$HA_PEER_IP" | sed -e 's/[&|\\]/\\&/g')"
  sed -i "s|^NCT_PEER_MQTT_URL=.*|NCT_PEER_MQTT_URL=ssl://${_ESC_PEER}:8883|; s|^NCT_PEER_CLUSTER_BUS_URL=.*|NCT_PEER_CLUSTER_BUS_URL=grpcs://${_ESC_PEER}:50051|" ./.env
fi
if [[ -n "$HA_SECRET_FILE" ]]; then
  [[ -f "$HA_SECRET_FILE" ]] || { echo "ERROR: --ha-secret-file not found: $HA_SECRET_FILE" >&2; exit 2; }
  _HA_PW="$(tr -d '\r\n' < "$HA_SECRET_FILE")"
  [[ -n "$_HA_PW" ]] || { echo "ERROR: --ha-secret-file is empty: $HA_SECRET_FILE" >&2; exit 2; }
  if [[ "$USE_SECRETS_FILES" == "true" || -d ./secrets ]]; then
    mkdir -p ./secrets && chmod 0700 ./secrets
    printf '%s\n' "$_HA_PW" > ./secrets/ha_mqtt_password
    chmod 0400 ./secrets/ha_mqtt_password
    sed -i 's/^HA_MQTT_PASSWORD=.*/HA_MQTT_PASSWORD=/' ./.env
  else
    _ESC_HA_PW="$(printf '%s' "$_HA_PW" | sed -e 's/[&|\\]/\\&/g')"
    sed -i "s|^HA_MQTT_PASSWORD=.*|HA_MQTT_PASSWORD=${_ESC_HA_PW}|" ./.env
  fi
  FORCE_MOSQ_PASSWD="true"
fi
if [[ "$PARTNER_MANAGED" == "true" ]]; then
  if grep -q '^NCT_PARTNER_MANAGED=' ./.env; then
    sed -i 's/^NCT_PARTNER_MANAGED=.*/NCT_PARTNER_MANAGED=true/' ./.env
  else
    printf 'NCT_PARTNER_MANAGED=true\n' >> ./.env
  fi
fi
if [[ -n "$PARTNER_CONTACT" ]]; then
  _ESC_PC="$(printf '%s' "$PARTNER_CONTACT" | sed -e 's/[&|\\]/\\&/g')"
  if grep -q '^NCT_PARTNER_CONTACT_LABEL=' ./.env; then
    sed -i "s|^NCT_PARTNER_CONTACT_LABEL=.*|NCT_PARTNER_CONTACT_LABEL=${_ESC_PC}|" ./.env
  else
    printf 'NCT_PARTNER_CONTACT_LABEL=%s\n' "$PARTNER_CONTACT" >> ./.env
  fi
fi

# Align strict non-root per-role 0600 TLS/mTLS key ownership (distinct per-bridge mTLS client certs minted by default)
[[ -f ./certs/gateway.key ]] && chmod 0600 ./certs/gateway.key && chown 101:101 ./certs/gateway.key ./certs/gateway.crt
[[ -f ./certs/mqtt.key ]] && chmod 0600 ./certs/mqtt.key && chown 1883:1883 ./certs/mqtt.key ./certs/mqtt.crt
[[ -f ./certs/cluster.key ]] && chmod 0600 ./certs/cluster.key && chown 10001:10001 ./certs/cluster.key ./certs/cluster.crt
for _c in client bvms-client genetec-client modbus-client; do
  [[ -f "./certs/${_c}.key" ]] && chmod 0600 "./certs/${_c}.key" && chown 10001:10001 "./certs/${_c}.key" "./certs/${_c}.crt"
done
[[ -f ./certs/sso.key ]] && chmod 0600 ./certs/sso.key && chown 65532:65532 ./certs/sso.key ./certs/sso.crt
[[ -f ./certs/ca.crt ]] && chmod 0644 ./certs/ca.crt
chown -R 10001:10001 ./self-serve ./models ./vpa-data
[[ -f ./self-serve/license.key ]] && chmod 0400 ./self-serve/license.key
chown -R 999:999 ./nct-pgdata
chown -R 1000:1000 ./kafka_data
chown -R 1883:1883 ./mosquitto
if [[ -d ./secrets ]]; then
  chmod 0700 ./secrets
  PG_SEC_UID=70
  grep -q 'user: "999:999"' ./docker-compose.yml 2>/dev/null && PG_SEC_UID=999
  chown 10001:10001 ./secrets/* 2>/dev/null || true
  chmod 0400 ./secrets/* 2>/dev/null || true
  [[ -f ./secrets/postgres_password ]] && chown "${PG_SEC_UID}:${PG_SEC_UID}" ./secrets/postgres_password && chmod 0400 ./secrets/postgres_password
  for _shared_sec in app_password flyway_password; do
    [[ -f "./secrets/${_shared_sec}" ]] && chown "${PG_SEC_UID}:10001" "./secrets/${_shared_sec}" && chmod 0440 "./secrets/${_shared_sec}"
  done
  for _sso_sec in oidc_client_secret oauth2_cookie_secret; do
    [[ -f "./secrets/${_sso_sec}" ]] && chown 65532:65532 "./secrets/${_sso_sec}" && chmod 0400 "./secrets/${_sso_sec}"
  done
fi
if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null || true)" == "Enforcing" ]]; then
  if command -v chcon >/dev/null 2>&1; then
    for _sel_d in ./self-serve ./certs ./models ./models-v4 ./vpa-data ./mosquitto ./nct-pgdata ./kafka_data ./secrets; do
      [[ -e "$_sel_d" ]] && chcon -Rt container_file_t "$_sel_d" 2>/dev/null || true
    done
  fi
fi

# --- Stage-3 Contextual AI & Tunnel Profile Sizing (--stage3 off|on|auto, --tunnel) ---
# Explicit opt-in default (`NCT_STAGE3_MODE=off`): keeps 2-stage standard mode (0 GB extra VRAM, 0 C / 0 H across all 15/15 active containers).
# Pass `--stage3 on` (or `--stage3 auto`) to enable the shared local Stage-3 service (`nct-prompt-worker`, self-contained weights baked into image) on:
#   - 1x GPU >= 16 GB class (>= 15000 MiB, e.g. T4/L4/A4000/A4500/L40S) -> same GPU (auto-adjusts default ENGINE_MAX_STREAMS for headroom)
#   - 2+ GPUs >= 8 GB class (>= 7500 MiB each, e.g. 2x RTX 3070 Ti) -> dedicated secondary GPU
upsert_env_var() {
  local file="$1" key="$2" val="$3"
  local esc_val
  esc_val="$(printf '%s' "$val" | sed -e 's/[&|\\]/\\&/g')"
  if grep -q "^${key}=" "$file" 2>/dev/null; then
    sed -i "s|^${key}=.*|${key}=${esc_val}|" "$file"
  else
    printf '%s=%s\n' "$key" "$val" >> "$file"
  fi
}

update_compose_profile() {
  local file="$1" target="$2" action="$3"
  local current next="" item
  current="$(grep -m1 '^COMPOSE_PROFILES=' "$file" 2>/dev/null | cut -d= -f2- || true)"
  IFS=',' read -r -a _existing_profs <<< "$current"
  for item in "${_existing_profs[@]}"; do
    item="${item//[[:space:]]/}"
    [[ -z "$item" ]] && continue
    [[ "$item" == "vlm-gate" || "$item" == "prompt-ai" ]] && continue
    next="${next:+${next},}${item}"
  done
  if [[ "$action" == "add" && -n "$target" ]]; then
    next="${next:+${next},}${target}"
  fi
  upsert_env_var "$file" "COMPOSE_PROFILES" "$next"
}

detect_stage3_profile() {
  if [[ -f ./docker-compose.yml ]]; then
    if grep -qE '^[[:space:]]+nct-vlm-gate:' ./docker-compose.yml; then
      printf 'vlm-gate'
    elif grep -qE '^[[:space:]]+nct-prompt-worker:' ./docker-compose.yml; then
      printf 'prompt-ai'
    fi
  fi
}

stage3_weights_present() {
  local models_dir="$1" model_name="${2:-}"
  [[ -d "$models_dir" ]] || return 1
  if [[ -n "$model_name" && -d "${models_dir}/${model_name}" ]]; then
    if find "${models_dir}/${model_name}" -maxdepth 1 -type f \( -name '*.safetensors' -o -name 'model.safetensors.index.json' -o -name '*.bin' -o -name '*.plan' \) 2>/dev/null | grep -q .; then
      return 0
    fi
  fi
  local cfg parent
  while IFS= read -r cfg; do
    parent="$(dirname "$cfg")"
    if find "$parent" -maxdepth 1 -type f \( -name '*.safetensors' -o -name 'model.safetensors.index.json' \) 2>/dev/null | grep -q .; then
      return 0
    fi
  done < <(find "$models_dir" -maxdepth 2 -type f -name 'config.json' 2>/dev/null || true)
  return 1
}

STAGE3_MODE="$STAGE3_MODE_CLI"
[[ -z "$STAGE3_MODE" ]] && STAGE3_MODE="${NCT_STAGE3_MODE:-}"
[[ -z "$STAGE3_MODE" ]] && STAGE3_MODE="$(grep -m1 '^NCT_STAGE3_MODE=' ./.env 2>/dev/null | cut -d= -f2- | tr -d '[:space:]' || true)"
STAGE3_MODE="${STAGE3_MODE:-off}"
case "$STAGE3_MODE" in
  auto|on|off) ;;
  *) echo "Unsupported NCT_STAGE3_MODE: $STAGE3_MODE (valid: auto, on, off)" >&2; exit 2 ;;
esac

STAGE3_PROFILE="$(detect_stage3_profile || true)"
PRIMARY_GPU_ID="$(grep -m1 '^NVIDIA_GPU_ID=' ./.env 2>/dev/null | cut -d= -f2- | tr -d '[:space:]' || true)"
PRIMARY_GPU_ID="${PRIMARY_GPU_ID:-0}"
VLM_MODELS_DIR="$(grep -m1 '^NCT_VLM_MODELS_DIR=' ./.env 2>/dev/null | cut -d= -f2- || true)"
VLM_MODELS_DIR="${VLM_MODELS_DIR:-./models}"
VLM_MODEL_NAME="$(grep -m1 '^NCT_VLM_MODEL_NAME=' ./.env 2>/dev/null | cut -d= -f2- || true)"

WEIGHTS_OK="false"
WEIGHTS_SOURCE="${VLM_MODELS_DIR}"
if [[ "$STAGE3_PROFILE" == "prompt-ai" ]]; then
  # nct-prompt-worker ships self-contained local Stage-3 weights baked into the signed container image
  WEIGHTS_OK="true"
  WEIGHTS_SOURCE="bundled inside signed nct-prompt-worker container image"
elif stage3_weights_present "$VLM_MODELS_DIR" "$VLM_MODEL_NAME"; then
  WEIGHTS_OK="true"
  WEIGHTS_SOURCE="host directory ${VLM_MODELS_DIR}"
fi

GPU_COUNT=0
GPU_16G_IDX=""
GPU_8G_COUNT=0
GPU_8G_FIRST_IDX=""
GPU_8G_ALT_IDX=""
GPU_BEST_MB=0
if command -v nvidia-smi >/dev/null 2>&1; then
  while IFS=',' read -r g_idx g_mem; do
    g_idx="${g_idx//[[:space:]]/}"
    g_mem="${g_mem//[[:space:]]/}"
    [[ "$g_idx" =~ ^[0-9]+$ && "$g_mem" =~ ^[0-9]+$ ]] || continue
    GPU_COUNT=$((GPU_COUNT + 1))
    (( g_mem > GPU_BEST_MB )) && GPU_BEST_MB="$g_mem"
    if (( g_mem >= 15000 )) && [[ -z "$GPU_16G_IDX" ]]; then
      GPU_16G_IDX="$g_idx"
    fi
    if (( g_mem >= 7500 )); then
      GPU_8G_COUNT=$((GPU_8G_COUNT + 1))
      [[ -z "$GPU_8G_FIRST_IDX" ]] && GPU_8G_FIRST_IDX="$g_idx"
      if [[ "$g_idx" != "$PRIMARY_GPU_ID" && -z "$GPU_8G_ALT_IDX" ]]; then
        GPU_8G_ALT_IDX="$g_idx"
      fi
    fi
  done < <(nvidia-smi --query-gpu=index,memory.total --format=csv,noheader,nounits 2>/dev/null || true)
fi

GPU_SUITABLE="false"
SELECTED_VLM_GPU_ID="$PRIMARY_GPU_ID"
GPU_REASON="no GPU >= 16 GB or 2x >= 8 GB detected (best: ${GPU_BEST_MB} MiB, count: ${GPU_COUNT})"
if (( GPU_8G_COUNT >= 2 )); then
  GPU_SUITABLE="true"
  SELECTED_VLM_GPU_ID="${GPU_8G_ALT_IDX:-$GPU_8G_FIRST_IDX}"
  GPU_REASON="${GPU_8G_COUNT}x >= 8 GB GPUs detected -> assigning Stage-3 AI to GPU ${SELECTED_VLM_GPU_ID}"
elif [[ -n "$GPU_16G_IDX" ]]; then
  GPU_SUITABLE="true"
  SELECTED_VLM_GPU_ID="$GPU_16G_IDX"
  GPU_REASON="single >= 16 GB GPU (${GPU_BEST_MB} MiB) detected -> sharing GPU ${SELECTED_VLM_GPU_ID}"
fi

STAGE3_ENABLED="false"
if [[ "$STAGE3_MODE" == "off" ]]; then
  echo "Stage-3 AI disabled (--stage3 off): running 2-stage standard mode (0 GB extra VRAM)."
elif [[ "$STAGE3_MODE" == "on" ]]; then
  if [[ -z "$STAGE3_PROFILE" ]]; then
    echo "Cannot enable --stage3 on: docker-compose.yml defines neither nct-vlm-gate nor nct-prompt-worker." >&2
    exit 2
  fi
  STAGE3_ENABLED="true"
  [[ "$GPU_SUITABLE" != "true" ]] && echo "Warning: --stage3 on forced despite hardware profile (${GPU_REASON})." >&2
  [[ "$WEIGHTS_OK" != "true" ]] && echo "Warning: --stage3 on forced, but no Stage-3 weights found in ${VLM_MODELS_DIR}." >&2
  echo "Stage-3 AI forced ON (profile: ${STAGE3_PROFILE}, GPU ${SELECTED_VLM_GPU_ID})."
else
  if [[ -z "$STAGE3_PROFILE" ]]; then
    echo "Stage-3 AI auto-check: no optional Stage-3 service in docker-compose.yml -> 2-stage standard mode."
  elif [[ "$GPU_SUITABLE" != "true" ]]; then
    echo "Stage-3 AI auto-check: ${GPU_REASON} -> 2-stage standard mode (0 GB extra VRAM)."
  elif [[ "$WEIGHTS_OK" != "true" ]]; then
    echo "Stage-3 AI auto-check: ${GPU_REASON}, but no Stage-3 weights found in ${VLM_MODELS_DIR} -> 2-stage standard mode."
  else
    STAGE3_ENABLED="true"
    echo "Stage-3 AI auto-check: ${GPU_REASON} (weights ${WEIGHTS_SOURCE}) -> enabling profile '${STAGE3_PROFILE}'."
  fi
fi

if [[ "$STAGE3_ENABLED" == "true" ]]; then
  upsert_env_var ./.env "NCT_STAGE3_MODE" "$STAGE3_MODE"
  upsert_env_var ./.env "NCT_VLM_GATE_ENABLED" "true"
  upsert_env_var ./.env "NVIDIA_VLM_GPU_ID" "$SELECTED_VLM_GPU_ID"
  update_compose_profile ./.env "$STAGE3_PROFILE" "add"
  COMPOSE_BRIDGE_ARGS+=(--profile "$STAGE3_PROFILE")
else
  upsert_env_var ./.env "NCT_STAGE3_MODE" "off"
  upsert_env_var ./.env "NCT_VLM_GATE_ENABLED" "false"
  update_compose_profile ./.env "$STAGE3_PROFILE" "remove"
fi

# Auto-size ENGINE_TARGET_FPS, CAMERA_SHARD_TOTAL & ENGINE_MAX_STREAMS cleanly for --gpus/--multi-gpu, --tunnel, and Stage-3
if [[ -n "$GPU_SHARD_COUNT" ]]; then
  upsert_env_var ./.env "CAMERA_SHARD_TOTAL" "$GPU_SHARD_COUNT"
  echo "Multi-GPU sharding configured (--gpus ${GPU_SHARD_COUNT}): set CAMERA_SHARD_TOTAL=${GPU_SHARD_COUNT}."
fi
if [[ "$READONLY_LICENSE" == "true" ]]; then
  upsert_env_var ./.env "NCT_SELF_SERVE_LICENSE_MOUNT_MODE" "ro"
  echo "Immutable license mount enabled (--readonly-license): set NCT_SELF_SERVE_LICENSE_MOUNT_MODE=ro."
fi
CUR_MAX_STREAMS="$(grep -m1 '^ENGINE_MAX_STREAMS=' ./.env 2>/dev/null | cut -d= -f2- | tr -d '[:space:]' || echo '32')"
SHARD_TOTAL="$(grep -m1 '^CAMERA_SHARD_TOTAL=' ./.env 2>/dev/null | cut -d= -f2- | tr -d '[:space:]' || echo '1')"
if [[ "$ENABLE_TUNNEL" == "true" ]]; then
  upsert_env_var ./.env "ENGINE_TARGET_FPS" "3.2"
  if [[ "$STAGE3_ENABLED" == "true" ]]; then
    TUNNEL_CAP="42"
    if (( GPU_BEST_MB >= 40000 )); then
      TUNNEL_CAP="79"
    elif (( GPU_BEST_MB >= 15000 && GPU_BEST_MB < 19000 )); then
      TUNNEL_CAP="25"
    fi
    upsert_env_var ./.env "ENGINE_MAX_STREAMS" "$TUNNEL_CAP"
    echo "Tunnel 3-stage profile (--tunnel --stage3): set ENGINE_TARGET_FPS=3.2, ENGINE_MAX_STREAMS=${TUNNEL_CAP}."
  else
    TUNNEL_CAP="48"
    if (( GPU_BEST_MB >= 40000 )); then
      TUNNEL_CAP="90"
    elif (( GPU_BEST_MB >= 15000 && GPU_BEST_MB < 19000 )); then
      TUNNEL_CAP="29"
    fi
    upsert_env_var ./.env "ENGINE_MAX_STREAMS" "$TUNNEL_CAP"
    echo "Tunnel 2-stage profile (--tunnel): set ENGINE_TARGET_FPS=3.2, ENGINE_MAX_STREAMS=${TUNNEL_CAP}."
  fi
elif [[ "$STAGE3_ENABLED" == "true" && "$SHARD_TOTAL" == "1" && "$CUR_MAX_STREAMS" == "32" && "$SELECTED_VLM_GPU_ID" == "$PRIMARY_GPU_ID" ]]; then
  if (( GPU_BEST_MB >= 19000 )); then
    upsert_env_var ./.env "ENGINE_MAX_STREAMS" "28"
    echo "Stage-3 active on single >= 20 GB GPU (${GPU_BEST_MB} MiB): auto-adjusted ENGINE_MAX_STREAMS 32 -> 28 @ 5.0 FPS."
  elif (( GPU_BEST_MB >= 15000 )); then
    upsert_env_var ./.env "ENGINE_MAX_STREAMS" "17"
    echo "Stage-3 active on single 16 GB GPU (${GPU_BEST_MB} MiB): auto-adjusted ENGINE_MAX_STREAMS 32 -> 17 @ 5.0 FPS."
  fi
fi
_CF_LIST=""
_CP_LIST=""
_idx=0
while (( _idx < ${#COMPOSE_BRIDGE_ARGS[@]} )); do
  if [[ "${COMPOSE_BRIDGE_ARGS[$_idx]}" == "-f" ]]; then
    _CF_LIST="${_CF_LIST:+${_CF_LIST}:}${COMPOSE_BRIDGE_ARGS[$((_idx + 1))]}"
    _idx=$((_idx + 2))
  elif [[ "${COMPOSE_BRIDGE_ARGS[$_idx]}" == "--profile" ]]; then
    _CP_LIST="${_CP_LIST:+${_CP_LIST},}${COMPOSE_BRIDGE_ARGS[$((_idx + 1))]}"
    _idx=$((_idx + 2))
  else
    _idx=$((_idx + 1))
  fi
done
upsert_env_var ./.env "COMPOSE_FILE" "$_CF_LIST"
upsert_env_var ./.env "COMPOSE_PROFILES" "$_CP_LIST"
chmod 0600 ./.env

# Bridge TLS trust-certificate pre-flight check when optional VMS bridges are enabled
if [[ -n "$BRIDGE_PROFILES" ]]; then
  if [[ "$BRIDGE_PROFILES" == *bvms* || "$BRIDGE_PROFILES" == *all-bridges* ]]; then
    BVMS_CERT_HOST="$(grep -m1 '^BVMS_TLS_TRUST_CERT_HOST=' ./.env 2>/dev/null | cut -d= -f2- || echo './certs/bvms-server.crt')"
    if [[ ! -f "$BVMS_CERT_HOST" ]]; then
      echo "ERROR: Missing Bosch BVMS server trust certificate: ${BVMS_CERT_HOST} (required for --bridges bvms)." >&2
      exit 2
    fi
  fi
  if [[ "$BRIDGE_PROFILES" == *genetec* || "$BRIDGE_PROFILES" == *all-bridges* ]]; then
    GENETEC_CERT_HOST="$(grep -m1 '^GENETEC_TLS_CA_CERT_HOST=' ./.env 2>/dev/null | cut -d= -f2- || echo './certs/genetec-server.crt')"
    if [[ ! -f "$GENETEC_CERT_HOST" ]]; then
      echo "ERROR: Missing Genetec WebSDK server CA certificate: ${GENETEC_CERT_HOST} (required for --bridges genetec)." >&2
      exit 2
    fi
  fi
fi

# Verify detached Ed25519 manifest signature (fail-closed unless --allow-unsigned) & immutable @sha256: digests in .env
if [[ "$ALLOW_UNSIGNED" != "true" ]]; then
  if [[ ! -f ./images.sha256 ]]; then
    echo "ERROR: Missing ./images.sha256 manifest required for Ed25519 verification. Re-unpack the signed release archive or pass --allow-unsigned to override." >&2
    exit 2
  fi
  if [[ -f ./images.sha256.sig && -f ./noctuai-k2026-prod-01.pub.pem ]]; then
    openssl pkeyutl -verify -pubin -inkey ./noctuai-k2026-prod-01.pub.pem -rawin -in ./images.sha256 -sigfile ./images.sha256.sig >/dev/null
    echo "Verified Ed25519 signature: ./images.sha256.sig"
  else
    echo "ERROR: ./images.sha256 present without matching ./images.sha256.sig and ./noctuai-k2026-prod-01.pub.pem (pass --allow-unsigned to override)." >&2
    exit 2
  fi
else
  echo "WARNING: --allow-unsigned specified; skipping Ed25519 verification of ./images.sha256." >&2
fi
if [[ "$ALLOW_UNPINNED" != "true" && -f ./.env ]]; then
  UNPINNED_IMGS="$(grep -E '^[A-Z0-9_]+_IMAGE=' ./.env | grep -v '@sha256:[0-9a-f]\{64\}' || true)"
  if [[ -n "$UNPINNED_IMGS" ]]; then
    echo "ERROR: Unpinned container image(s) detected in .env (missing @sha256: digest). Pass --allow-unpinned to override:" >&2
    printf '%s\n' "$UNPINNED_IMGS" >&2
    exit 2
  fi
  if [[ "$ALLOW_UNSIGNED" != "true" && -f ./images.sha256 ]]; then
    python3 - ./.env ./images.sha256 <<'PYEOF'
import re, sys
env_path, manifest_path = sys.argv[1], sys.argv[2]
allowed_digests = {}
with open(manifest_path, "r", encoding="utf-8") as mf:
    for line in mf:
        m = re.search(r'([a-z0-9._/-]+:[A-Za-z0-9._-]+)@(sha256:[0-9a-f]{64})', line)
        if m:
            allowed_digests[m.group(1)] = m.group(2)
if not allowed_digests:
    print("ERROR: No OCI manifest @sha256 digests parsed from ./images.sha256", file=sys.stderr)
    sys.exit(2)
mismatches = []
with open(env_path, "r", encoding="utf-8") as ef:
    for raw in ef:
        line = raw.strip()
        if not line or line.startswith("#") or "_IMAGE=" not in line:
            continue
        key, val = line.split("=", 1)
        if not key.endswith("_IMAGE"):
            continue
        val = val.strip().strip('"').strip("'")
        if "@sha256:" not in val:
            continue
        ref, digest = val.split("@", 1)
        expected = allowed_digests.get(ref)
        if expected and digest != expected:
            mismatches.append(f"{key}: .env digest {digest} != signed manifest {expected} ({ref})")
        elif expected is None and digest not in allowed_digests.values():
            mismatches.append(f"{key}: unknown image/digest not listed in signed ./images.sha256 ({val})")
if mismatches:
    print("ERROR: .env image digest(s) do not match signed ./images.sha256 (pass --allow-unpinned for custom mirrors):", file=sys.stderr)
    for msg in mismatches:
        print("  " + msg, file=sys.stderr)
    sys.exit(2)
print(f"Verified .env *_IMAGE @sha256 digests against signed ./images.sha256 ({len(allowed_digests)} entries).")
PYEOF
  fi
fi

# registry.noctuai.com serves signed read-only OCI container layers over HTTPS :443 without login
# (encrypted neural weights inside ./models unlock exclusively via local Ed25519 ./self-serve/license.key).
# Private enterprise mirrors requiring credentials may pre-authenticate via `docker login` before running this script.
docker compose "${COMPOSE_BRIDGE_ARGS[@]}" pull --quiet
if [[ ! -s ./mosquitto/config/passwd || "$FORCE_MOSQ_PASSWD" == "true" ]]; then
  # Pipe all least-privilege MQTT account passwords over stdin so secrets never appear in /proc/cmdline
  read_secret_val() {
    local env_k="$1" sec_f="$2" val=""
    if [[ -f "./secrets/${sec_f}" ]]; then val="$(tr -d '\r\n' < "./secrets/${sec_f}")"; fi
    if [[ -z "$val" && -f ./.env ]]; then val="$(grep -m1 "^${env_k}=" ./.env | cut -d= -f2- || true)"; fi
    printf '%s' "$val"
  }
  {
    for pair in \
      "integrator:APP_PASSWORD:app_password" \
      "self_serve:SELF_SERVE_MQTT_PASSWORD:self_serve_mqtt_password" \
      "bvms-bridge:BVMS_MQTT_PASSWORD:bvms_mqtt_password" \
      "genetec-bridge:GENETEC_MQTT_PASSWORD:genetec_mqtt_password" \
      "modbus-bridge:MODBUS_MQTT_PASSWORD:modbus_mqtt_password" \
      "ha-watcher:HA_MQTT_PASSWORD:ha_mqtt_password" \
      "scada_ro:MQTT_SCADA_RO_PASSWORD:mqtt_scada_ro_password"; do
      IFS=':' read -r _u _ek _sf <<< "$pair"
      _pw="$(read_secret_val "$_ek" "$_sf")"
      [[ -n "$_pw" ]] && printf '%s:%s\n' "$_u" "$_pw"
    done
  } | docker compose run --rm --no-deps -i -v "$(pwd)/mosquitto/config:/mosquitto/config:rw" --entrypoint sh nct-mosquitto -c 'umask 077 && cat > /mosquitto/config/passwd && mosquitto_passwd -U /mosquitto/config/passwd && chown 1883:1883 /mosquitto/config/passwd && chmod 0640 /mosquitto/config/passwd'
fi
docker compose "${COMPOSE_BRIDGE_ARGS[@]}" up -d --remove-orphans

ACTIVE_BIND="$(grep -m1 '^GATEWAY_BIND_IP=' ./.env | cut -d= -f2- || echo '127.0.0.1')"
if [[ "$ENABLE_SSO" == "true" ]]; then
  SSO_PORT="$(grep -m1 '^SSO_PROXY_PORT=' ./.env 2>/dev/null | cut -d= -f2- || echo '443')"
  echo "Noctuai SSO stack ready on https://${ACTIVE_BIND}:${SSO_PORT:-443} (direct :8443 bypass disabled)."
else
  echo "Noctuai ready on https://${ACTIVE_BIND}:8443 (cleartext :8088 disabled by default)."
fi
echo "Tip: run './install-online.sh --print-firewall-rules' to view recommended Dual-NIC DOCKER-USER iptables egress lockdown rules."
