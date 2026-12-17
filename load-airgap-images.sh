#!/usr/bin/env bash
# Noctuai Air-Gap OT Bundle Loader (v2.0.0)
# Verifies immutable SHA-256 digests BEFORE loading container archives and aligns
# host mount UIDs/GIDs for all 10 non-root containers.
# Must run with root privileges (`sudo ./offline-images/load-airgap-images.sh`) so Linux host mounts
# receive exact non-root container UIDs/GIDs (10001/101/1883/999/1000).
set -euo pipefail
umask 027

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Run with root privileges (e.g. sudo ./offline-images/load-airgap-images.sh) so host mounts receive non-root container UIDs." >&2
  exit 1
fi

for req in docker sha256sum zstd python3; do
  command -v "$req" >/dev/null 2>&1 || { echo "Missing required air-gap host tool: $req" >&2; exit 1; }
done

CALLER_PWD="$(pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/docker-compose.yml" ]]; then
  ROOT_DIR="$SCRIPT_DIR"
else
  ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
fi

LICENSE_SRC=""
HOST_SAN="${NCT_HOST_SAN:-}"
BIND_IP=""
ENABLE_BRIDGES="false"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --license-file)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--license-file requires a path argument" >&2; exit 2; }
      LICENSE_SRC="$2"
      [[ "$LICENSE_SRC" != /* ]] && LICENSE_SRC="${CALLER_PWD}/${LICENSE_SRC}"
      shift 2
      ;;
    --license-stdin)
      mkdir -p "${ROOT_DIR}/self-serve"
      cat > "${ROOT_DIR}/self-serve/license.key"
      shift 1
      ;;
    --san)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--san requires a hostname or IP argument" >&2; exit 2; }
      HOST_SAN="$2"
      shift 2
      ;;
    --bind-ip)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "--bind-ip requires an IPv4 address argument" >&2; exit 2; }
      BIND_IP="$2"
      shift 2
      ;;
    --bridges) ENABLE_BRIDGES="true"; shift 1 ;;
    *)
      echo "Unknown option: $1 (supported: --license-file, --license-stdin, --san, --bind-ip, --bridges)" >&2
      exit 2
      ;;
  esac
done

cd "$SCRIPT_DIR"
sha256sum -c ./images.sha256

for archive in ./*.tar.zst ./*.tar.gz; do
  [[ -e "$archive" ]] || continue
  if [[ "$archive" == *.tar.zst ]]; then
    zstd -dc "$archive" | docker load
  else
    docker load -i "$archive"
  fi
done

cd "$ROOT_DIR"
mkdir -p ./self-serve ./certs ./.ca-private ./models ./vpa-data/output/reports ./mosquitto/config ./nct-pgdata ./kafka_data
chmod 0700 ./.ca-private

if [[ -n "$LICENSE_SRC" ]]; then
  [[ -f "$LICENSE_SRC" ]] || { echo "License file not found: $LICENSE_SRC" >&2; exit 2; }
  if [[ ! "$LICENSE_SRC" -ef ./self-serve/license.key ]]; then
    cp "$LICENSE_SRC" ./self-serve/license.key
  fi
fi

GEN_SCRIPT="./generate_local_secrets_and_tls.py"
[[ -f "./scripts/generate_local_secrets_and_tls.py" ]] && GEN_SCRIPT="./scripts/generate_local_secrets_and_tls.py"

if [[ ! -f ./.env ]]; then
  cp ./.env.template ./.env
  python3 "$GEN_SCRIPT" --env-file ./.env --certs-dir ./certs --ca-key-dir ./.ca-private ${HOST_SAN:+--san "$HOST_SAN"} ${BIND_IP:+--bind-ip "$BIND_IP"}
  chmod 0600 ./.env
elif [[ -n "$BIND_IP" ]]; then
  sed -i "s/^GATEWAY_BIND_IP=.*/GATEWAY_BIND_IP=${BIND_IP}/; s/^MQTT_BIND_IP=.*/MQTT_BIND_IP=${BIND_IP}/; s/^MODBUS_BIND_IP=.*/MODBUS_BIND_IP=${BIND_IP}/" ./.env
fi

if [[ -f ./self-serve/license.key ]]; then
  chown 10001:10001 ./self-serve ./self-serve/license.key
  chmod 0400 ./self-serve/license.key
fi
[[ -f ./certs/tls.key ]] && chmod 0640 ./certs/tls.key && chown 101:1883 ./certs/tls.key ./certs/tls.crt
[[ -f ./certs/client.key ]] && chmod 0640 ./certs/client.key && chown 10001:10001 ./certs/client.key ./certs/client.crt
[[ -f ./certs/sso.key ]] && chmod 0600 ./certs/sso.key && chown 65532:65532 ./certs/sso.key ./certs/sso.crt
[[ -f ./certs/ca.crt ]] && chmod 0644 ./certs/ca.crt
chown -R 10001:10001 ./models ./vpa-data
chown -R 999:999 ./nct-pgdata
chown -R 1000:1000 ./kafka_data
chown -R 1883:1883 ./mosquitto

if [[ ! -s ./mosquitto/config/passwd ]] && grep -q '^APP_PASSWORD=' ./.env; then
  # Pipe both integrator and scada_ro passwords over stdin so secrets stay out of /proc/cmdline
  APP_PW="$(grep -m1 '^APP_PASSWORD=' ./.env | cut -d= -f2-)"
  RO_PW="$(grep -m1 '^MQTT_SCADA_RO_PASSWORD=' ./.env | cut -d= -f2- || true)"
  {
    printf 'integrator:%s\n' "$APP_PW"
    [[ -n "$RO_PW" ]] && printf 'scada_ro:%s\n' "$RO_PW"
  } | docker compose run --rm --no-deps -i -v "$(pwd)/mosquitto/config:/mosquitto/config:rw" --entrypoint sh nct-mosquitto -c 'umask 077 && cat > /mosquitto/config/passwd && mosquitto_passwd -U /mosquitto/config/passwd && chown 1883:1883 /mosquitto/config/passwd && chmod 0640 /mosquitto/config/passwd'
fi

if [[ "$ENABLE_BRIDGES" == "true" ]]; then
  docker compose -f docker-compose.yml -f docker-compose.bridges.yml --profile all-bridges up -d --no-build --remove-orphans
else
  docker compose up -d --no-build --remove-orphans
fi
ACTIVE_BIND="$(grep -m1 '^GATEWAY_BIND_IP=' ./.env | cut -d= -f2- || echo '127.0.0.1')"
echo "Air-gapped Noctuai stack started on https://${ACTIVE_BIND}:8443 & MQTT TLS :8883."
