#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek Pi node: installer and end-to-end test
# -----------------------------------------------------------------------------
#  Usage : sudo tests/run-tests.sh /path/to/UK-Cyber-Defence/wazuh [OS] [--keep]
#
#    OS     ubuntu (Ubuntu 26.04, the default) or debian (Debian 13, the base
#           of Raspberry Pi OS)
#
#  Needs a Linux host with Docker, tcpreplay, iproute2 and python3-scapy.
#  Everything runs on the test host; nothing is sent elsewhere.
#
#    1. starts a throwaway Wazuh manager (wazuh/wazuh-manager, the agent's
#       version) with enrolment by password, and deploys the given ruleset
#       with that repository's own declare-lists.sh and deploy.sh;
#    2. creates a veth pair (zp-cap0/zp-cap1) to stand in for the Pi's
#       capture port;
#    3. runs install.sh in a clean Ubuntu 26.04 or Debian 13 container on
#       the host's network. A container has no systemd, so install.sh runs
#       with --no-start and the test then runs each unit's commands itself,
#       in the same order and as the same users as the units would;
#    4. seeds the intel files from the ruleset's lists (--source), replays
#       tests/gen-test-pcap.py's capture into zp-cap1, and checks that each
#       expected rule raised an alert on the manager.
#
#  The node container has the host's architecture, so on an arm64 host (a
#  Pi, or an arm64 CI runner) this tests the arm64 packages a Pi installs.
#  MANAGER_PLATFORM=linux/amd64 runs the test manager under emulation where
#  no native manager image exists.
#  Behind a TLS-inspecting proxy set BUILD_CA=/path/to/ca.pem; it is added to
#  the test container's trust store only.
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
export LC_ALL=C

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly ROOT
readonly OUT="${ROOT}/tests/out"
readonly MANAGER="zeek-pinode-test-manager"
readonly NODE="zeek-pinode-test-node"
readonly WAZUH_VERSION="4.14.11"
PASS="zeek-pinode-test-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
readonly PASS

RULES_REPO="${1:-}"
OS="ubuntu"
KEEP=0
for a in "${@:2}"; do
    case "${a}" in
        ubuntu|debian) OS="${a}" ;;
        --keep) KEEP=1 ;;
        *) echo "unknown argument ${a}" >&2; exit 2 ;;
    esac
done
[[ -n "${RULES_REPO}" && -f "${RULES_REPO}/deploy.sh" ]] || { echo "usage: $0 /path/to/wazuh-ruleset-repo [ubuntu|debian] [--keep]" >&2; exit 2; }
RULES_REPO="$(cd -- "${RULES_REPO}" && pwd -P)"
(( EUID == 0 )) || { echo "run as root (it creates a veth pair)" >&2; exit 2; }
case "${OS}" in
    ubuntu) IMAGE="ubuntu:26.04" ;;
    debian) IMAGE="debian:trixie" ;;
esac

log() { printf '%s [run-tests] %s\n' "$(date -u '+%H:%M:%SZ')" "$*" >&2; }
node() { docker exec -i "${NODE}" "$@"; }

# shellcheck disable=SC2317,SC2329  # called by the EXIT trap
cleanup() {
    (( KEEP )) && { log "--keep: leaving the test containers and veth pair"; return; }
    docker rm -f "${NODE}" "${MANAGER}" >/dev/null 2>&1 || true
    ip link del zp-cap0 >/dev/null 2>&1 || true
}
trap cleanup EXIT
mkdir -p "${OUT}"

# ---------------------------------------------------------------- manager --
log "starting a test Wazuh manager ${WAZUH_VERSION}"
docker rm -f "${MANAGER}" "${NODE}" >/dev/null 2>&1 || true
platform=()
[[ -n "${MANAGER_PLATFORM:-}" ]] && platform=(--platform "${MANAGER_PLATFORM}")
docker run -d "${platform[@]}" --name "${MANAGER}" -p 127.0.0.1:1514:1514 -p 127.0.0.1:1515:1515 \
    "wazuh/wazuh-manager:${WAZUH_VERSION}" >/dev/null
for _ in $(seq 1 60); do
    docker exec "${MANAGER}" /var/ossec/bin/wazuh-control status 2>/dev/null | grep -q 'wazuh-analysisd is running' && break
    sleep 2
done

log "deploying the ruleset from ${RULES_REPO}"
tar -C "$(dirname "${RULES_REPO}")" --exclude=.git -cf - "$(basename "${RULES_REPO}")" |
    docker exec -i "${MANAGER}" sh -c 'mkdir -p /root/src && tar -C /root/src -xf -'
docker exec -i "${MANAGER}" bash -s "$(basename "${RULES_REPO}")" "${PASS}" <<'EOS'
set -euo pipefail
repo=/root/src/$1
# The manager image lacks flock; the scripts only use it as a lock.
command -v flock >/dev/null || { printf '#!/bin/sh\nexit 0\n' > /usr/bin/flock; chmod 0755 /usr/bin/flock; }
mkdir -p /run/lock
# Test hosts may not allow Wazuh's default descriptor limits.
printf 'analysisd.rlimit_nofile=16384\nremoted.rlimit_nofile=16384\nwazuh_db.rlimit_nofile=16384\n' >> /var/ossec/etc/local_internal_options.conf
"${repo}/tools/declare-lists.sh" --no-restart lists seed-lists >/dev/null
"${repo}/deploy.sh" --no-restart --allow-dirty >/dev/null
sed -i '0,/<use_password>no<\/use_password>/s//<use_password>yes<\/use_password>/' /var/ossec/etc/ossec.conf
printf '%s\n' "$2" > /var/ossec/etc/authd.pass
chown root:wazuh /var/ossec/etc/authd.pass; chmod 0640 /var/ossec/etc/authd.pass
# A slow (for example emulated) manager can report a daemon still starting;
# wait for the daemons the test needs instead of trusting the exit status.
/var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
for _ in $(seq 1 60); do
    st="$(/var/ossec/bin/wazuh-control status 2>/dev/null || true)"
    if grep -q 'wazuh-analysisd is running' <<< "${st}" && grep -q 'wazuh-remoted is running' <<< "${st}" &&
       grep -q 'wazuh-authd is running' <<< "${st}"; then exit 0; fi
    sleep 5
done
echo "the test manager did not start" >&2
/var/ossec/bin/wazuh-control status >&2 || true
exit 1
EOS

# ------------------------------------------------------------ install.sh --
log "creating the capture veth pair"
ip link del zp-cap0 >/dev/null 2>&1 || true
ip link add zp-cap0 type veth peer name zp-cap1
ip link set zp-cap1 up

log "running install.sh in ${IMAGE}"
docker run -d --name "${NODE}" --network host --cap-add NET_ADMIN --cap-add NET_RAW \
    "${IMAGE}" sleep infinity >/dev/null
node bash -c 'apt-get update -q >/dev/null && apt-get install -y -q --no-install-recommends ca-certificates >/dev/null'
if [[ -n "${BUILD_CA:-}" ]]; then
    docker cp "${BUILD_CA}" "${NODE}:/usr/local/share/ca-certificates/test-proxy.crt"
    node update-ca-certificates >/dev/null 2>&1
fi
# No systemd in a container: a stand-in systemctl records what install.sh asks
# for and reports every unit as inactive. dpkg-divert keeps it in place if a
# package installs systemd.
# shellcheck disable=SC2016  # expanded inside the container, not here
node bash -c 'mkdir -p /run/systemd/system && cat > /usr/local/sbin/systemctl <<"EOF"
#!/bin/sh
echo "systemctl $*" >> /tmp/systemctl.log
case "$1" in is-active|is-enabled) exit 3 ;; esac
exit 0
EOF
chmod 0755 /usr/local/sbin/systemctl
dpkg-divert --quiet --local --rename --add /usr/bin/systemctl
ln -sf /usr/local/sbin/systemctl /usr/bin/systemctl'
tar -C "$(dirname "${ROOT}")" --exclude=.git --exclude=tests/out -cf - "$(basename "${ROOT}")" |
    node bash -c 'mkdir -p /root/src && tar -C /root/src -xf -'

node bash -c "cd /root/src/$(basename "${ROOT}") && ./install.sh" >/dev/null 2>&1 || true   # first run writes the example
node bash -s "${PASS}" <<'EOS'
set -euo pipefail
cat > /etc/zeek-pinode/zeek-pinode.conf <<EOF
ZEEK_INTERFACES=zp-cap0
ZEEK_LOCAL_NETS=192.168.10.0/24
ZEEK_SENSOR_NAME=zeek-pinode-test
ZEEK_CLIENT=TEST
ZEEK_INTEL_SYNC=no
ZEEK_SHIP_REJECTED=yes
WAZUH_MANAGER=127.0.0.1
WAZUH_AGENT_GROUPS=default
EOF
umask 077
printf '%s\n' "$1" > /etc/zeek-pinode/wazuh-registration.pass
EOS
node bash -c "cd /root/src/$(basename "${ROOT}") && ./install.sh --no-start" > "${OUT}/install.log" 2>&1 ||
    { tail -n 30 "${OUT}/install.log" >&2; log "FAIL: install.sh"; exit 1; }
log "install.sh completed ($(grep -c '\[install\]' "${OUT}/install.log") steps logged)"

# -------------------------------------------------- the units, by hand --
log "starting Zeek and the agent as the units would"
node bash <<'EOS'
set -euo pipefail
as_zeek() { setpriv --reuid=zeek --regid=zeek --init-groups "$@"; }
/opt/zeek-pinode/bin/zeek-pinode-nic-tune                       # zeek-nic-tune.service
/opt/zeek-pinode/bin/zeek-pinode-configure                      # zeek.service ExecStartPre (+)
cd /                                                            # zeek.service ExecStart, as zeek with ambient caps
setpriv --reuid=zeek --regid=zeek --init-groups --inh-caps=+net_raw,+net_admin \
        --ambient-caps=+net_raw,+net_admin /opt/zeek/bin/zeekctl deploy >/dev/null
as_zeek /opt/zeek-pinode/bin/zeek-pinode-touch-logs             # ExecStartPost
as_zeek /opt/zeek-pinode/bin/zeek-pinode-health || true         # ExecStartPost
/var/ossec/bin/wazuh-control start >/dev/null                   # wazuh-agent.service
EOS
for _ in $(seq 1 30); do
    node grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null && break
    sleep 5
done
node grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state ||
    { node tail -n 20 /var/ossec/logs/ossec.log >&2; log "FAIL: the agent did not connect"; exit 1; }
log "agent connected; Zeek: $(node setpriv --reuid=zeek --regid=zeek --init-groups /opt/zeek/bin/zeekctl status | awk 'NR > 1 {print $1 " " $2 " " $4}' | paste -sd, -)"

log "seeding intel files from ${RULES_REPO}/lists"
tar -C "${RULES_REPO}" -cf - lists | node setpriv --reuid=zeek --regid=zeek --init-groups tar -C /tmp -xf -
node setpriv --reuid=zeek --regid=zeek --init-groups /opt/zeek-pinode/bin/zeek-pinode-intel-sync --source /tmp/lists
sleep 10

# ----------------------------------------------------------------- traffic --
log "replaying the test capture"
python3 -I "${ROOT}/tests/gen-test-pcap.py" "${OUT}/test.pcap"
tcpreplay -q -i zp-cap1 --mbps 5 "${OUT}/test.pcap" >/dev/null

EXPECTED=(
    132704 "rejected connections from one source"
    150000 "internet host reached an administrative service"
    150001 "internal host used SMB towards the internet"
    150004 "cleartext service"
    150011 "NXDOMAIN burst (DGA)"
    150012 "long DNS name"
    150020 "Log4Shell in URL"
    150021 "Log4Shell in User-Agent"
    150022 "executable fetched by IP address"
    150030 "DNS over HTTPS"
    150041 "executable download"
    150051 "UKCD::Port_Scan notice"
    150065 "UKCD::DNS_Tunnelling notice"
    150077 "intel: connection to a listed address"
    150078 "intel: listed domain looked up"
    150079 "intel: listed attacker connected in"
    150085 "cleartext FTP login"
    150088 "default SNMP community"
    150090 "RDP session"
)

# Zeek raises the scan and tunnelling notices when its 5-minute counting
# interval ends, so wait up to 8 minutes for every expected alert.
log "waiting for the alerts (up to 8 minutes)"
for _ in $(seq 1 48); do
    sleep 10
    docker exec "${MANAGER}" cat /var/ossec/logs/alerts/alerts.json > "${OUT}/alerts.json"
    missing=0
    for ((i = 0; i < ${#EXPECTED[@]}; i += 2)); do
        grep -q "\"id\":\"${EXPECTED[i]}\"" "${OUT}/alerts.json" || { missing=1; break; }
    done
    (( missing == 0 )) && break
done

# ------------------------------------------------------------------ check --
fail=0
for ((i = 0; i < ${#EXPECTED[@]}; i += 2)); do
    if grep -q "\"id\":\"${EXPECTED[i]}\"" "${OUT}/alerts.json"; then
        printf '  PASS %s %s\n' "${EXPECTED[i]}" "${EXPECTED[i + 1]}"
    else
        printf '  FAIL %s %s\n' "${EXPECTED[i]}" "${EXPECTED[i + 1]}"; fail=1
    fi
done
node tail -n 1 /opt/zeek/logs/zeek_health.log > "${OUT}/health.json"
log "health line: $(cat "${OUT}/health.json")"

if (( fail == 0 )); then log "all checks passed on ${IMAGE}"; else log "some checks FAILED; alerts are in ${OUT}/alerts.json"; fi
exit "${fail}"
