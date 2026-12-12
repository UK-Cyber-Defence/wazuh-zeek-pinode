#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek Pi node: installer and end-to-end test
# -----------------------------------------------------------------------------
#  Usage : sudo tests/run-tests.sh /path/to/UK-Cyber-Defence/wazuh [OS]
#                                   [--no-manager] [--keep]
#
#    OS            ubuntu (Ubuntu 26.04, the default) or debian (Debian 13,
#                  the base of Raspberry Pi OS)
#    --no-manager  run no test manager: check Zeek's own output instead of
#                  the alerts (for hosts where the manager image cannot run,
#                  such as arm64 CI runners)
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
#  Wazuh publishes no arm64 manager image and under emulation the amd64 one
#  will not restart, so on arm64 use --no-manager: it checks the agent's
#  configuration, Zeek's records and the agent's log files instead of the
#  alerts, which CI checks on amd64. MANAGER_PLATFORM=linux/<arch> picks the
#  manager image's platform where another one does work.
#  Behind a TLS-inspecting proxy set BUILD_CA=/path/to/ca.pem; it is added to
#  the test container's trust store only.
#
#  ICS_BUNDLE=/path/to/zeek-pinode-ics_<zeek>_<os>_<arch>.tar.gz runs the same
#  test with ZEEK_ICS=yes and the ICS parsers installed from that bundle (one
#  just built by tools/build-ics-bundle.sh for the same OS and architecture;
#  its SHA-256 is read from the .sha256 file beside it). It then also checks
#  that Zeek loaded the parsers, that the Modbus and DNP3 records now come
#  from them, and that the health record says the parsers are on.
#
#  UPGRADE_FROM=<git ref> first installs and starts the sensor as it was at
#  that commit or tag (the previous release), with the settings that release
#  knew, and then installs this tree over it as an operator would, before
#  the same test. It needs the repository's history (a full clone).
#
#  ICS_PINNED=yes does the same with the bundle the repository pins for the
#  test sensor (lib/ics-bundles.conf): install.sh downloads it, as it does on
#  a real sensor. If no bundle is pinned for the Zeek version the sensor
#  gets, the test stops with exit status 77 and tests nothing.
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
NO_MANAGER=0
for a in "${@:2}"; do
    case "${a}" in
        ubuntu|debian) OS="${a}" ;;
        --keep) KEEP=1 ;;
        --no-manager) NO_MANAGER=1 ;;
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
ICS_BUNDLE="${ICS_BUNDLE:-}"
ICS_ARGS=""
if [[ -n "${ICS_BUNDLE}" ]]; then
    [[ -f "${ICS_BUNDLE}" && -f "${ICS_BUNDLE}.sha256" ]] || { echo "ICS_BUNDLE: ${ICS_BUNDLE} and its .sha256 file are needed" >&2; exit 2; }
    ICS_SHA="$(cut -d' ' -f1 "${ICS_BUNDLE}.sha256")"
    [[ "${ICS_SHA}" =~ ^[0-9a-f]{64}$ ]] || { echo "ICS_BUNDLE: ${ICS_BUNDLE}.sha256 holds no SHA-256" >&2; exit 2; }
    ICS_ARGS="--ics-bundle /root/ics-bundle.tar.gz --ics-sha256 ${ICS_SHA}"
fi
UPGRADE_FROM="${UPGRADE_FROM:-}"
if [[ -n "${UPGRADE_FROM}" ]]; then
    git -C "${ROOT}" -c safe.directory="${ROOT}" rev-parse --verify --quiet "${UPGRADE_FROM}^{commit}" >/dev/null ||
        { echo "UPGRADE_FROM: ${UPGRADE_FROM} is not a commit in this repository (a full clone is needed)" >&2; exit 2; }
fi
ICS_PINNED="${ICS_PINNED:-}"
[[ -z "${ICS_PINNED}" || ( "${ICS_PINNED}" == yes && -z "${ICS_BUNDLE}" ) ]] || { echo "ICS_PINNED is yes or unset, and not used with ICS_BUNDLE" >&2; exit 2; }
# The ICS parsers are part of this run.
ICS_ON="${ICS_BUNDLE:+yes}${ICS_PINNED:+yes}"

log() { printf '%s [run-tests] %s\n' "$(date -u '+%H:%M:%SZ')" "$*" >&2; }
node() { docker exec -i "${NODE}" "$@"; }

# shellcheck disable=SC2317,SC2329  # called by the EXIT trap
cleanup() {
    (( KEEP )) && { log "--keep: leaving the test containers and veth pair"; return; }
    docker rm -f "${NODE}" "${MANAGER}" >/dev/null 2>&1 || true
    ip link del zp-cap0 >/dev/null 2>&1 || true
}
# shellcheck disable=SC2317,SC2329  # called by the EXIT trap
stop_pulse() { [[ -z "${PULSE_PID:-}" ]] || kill "${PULSE_PID}" >/dev/null 2>&1 || true; }
trap 'stop_pulse; cleanup' EXIT
mkdir -p "${OUT}"

# ----------------------------------------------- a stand-in for Pulse --
# The sensor is enrolled with it by install.sh and reports to it once Zeek
# runs (tests/pulse-mock.py; tests/sync-tests.sh tests the agent itself).
readonly PULSE_DIR="${OUT}/pulse" PULSE_PORT=18443 PULSE_CODE="TESTTESTTESTTEST"
rm -rf -- "${PULSE_DIR}"; mkdir -p "${PULSE_DIR}"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout "${PULSE_DIR}/key.pem" -out "${PULSE_DIR}/cert.pem" >/dev/null 2>&1 ||
    { echo "cannot make a certificate for the stand-in for Pulse (is openssl installed?)" >&2; exit 2; }
printf '[{"name":"zeek-pinode-test","client":"TEST","code_sha256":"%s"}]\n' \
    "$(printf '%s' "${PULSE_CODE}" | sha256sum | cut -d' ' -f1)" > "${PULSE_DIR}/sensors.json"
python3 -I "${ROOT}/tests/pulse-mock.py" --dir "${PULSE_DIR}" --port "${PULSE_PORT}" \
    --cert "${PULSE_DIR}/cert.pem" --key "${PULSE_DIR}/key.pem" &
PULSE_PID=$!
for _ in $(seq 1 50); do [[ -e "${PULSE_DIR}/ready" ]] && break; sleep 0.1; done
[[ -e "${PULSE_DIR}/ready" ]] || { echo "the stand-in for Pulse did not start" >&2; exit 2; }

# ---------------------------------------------------------------- manager --
docker rm -f "${MANAGER}" "${NODE}" >/dev/null 2>&1 || true
if (( ! NO_MANAGER )); then
log "starting a test Wazuh manager ${WAZUH_VERSION}"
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
# The test capture's domain controller (tests/gen-test-pcap.py), for the
# rules that depend on which hosts are domain controllers.
# Only a ruleset from before site roles moved to the sensor has this list;
# later ones read the role from the record (ZEEK_DOMAIN_CONTROLLERS below).
if [[ -f /var/ossec/etc/lists/zeek-domain-controllers ]]; then
    printf '192.168.10.5:test domain controller\n' >> /var/ossec/etc/lists/zeek-domain-controllers
fi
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

fi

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
fi
# The sensor trusts the stand-in for Pulse as it would trust Pulse's own
# certificate: through the system's trust store.
docker cp "${PULSE_DIR}/cert.pem" "${NODE}:/usr/local/share/ca-certificates/pulse-test.crt"
node update-ca-certificates >/dev/null 2>&1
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
if [[ -n "${ICS_BUNDLE}" ]]; then
    docker cp "${ICS_BUNDLE}" "${NODE}:/root/ics-bundle.tar.gz"
    log "ZEEK_ICS=yes with the parsers from $(basename "${ICS_BUNDLE}")"
fi
[[ -z "${ICS_PINNED}" ]] || log "ZEEK_ICS=yes with the bundle pinned in lib/ics-bundles.conf"
node bash -s "${PASS}" "${ICS_ON}" <<'EOS'
set -euo pipefail
cat > /etc/zeek-pinode/zeek-pinode.conf <<EOF
ZEEK_ICS=${2:-no}
ZEEK_INTERFACES=zp-cap0
ZEEK_LOCAL_NETS=192.168.10.0/24
ZEEK_SENSOR_NAME=zeek-pinode-test
ZEEK_CLIENT=TEST
ZEEK_INTEL_SYNC=no
ZEEK_SHIP_REJECTED=yes
ZEEK_DHCP_SERVERS=192.168.10.1
ZEEK_DOMAIN_CONTROLLERS=192.168.10.5
ZEEK_ICS_MASTERS=192.168.10.61,192.168.99.0/24
ZEEK_APPROVED_INBOUND_HOSTS=192.168.10.11
ZEEK_OT_NETS=192.168.10.0/24
ZEEK_FIRST_SEEN_LEARN_DAYS=0
# The first release's default list, as an upgraded sensor still has it:
# it must be read as "default", or the ICS and Windows alerts fail.
WAZUH_LOGS=notice intel conn_wazuh files_wazuh dns http ssl ssh ftp snmp rdp software smb_mapping capture_loss reporter
WAZUH_MANAGER=127.0.0.1
WAZUH_AGENT_GROUPS=default
EOF
umask 077
printf '%s\n' "$1" > /etc/zeek-pinode/wazuh-registration.pass
EOS
node bash -c "umask 077; printf '%s\n' '${PULSE_CODE}' > /root/pulse-code"
readonly PULSE_ARGS="--pulse-url https://localhost:${PULSE_PORT} --pulse-code-file /root/pulse-code"
if [[ -n "${UPGRADE_FROM}" ]]; then
    log "installing the previous release (${UPGRADE_FROM}) first"
    git -C "${ROOT}" -c safe.directory="${ROOT}" archive --prefix=previous/ "${UPGRADE_FROM}" | node tar -C /root/src -xf -
    node bash <<'EOS' > "${OUT}/install-previous.log" 2>&1 || { tail -n 30 "${OUT}/install-previous.log" >&2; log "FAIL: the previous release did not install and start"; exit 1; }
set -euo pipefail
# The previous release refuses settings it does not know: give it only its own.
cp /etc/zeek-pinode/zeek-pinode.conf /root/full.conf
while IFS= read -r line; do
    key="${line%%=*}"
    if [[ "${line}" == \#* || -z "${line}" ]] || grep -q "^ *\[${key}\]=" /root/src/previous/lib/common.sh; then printf '%s\n' "${line}"; fi
done < /root/full.conf > /etc/zeek-pinode/zeek-pinode.conf
cd /root/src/previous && ./install.sh --no-start
as_zeek() { setpriv --reuid=zeek --regid=zeek --init-groups "$@"; }
/opt/zeek-pinode/bin/zeek-pinode-nic-tune
/opt/zeek-pinode/bin/zeek-pinode-configure
cd /
setpriv --reuid=zeek --regid=zeek --init-groups --inh-caps=+net_raw,+net_admin \
        --ambient-caps=+net_raw,+net_admin /opt/zeek/bin/zeekctl deploy ||
    { /opt/zeek/bin/zeekctl diag 2>&1 | tail -n 30; exit 1; }
as_zeek /opt/zeek-pinode/bin/zeek-pinode-touch-logs
as_zeek /opt/zeek-pinode/bin/zeek-pinode-health || true
tail -n 1 /opt/zeek/logs/zeek_health.log
cp /root/full.conf /etc/zeek-pinode/zeek-pinode.conf
EOS
    tail -n 1 "${OUT}/install-previous.log" | grep -q '"health":"ok"' ||
        { tail -n 5 "${OUT}/install-previous.log" >&2; log "FAIL: the previous release is not healthy before the upgrade"; exit 1; }
    log "the previous release is installed, running and healthy"
fi
node bash -c "cd /root/src/$(basename "${ROOT}") && ./install.sh --no-start ${ICS_ARGS} ${PULSE_ARGS}" > "${OUT}/install.log" 2>&1 ||
    { tail -n 30 "${OUT}/install.log" >&2; log "FAIL: install.sh"; exit 1; }
log "install.sh completed ($(grep -c '\[install\]' "${OUT}/install.log") steps logged)"
want_version="$(cat "${ROOT}/VERSION")"
[[ "$(node cat /opt/zeek-pinode/VERSION)" == "${want_version}" ]] || { log "FAIL: /opt/zeek-pinode/VERSION is not ${want_version}"; exit 1; }
if [[ -n "${UPGRADE_FROM}" ]]; then
    if ! grep -q "installing zeek-pinode ${want_version} (replacing " "${OUT}/install.log" || grep -q "(replacing nothing)" "${OUT}/install.log"; then
        log "FAIL: install.sh did not see the previous installation"; exit 1
    fi
    log "upgraded to ${want_version}: $(grep -o "(replacing [^)]*)" "${OUT}/install.log")"
fi
if [[ -n "${ICS_PINNED}" ]]; then
    zeek_version="$(node /opt/zeek/bin/zeek --version | sed -n 's/.*version \([0-9][0-9.]*[0-9]\).*/\1/p')"
    if ! node /opt/zeek-pinode/bin/zeek-pinode-ics-install --has-bundle "${zeek_version}"; then
        log "SKIPPED: no ICS bundle is pinned for Zeek ${zeek_version} on ${IMAGE} ($(node uname -m)); nothing was tested"
        exit 77
    fi
fi
if [[ -n "${ICS_ON}" ]]; then
    node /opt/zeek-pinode/bin/zeek-pinode-ics-install --check ||
        { grep -i 'ics' "${OUT}/install.log" | tail -n 20 >&2; log "FAIL: install.sh did not install the ICS parsers"; exit 1; }
    node bash -c 'apt-mark showhold | grep -q "^zeek-.*-core$"' || { log "FAIL: Zeek is not held at the parsers' version"; exit 1; }
    # Counted from the installer's record: "zeek -N" lists only those parsers
    # that are compiled plugins, which is fewer than are installed.
    # shellcheck disable=SC2016  # a dpkg-query format, not a shell expansion
    log "ICS parsers installed: $(node grep -c '^icsnpp-' /opt/zeek-pinode/ics-installed); Zeek held at $(node dpkg-query -W -f '${Version}' zeek-9.0-core)"
fi

# -------------------------------------------------- the units, by hand --
log "starting Zeek and the agent as the units would"
node bash <<'EOS' || { log "FAIL: Zeek did not start (output above)"; exit 1; }
set -euo pipefail
as_zeek() { setpriv --reuid=zeek --regid=zeek --init-groups "$@"; }
/opt/zeek-pinode/bin/zeek-pinode-nic-tune                       # zeek-nic-tune.service
/opt/zeek-pinode/bin/zeek-pinode-configure                      # zeek.service ExecStartPre (+)
cd /                                                            # zeek.service ExecStart, as zeek with ambient caps
setpriv --reuid=zeek --regid=zeek --init-groups --inh-caps=+net_raw,+net_admin \
        --ambient-caps=+net_raw,+net_admin /opt/zeek/bin/zeekctl deploy > /tmp/deploy.log 2>&1 ||
    { tail -n 20 /tmp/deploy.log >&2; exit 1; }
as_zeek /opt/zeek-pinode/bin/zeek-pinode-touch-logs             # ExecStartPost
as_zeek /opt/zeek-pinode/bin/zeek-pinode-health || true         # ExecStartPost
EOS
if (( NO_MANAGER )); then
    # With no manager to enrol with, the agent cannot start; test its
    # configuration instead.
    node bash -c '/var/ossec/bin/wazuh-agentd -t && /var/ossec/bin/wazuh-logcollector -t && /var/ossec/bin/wazuh-modulesd -t' >/dev/null 2>&1 ||
        { log "FAIL: the agent configuration does not pass its own test"; exit 1; }
    log "agent configuration valid (no manager to connect to)"
else
    node /var/ossec/bin/wazuh-control start >/dev/null          # wazuh-agent.service
fi
if (( ! NO_MANAGER )); then
    for _ in $(seq 1 30); do
        node grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null && break
        sleep 5
    done
    node grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state ||
        { node tail -n 20 /var/ossec/logs/ossec.log >&2; log "FAIL: the agent did not connect"; exit 1; }
    log "agent connected"
fi
log "Zeek: $(node setpriv --reuid=zeek --regid=zeek --init-groups /opt/zeek/bin/zeekctl status | awk 'NR > 1 {print $1 " " $2 " " $4}' | paste -sd, -) on $(node uname -m)"

log "seeding intel files from ${RULES_REPO}/lists"
tar -C "${RULES_REPO}" -cf - lists | node setpriv --reuid=zeek --regid=zeek --init-groups tar -C /tmp -xf -
node setpriv --reuid=zeek --regid=zeek --init-groups /opt/zeek-pinode/bin/zeek-pinode-intel-sync --source /tmp/lists
sleep 10

# ----------------------------------------------------------------- traffic --
log "replaying the test capture"
python3 -I "${ROOT}/tests/gen-test-pcap.py" "${OUT}/test.pcap"
tcpreplay -q -i zp-cap1 --mbps 5 "${OUT}/test.pcap" >/dev/null

if (( NO_MANAGER )); then
    # Without the ICS parsers the sensor words these two details itself. With
    # them the details are the parsers' own wording, so only the operation
    # is checked, and that the parsers' own logs were written.
    MODBUS_LISTEN_ONLY='"ics_detail":"Force Listen Only Mode"'
    DNP3_OPERATE='"ics_detail":"CROB index 3 Latch On"'
    if [[ -n "${ICS_ON}" ]]; then
        MODBUS_LISTEN_ONLY='"ics_operation":"DIAGNOSTICS"'
        DNP3_OPERATE='"ics_operation":"DIRECT_OPERATE"'
    fi
    # Zeek's own records, one per detection the rules use: log, text, what.
    EXPECTED=(
        conn_wazuh.log '"ukcd_reason":"rejected"' "rejected connections recorded"
        conn_wazuh.log '"ukcd_reason":"inbound_admin_service"' "internet host reached an administrative service"
        conn_wazuh.log '"ukcd_reason":"outbound_risky_service"' "internal host used SMB towards the internet"
        conn_wazuh.log '"ukcd_reason":"cleartext_service"' "cleartext service"
        dns.log '"rcode_name":"NXDOMAIN"' "NXDOMAIN lookups"
        http.log 'jndi:ldap' "Log4Shell request"
        files_wazuh.log '"mime_type":"application/x-dosexec"' "executable download"
        ssl.log '"server_name":"dns.google"' "DNS over HTTPS"
        notice.log '"note":"UKCD::Port_Scan"' "UKCD::Port_Scan notice"
        notice.log '"note":"UKCD::DNS_Tunnelling"' "UKCD::DNS_Tunnelling notice"
        intel.log '"seen.where":"Conn::IN_RESP"' "intel: connection to a listed address"
        intel.log '"seen.where":"DNS::IN_REQUEST"' "intel: listed domain looked up"
        intel.log '"seen.where":"Conn::IN_ORIG"' "intel: listed attacker connected in"
        ftp.log '"user":"backup"' "cleartext FTP login"
        snmp.log '"community":"public"' "default SNMP community"
        rdp.log '"_client":"TEST"' "RDP session, with the sensor's log fields"
        conn_wazuh.log '"ukcd_reason":"outbound_tunnel_service"' "SSH to the internet on port 443"
        files_wazuh.log '"filename":"invoice-2291.pdf"' "executable disguised as a PDF"
        http.log 'sqlmap/' "web attack tool"
        http.log 'CertUtil URL Agent' "certutil download"
        notice.log '"note":"UKCD::Remote_Access_Tool"' "remote access tool"
        notice.log '"note":"UKCD::Tunnel_Service"' "tunnelling service"
        notice.log '"note":"UKCD::File_Sharing_Service"' "file-sharing site"
        notice.log 'Cryptocurrency mining' "mining pool sign-in"
        notice.log '"note":"UKCD::LDAP_Cleartext_Bind"' "LDAP password in clear"
        notice.log '"note":"UKCD::SMBv1_In_Use"' "SMB version 1 accepted"
        notice.log '"note":"UKCD::Unknown_DHCP_Server"' "rogue DHCP server"
        dce_rpc_wazuh.log '"operation":"DRSGetNCChanges"' "DCSync call"
        dce_rpc_wazuh.log '"operation":"BaseRegSaveKey"' "registry hive saved"
        dce_rpc_wazuh.log '"operation":"EfsRpcOpenFileRaw"' "PetitPotam call"
        dce_rpc_wazuh.log '"operation":"CreateServiceW"' "service created over RPC"
        dce_rpc_wazuh.log '"operation":"SchRpcRegisterTask"' "scheduled task registered over RPC"
        dce_rpc_wazuh.log '"operation":"ExecMethod"' "WMI method executed"
        dce_rpc_wazuh.log '"operation":"IsPathSupported"' "ShadowCoerce call"
        dce_rpc_wazuh.log '"operation":"RpcRemoteFindFirstPrinterChangeNotificationEx"' "PrinterBug call"
        dce_rpc_wazuh.log '"operation":"RpcAddPrinterDriverEx"' "printer driver installed over RPC"
        dce_rpc_wazuh.log '"operation":"NetrServerAuthenticate3"' "Netlogon authentications"
        kerberos_wazuh.log '"error_msg":"KDC_ERR_PREAUTH_FAILED"' "Kerberos pre-authentication failures"
        kerberos_wazuh.log '"error_msg":"KDC_ERR_C_PRINCIPAL_UNKNOWN"' "Kerberos requests for unknown accounts"
        kerberos_wazuh.log '"error_msg":"KDC_ERR_CLIENT_REVOKED"' "Kerberos sign-in to a locked-out account"
        kerberos_wazuh.log '"cipher":"rc4-hmac"' "Kerberos service tickets with RC4"
        ics_wazuh.log '"ics_operation":"WRITE_SINGLE_REGISTER"' "ICS: Modbus register write"
        ics_wazuh.log '"ics_direction":"inbound"' "ICS: operation from the internet"
        ics_wazuh.log '"ics_category":"discovery"' "ICS: device identification"
        ics_wazuh.log "${MODBUS_LISTEN_ONLY}" "ICS: Modbus forced listen-only"
        ics_wazuh.log '"ics_status":"ILLEGAL_FUNCTION"' "ICS: Modbus exception"
        ics_wazuh.log "${DNP3_OPERATE}" "ICS: DNP3 direct operate"
        ics_wazuh.log '"ics_operation":"COLD_RESTART"' "ICS: DNP3 cold restart"
        ics_wazuh.log '"ics_operation":"DEVICE_RESTART"' "ICS: DNP3 restart reported"
        ics_wazuh.log '"ics_category":"auth_failure"' "ICS: MQTT sign-in refused"
        notice.log '"note":"UKCD::New_OT_Device"' "first sighting: new device"
        notice.log '"note":"UKCD::New_ICS_Peer"' "first sighting: new industrial peer"
        notice.log '"note":"UKCD::New_ICS_Operation"' "first sighting: new industrial operation"
    )
    if [[ -n "${ICS_ON}" ]]; then
        EXPECTED+=(
            modbus_detailed.log '"func":"WRITE_SINGLE_REGISTER"' "ICS parsers: Modbus detail log written"
            dnp3_control.log '"function_code":"DIRECT_OPERATE"' "ICS parsers: DNP3 control log written"
        )
    fi
    found() { node grep -qF -- "$2" "/opt/zeek/logs/current/$1" 2>/dev/null; }

    # Zeek raises the scan and tunnelling notices when its 5-minute counting
    # interval ends, so wait up to 8 minutes for every expected record.
    log "waiting for Zeek's records (up to 8 minutes)"
    for _ in $(seq 1 48); do
        sleep 10
        missing=0
        for ((i = 0; i < ${#EXPECTED[@]}; i += 3)); do
            found "${EXPECTED[i]}" "${EXPECTED[i + 1]}" || { missing=1; break; }
        done
        (( missing == 0 )) && break
    done

    fail=0
    for ((i = 0; i < ${#EXPECTED[@]}; i += 3)); do
        if found "${EXPECTED[i]}" "${EXPECTED[i + 1]}"; then
            printf '  PASS %-16s %s\n' "${EXPECTED[i]}" "${EXPECTED[i + 2]}"
        else
            printf '  FAIL %-16s %s\n' "${EXPECTED[i]}" "${EXPECTED[i + 2]}"; fail=1
        fi
    done
    # Every log the agent is configured to read exists for it to open.
    # shellcheck disable=SC2016  # expanded inside the container
    if node bash -c 'for f in $(grep -o "/opt/zeek/logs/current/[a-z_]*\.log" /var/ossec/etc/ossec.conf); do [[ -e "$f" ]] || exit 1; done'; then
        printf '  PASS %-16s %s\n' "agent" "every log in the agent configuration exists"
    else
        printf '  FAIL %-16s %s\n' "agent" "every log in the agent configuration exists"; fail=1
    fi
else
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
        150005 "SSH to the internet on port 443 (tunnel)"
        150026 "web attack tool from the internet"
        150027 "web attack tool from an internal host"
        150028 "certutil download"
        150044 "executable disguised as a PDF"
        150071 "remote access tool (AnyDesk)"
        150072 "tunnelling service (ngrok)"
        150073 "file-sharing site (MEGA)"
        150074 "cryptocurrency mining pool sign-in"
        150094 "RDP password guessing"
        150110 "DCSync from a host that is not a domain controller"
        150111 "service created over RPC"
        150112 "scheduled task registered over RPC"
        150113 "registry hive saved over remote registry"
        150114 "WMI method executed remotely"
        150121 "Kerberoasting: RC4 service tickets"
        150123 "Kerberos password guessing or spraying"
        150125 "Kerberos account name guessing"
        150126 "Kerberos sign-in to a locked-out account"
        150130 "coerced authentication (PetitPotam)"
        150131 "coerced authentication (ShadowCoerce)"
        150132 "coerced authentication of a domain controller (PrinterBug)"
        150133 "printer driver installed over RPC (PrintNightmare)"
        150135 "Zerologon: burst of Netlogon authentications"
        150136 "LDAP password in clear"
        150137 "SMB version 1 accepted"
        150138 "rogue DHCP server"
        150200 "ICS: Modbus write from the internet"
        150201 "ICS: Modbus write to the internet"
        150208 "ICS: device identification by an unapproved host"
        150213 "ICS: Modbus write by an unapproved host"
        150218 "ICS: DNP3 direct operate by an unapproved host"
        150223 "ICS: Modbus listen-only and DNP3 cold restart by an unapproved host"
        150242 "ICS: MQTT broker refused a sign-in"
        150255 "ICS: DNP3 outstation reports a restart"
        150139 "first sighting: new device on the plant network"
        150140 "first sighting: new pair of hosts on an industrial service"
        150141 "first sighting: first write between two hosts"
        150142 "first sighting: first restart between two hosts"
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
fi

# The report to Pulse: enrolled by install.sh, sent as zeek-sync as the
# timer would send it, and read here from what the stand-in received.
node /opt/zeek-pinode/bin/zeek-pinode-sync checkin --now > "${OUT}/sync.log" 2>&1 || true
pulse_check() {   # $1 = description, $2 = a Python expression over d, the sensor's record at the stand-in
    if python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))[0]; sys.exit(0 if eval(sys.argv[2], {"d": d}) else 1)' \
            "${PULSE_DIR}/sensors.json" "$2" 2>/dev/null; then
        printf '  PASS %-16s %s\n' "pulse" "$1"
    else
        printf '  FAIL %-16s %s\n' "pulse" "$1"; fail=1
    fi
}
pulse_check "install.sh enrolled the sensor" 'd.get("status") == "active" and d["software"]["edition"] == "pinode"'
pulse_check "enrolment reported the site's settings" 'd["settings"]["ZEEK_DOMAIN_CONTROLLERS"] == ["192.168.10.5"] and d["settings"]["ZEEK_LOCAL_NETS"] == ["192.168.10.0/24"]'
pulse_check "the report carries the sensor's health" 'd["last_checkin"]["health"]["health"] == "ok"'
pulse_check "the report carries the release and Zeek version" "d[\"last_checkin\"][\"software\"][\"version\"] == \"$(cat "${ROOT}/VERSION")\" and d[\"last_checkin\"][\"software\"][\"zeek\"].startswith(\"9.\")"
pulse_check "the report names the capture interface" 'd["last_checkin"]["capture"]["interfaces"] == ["zp-cap0"]'
if node test "$(node stat -c '%a %U' /var/lib/zeek-pinode/sync/key.pem 2>/dev/null)" = "400 zeek-sync" && ! node test -e /root/pulse-code; then
    printf '  PASS %-16s %s\n' "pulse" "the key belongs to zeek-sync alone and the used code is gone"
else
    printf '  FAIL %-16s %s\n' "pulse" "the key belongs to zeek-sync alone and the used code is gone"; fail=1
fi

# Site roles: the sensor marks each record the rules grade with the role its
# own settings give the hosts. Checked in Zeek's logs, with or without a
# manager: log, then every text one record must hold.
role_check() {   # $1 = description, $2 = log, rest = texts that one line must all contain
    # Zeek moves its logs out of "current" on the hour, so a test that runs
    # across the hour finds the records in the day's archive instead.
    local what="$1" file="${2%.log}"; shift 2
    # shellcheck disable=SC2016  # expanded inside the container
    if node sh -c 'n=$1; shift
                   out=$( { zcat -f /opt/zeek/logs/2*/"$n".*.log.gz 2>/dev/null; cat "/opt/zeek/logs/current/$n.log" 2>/dev/null; } ) || true
                   for t in "$@"; do out=$(printf "%s\n" "$out" | grep -F -- "$t") || exit 1; done' sh "${file}" "$@" 2>/dev/null; then
        printf '  PASS %-16s %s\n' "site roles" "${what}"
    else
        printf '  FAIL %-16s %s\n' "site roles" "${what}"; fail=1
    fi
}
role_check "a write by the HMI is marked as a master's" ics_wazuh.log '"ics_src":"192.168.10.61"' '"ics_src_role":"master"'
role_check "a write by another host is marked as no role" ics_wazuh.log '"ics_src":"192.168.10.60"' '"ics_src_role":"none"'
role_check "a call to the domain controller is marked" dce_rpc_wazuh.log '"id.resp_h":"192.168.10.5"' '"orig_dc":"no"' '"resp_dc":"yes"'
role_check "a call to another server is marked" dce_rpc_wazuh.log '"id.resp_h":"192.168.10.10"' '"resp_dc":"no"'
role_check "inbound administration of the bastion is marked approved" conn_wazuh.log '"id.resp_h":"192.168.10.11"' '"resp_approved":"yes"'
role_check "inbound administration of another host is marked not approved" conn_wazuh.log '"ukcd_reason":"inbound_admin_service"' '"resp_approved":"no"'

node tail -n 1 /opt/zeek/logs/zeek_health.log > "${OUT}/health.json"
log "health line: $(cat "${OUT}/health.json")"
if grep -qF "\"version\":\"${want_version}\"" "${OUT}/health.json"; then
    printf '  PASS %-16s %s\n' "health" "the record carries version ${want_version}"
else
    printf '  FAIL %-16s %s\n' "health" "the record carries version ${want_version}"; fail=1
fi
ics_want="off"; [[ -n "${ICS_ON}" ]] && ics_want="on"
if grep -qF "\"ics_parsers\":\"${ics_want}\"" "${OUT}/health.json"; then
    printf '  PASS %-16s %s\n' "health" "ICS parsers reported as ${ics_want}"
else
    printf '  FAIL %-16s %s\n' "health" "ICS parsers reported as ${ics_want}"; fail=1
fi
if [[ -n "${ICS_ON}" ]]; then
    # Zeek itself, as it runs, has the parsers' analysers and wrote no errors about them.
    if node sh -c 'grep -q "@load packages" /opt/zeek/etc/zeek-pinode/ics-packages.zeek && ls /opt/zeek/logs/current/ | grep -Eq "^(modbus_detailed|dnp3_control)\.log$"'; then
        printf '  PASS %-16s %s\n' "ics-parsers" "Zeek loaded the parsers and wrote their logs"
    else
        printf '  FAIL %-16s %s\n' "ics-parsers" "Zeek loaded the parsers and wrote their logs"; fail=1
    fi
fi

# Zeek's own ports (its control port and, in a cluster, the ports its
# processes use between themselves) must be on the loopback address only.
# They are found by number, 27750 to 27799 and the metrics ports 9990 to
# 9999, because a container may not ask which process owns a socket.
zeek_listeners="$(node ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -E ':(277[5-9][0-9]|999[0-9])$' || true)"
if [[ -n "${zeek_listeners}" ]] && ! grep -qv -E '^(127\.0\.0\.1|\[::1\]):' <<< "${zeek_listeners}"; then
    printf '  PASS %-16s %s\n' "listening" "Zeek listens on the loopback address only ($(wc -l <<< "${zeek_listeners}") ports)"
else
    printf '  FAIL %-16s %s\n' "listening" "Zeek listens beyond the loopback address, or its ports could not be listed:"
    printf '       %s\n' "${zeek_listeners:-(none found)}" | sort -u
    fail=1
fi

# Automatic operating system updates: set up by install.sh from the default
# settings, then each setting changed and applied as an operator would. The
# daily run itself needs systemd and is not exercised here; what is checked
# is the configuration unattended-upgrades reads, and what the health record
# says. The tests are strings that os_check evaluates.
# shellcheck disable=SC2317,SC2329
osu() { node /opt/zeek-pinode/bin/zeek-pinode-os-updates "$@"; }
# shellcheck disable=SC2016,SC2317,SC2329
os_set() { node sh -c 'sed -i "/^OS_AUTO_/d" /etc/zeek-pinode/zeek-pinode.conf; for l in "$@"; do printf "%s\n" "$l" >> /etc/zeek-pinode/zeek-pinode.conf; done' sh "$@"; }
# shellcheck disable=SC2317,SC2329
os_health() { node setpriv --reuid=zeek --regid=zeek --init-groups /opt/zeek-pinode/bin/zeek-pinode-health >/dev/null 2>&1; node tail -n 1 /opt/zeek/logs/zeek_health.log; }
os_check() {   # $1 = description, $2 = a test that must succeed
    if eval "$2" >/dev/null 2>&1; then printf '  PASS %-16s %s\n' "os-updates" "$1"
    else printf '  FAIL %-16s %s\n' "os-updates" "$1"; fail=1; fi
}
# shellcheck disable=SC2034  # used in the strings os_check evaluates
readonly OS_CONF=/etc/apt/apt.conf.d/99zeek-pinode-auto-upgrades
# shellcheck disable=SC2016
os_check "install.sh set them up, and the health record says so" 'grep -q "automatic updates are on; the sensor restarts at 03:30" "${OUT}/install.log" && grep -qF "\"os_updates\":\"on\",\"reboot_required\":\"no\"" "${OUT}/health.json"'
# shellcheck disable=SC2016
os_check "apt is set to install updates daily and restart at 03:30" 'c="$(node apt-config dump)" && grep -qxF "APT::Periodic::Unattended-Upgrade \"1\";" <<< "$c" && grep -qxF "Unattended-Upgrade::Automatic-Reboot \"true\";" <<< "$c" && grep -qxF "Unattended-Upgrade::Automatic-Reboot-Time \"03:30\";" <<< "$c"'
# shellcheck disable=SC2016
os_check "unattended-upgrades accepts it, has origins to install from, and excludes Zeek and the agent" 'u="$(node unattended-upgrade --dry-run --debug 2>&1)" && grep -qE "^Allowed origins are: .*(Debian|Ubuntu)" <<< "$u" && grep -qx "Initial blacklist: zeek wazuh-agent" <<< "$u"'
# shellcheck disable=SC2016
os_check "apt's own timers were enabled" 'node grep -q "^systemctl enable --now apt-daily.timer apt-daily-upgrade.timer$" /tmp/systemctl.log'
# shellcheck disable=SC2016
os_check "a waiting restart is reported, and the sensor stays ok" 'node touch /run/reboot-required && h="$(os_health)" && node rm -f /run/reboot-required && grep -qF "\"reboot_required\":\"yes\"" <<< "$h" && grep -qF "\"health\":\"ok\"" <<< "$h"'
# shellcheck disable=SC2016
os_check "OS_AUTO_REBOOT=no stops the restart and keeps the updates" 'os_set OS_AUTO_REBOOT=no && osu && grep -qxF "Unattended-Upgrade::Automatic-Reboot \"false\";" <<< "$(node apt-config dump)" && [[ "$(osu --status)" == on ]]'
# shellcheck disable=SC2016
os_check "a time that is not a time is refused and changes nothing" 'os_set OS_AUTO_REBOOT=24:00 && ! osu && node grep -q "Automatic-Reboot \"false\"" "${OS_CONF}"'
# shellcheck disable=SC2016
os_check "OS_AUTO_UPDATES=no removes the apt file the sensor wrote, and the sensor stays ok" 'os_set OS_AUTO_UPDATES=no && osu && ! node test -e "${OS_CONF}" && h="$(os_health)" && grep -qF "\"os_updates\":\"off\"" <<< "$h" && grep -qF "\"health\":\"ok\"" <<< "$h"'
# shellcheck disable=SC2016
os_check "wanted but not in place is reported as degraded" 'os_set OS_AUTO_UPDATES=yes && h="$(os_health)" && grep -qF "\"health\":\"degraded\"" <<< "$h" && grep -qF "OS_AUTO_UPDATES=yes but automatic updates are not set up" <<< "$h"'
# shellcheck disable=SC2016
os_check "applying the settings again puts it back" 'osu && node test -e "${OS_CONF}" && h="$(os_health)" && grep -qF "\"os_updates\":\"on\"" <<< "$h" && grep -qF "\"health\":\"ok\"" <<< "$h"'

# The first-seen command, against the database Zeek is using. The tests are
# strings that fs_check evaluates, so their expansions are meant to be late.
# shellcheck disable=SC2317,SC2329
fs() { node /opt/zeek-pinode/bin/zeek-pinode-first-seen "$@"; }
fs_check() {   # $1 = description, $2 = a test that must succeed
    if eval "$2" >/dev/null 2>&1; then printf '  PASS %-16s %s\n' "first-seen" "$1"
    else printf '  FAIL %-16s %s\n' "first-seen" "$1"; fail=1; fi
}
# shellcheck disable=SC2016
fs_check "status reports what is known" 'grep -q "known    : [1-9]" <<< "$(fs status)"'
# shellcheck disable=SC2016
fs_check "list shows a device Zeek recorded" 'grep -q "^device 192.168.10.20 " <<< "$(fs list device)"'
# shellcheck disable=SC2016
fs_check "approve records an entry" 'grep -q "^approved" <<< "$(fs approve peer 502/tcp 192.168.10.250 192.168.10.20)" && grep -q "^peer 502/tcp 192.168.10.250 192.168.10.20 " <<< "$(fs list peer)"'
# shellcheck disable=SC2016
fs_check "forget removes it" 'grep -q "^forgot" <<< "$(fs forget --host 192.168.10.250)" && ! grep -q "192.168.10.250" <<< "$(fs list)"'
# shellcheck disable=SC2016
fs_check "the database still belongs to zeek" '[[ -z "$(node sh -c "find /var/lib/zeek-pinode/state ! -user zeek")" ]]'

# On failure, show what Zeek wrote and what the agent reported, so a
# failure in CI can be traced to the stage that lost the record.
diagnose() {
    log "diagnostics: the report to Pulse"
    cat "${OUT}/sync.log" >&2 2>/dev/null || true
    tail -n 3 "${PULSE_DIR}/requests.jsonl" 2>/dev/null | cut -c1-300 >&2 || true
    log "diagnostics: notices Zeek wrote, by type"
    node sh -c 'grep -ho "\"note\":\"[^\"]*\"" /opt/zeek/logs/current/notice.log | sort | uniq -c' >&2 || true
    log "diagnostics: dhcp.log"
    node sh -c 'tail -n 5 /opt/zeek/logs/current/dhcp.log 2>/dev/null || echo "(no dhcp.log)"' >&2 || true
    log "diagnostics: DHCP connections, weird.log and capture loss"
    node sh -c 'grep -hE "\"id\.(orig|resp)_p\":6[78]," /opt/zeek/logs/current/conn.log | tail -n 6; tail -n 8 /opt/zeek/logs/current/weird.log 2>/dev/null; tail -n 2 /opt/zeek/logs/current/capture_loss.log 2>/dev/null' >&2 || true
    log "diagnostics: ICS records and the logs Zeek wrote"
    # shellcheck disable=SC2016  # expanded inside the container
    node sh -c 'ls /opt/zeek/logs/current/; tail -n 25 /opt/zeek/logs/current/ics_wazuh.log 2>/dev/null; for f in modbus_detailed dnp3_control; do tail -n 4 "/opt/zeek/logs/current/$f.log" 2>/dev/null; done' >&2 || true
    log "diagnostics: Zeek reporter.log"
    node sh -c 'tail -n 10 /opt/zeek/logs/current/reporter.log 2>/dev/null' >&2 || true
    log "diagnostics: agent warnings and errors"
    node sh -c 'grep -E "WARNING|ERROR|queue is full" /var/ossec/logs/ossec.log | tail -n 15' >&2 || true
}
(( fail == 0 )) || diagnose

if (( fail == 0 )); then log "all checks passed on ${IMAGE} ($(node uname -m))"; else log "some checks FAILED; results are in ${OUT}"; fi
exit "${fail}"
