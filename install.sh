#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek Pi node: installer
# -----------------------------------------------------------------------------
#  Repository : UK-Cyber-Defence/wazuh-zeek-pinode
#  Target     : Raspberry Pi 4 or 5 (or Pi 500, CM4, CM5) running a 64-bit
#               operating system: Ubuntu Server 26.04 LTS, or Raspberry Pi OS
#               (Debian 13 "trixie") 64-bit. Run as root.
#
#  Usage      : sudo ./install.sh [options]
#
#    --config FILE          node configuration (default /etc/zeek-pinode/zeek-pinode.conf).
#                           If it does not exist, the example is installed there and
#                           the script stops so it can be edited.
#    --zeek-series X.Y      Zeek release series (default 9.0, the current LTS)
#    --wazuh-version V      Wazuh agent package version (default 4.14.11-1); never
#                           newer than the managers
#    --firewall CIDR        also enable UFW: deny all inbound except SSH from CIDR
#                           (the management network); nothing else is opened
#    --watchdog             enable the Pi's hardware watchdog, so a hung Pi reboots
#    --pulse-url URL        enrol the sensor with the Pulse portal at this address
#                           (https://host), so that it reports its health and
#                           versions there. Needs --pulse-code-file.
#    --pulse-code-file FILE a file holding the one-time enrolment code Pulse
#                           issued for this sensor; it is deleted once used
#    --ics-bundle FILE      with ZEEK_ICS=yes, install the ICS parsers from this
#                           bundle instead of downloading the pinned one (for a
#                           sensor with no internet access, or a Zeek version
#                           that has no pinned bundle yet)
#    --ics-sha256 HEX       the SHA-256 of an --ics-bundle that is not pinned in
#                           lib/ics-bundles.conf: you vouch for the file
#    --no-start             install and configure, but do not start anything
#    -h, --help             show this help
#
#  Re-running the script upgrades the node's own files and re-applies the
#  configuration; it never overwrites the configuration file or the
#  registration password.
#
#  What it does
#    1. checks the Pi, the operating system, memory, storage and clock
#    2. installs the base tools, then stops the operating system giving the
#       capture interface an address
#       (NetworkManager or systemd-networkd), refusing if it is the
#       interface you are managing the Pi through
#    3. adds the Zeek (openSUSE Build Service) and Wazuh apt repositories,
#       each signed by a key whose fingerprint is pinned here
#    4. installs Zeek and zeekctl for the series, and the Wazuh agent at the
#       pinned version, held so unattended upgrades cannot move it
#    5. creates the zeek user and installs the sensor scripts and units
#    6. with ZEEK_ICS=yes, installs the ICS protocol parsers from the bundle
#       built for this Zeek version, operating system and architecture and
#       pinned by SHA-256 in lib/ics-bundles.conf (nothing is compiled on the
#       Pi), and holds Zeek at that version; if no bundle fits, the sensor
#       is installed without the parsers and says so
#    7. validates the configuration, writes the Zeek and agent configuration
#    8. with OS_AUTO_UPDATES=yes (the default), sets the operating system to
#       install its security updates every day, never touching Zeek or the
#       agent, and to restart at OS_AUTO_REBOOT when an update needs it
#    9. starts Zeek, then the agent, and enables the health and intel timers
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
umask 022
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive

SRC_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd -P)"
readonly SRC_DIR
readonly NODE_PREFIX="/opt/zeek-pinode"
readonly ZEEK_PREFIX="/opt/zeek"
readonly NODE_STATE_DIR="/var/lib/zeek-pinode"
readonly CONFIG_DIR="/etc/zeek-pinode"
readonly LOG_FILE="/var/log/zeek-pinode-install.log"

readonly ZEEK_REPO_ROOT="https://download.opensuse.org/repositories/security:/zeek"
readonly ZEEK_KEY_FINGERPRINT="F9FA0223B56B116C363737EF5DA57BDD6DD785CA"
readonly WAZUH_REPO="https://packages.wazuh.com/4.x/apt/"
readonly WAZUH_KEY_URL="https://packages.wazuh.com/key/GPG-KEY-WAZUH"
readonly WAZUH_KEY_FINGERPRINT="0DCFCA5547B19D2A6099506096B3EE5F29111145"

CONFIG_FILE="${CONFIG_DIR}/zeek-pinode.conf"
ZEEK_SERIES="9.0"
WAZUH_VERSION="4.14.11-1"
FIREWALL_CIDR=""
WATCHDOG=0
ICS_BUNDLE=""
ICS_SHA256=""
PULSE_URL=""
PULSE_CODE_FILE=""
START=1
ZEEK_REPO=""
CAPTURE_IFACES=()

ts()  { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
log() { printf '%s [install] %s\n' "$(ts)" "$*" | tee -a "${LOG_FILE}" >&2; }
die() { log "ERROR: $*"; exit 1; }
trap 'die "failed at line ${LINENO}"' ERR

usage() { sed -n '2,60p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while (( $# )); do
    case "$1" in
        --config)        CONFIG_FILE="${2:?}"; shift ;;
        --zeek-series)   ZEEK_SERIES="${2:?}"; shift ;;
        --wazuh-version) WAZUH_VERSION="${2:?}"; shift ;;
        --firewall)      FIREWALL_CIDR="${2:?}"; shift ;;
        --watchdog)      WATCHDOG=1 ;;
        --ics-bundle)    ICS_BUNDLE="${2:?}"; shift ;;
        --ics-sha256)    ICS_SHA256="${2:?}"; shift ;;
        --pulse-url)     PULSE_URL="${2:?}"; shift ;;
        --pulse-code-file) PULSE_CODE_FILE="${2:?}"; shift ;;
        --no-start)      START=0 ;;
        -h|--help)       usage 0 ;;
        *)               printf 'Unknown option: %s\n' "$1" >&2; usage 2 ;;
    esac
    shift
done

[[ "${ZEEK_SERIES}" =~ ^[0-9]+\.[0-9]+$ ]] || die "--zeek-series must look like 9.0"
readonly ZEEK_PACKAGES=("zeek-${ZEEK_SERIES}-core" "zeekctl-${ZEEK_SERIES}")
[[ "${WAZUH_VERSION}" =~ ^4\.[0-9]+\.[0-9]+-[0-9]+$ ]] || die "--wazuh-version must look like 4.14.11-1"
[[ -z "${FIREWALL_CIDR}" || "${FIREWALL_CIDR}" =~ ^[0-9a-fA-F.:]+/[0-9]{1,3}$ ]] || die "--firewall needs a CIDR, for example 192.168.1.0/24"
if [[ -n "${ICS_BUNDLE}" ]]; then
    [[ -f "${ICS_BUNDLE}" ]] || die "--ics-bundle: no such file ${ICS_BUNDLE}"
    ICS_BUNDLE="$(readlink -f -- "${ICS_BUNDLE}")"
fi
[[ -z "${PULSE_URL}${PULSE_CODE_FILE}" || ( -n "${PULSE_URL}" && -f "${PULSE_CODE_FILE}" ) ]] ||
    die "--pulse-url and --pulse-code-file go together, and the code file must exist"
[[ -z "${PULSE_URL}" || "${PULSE_URL}" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] || die "--pulse-url must be https://host or https://host:port"
[[ -z "${PULSE_CODE_FILE}" ]] || PULSE_CODE_FILE="$(readlink -f -- "${PULSE_CODE_FILE}")"
[[ -z "${ICS_SHA256}" || ( -n "${ICS_BUNDLE}" && "${ICS_SHA256}" =~ ^[0-9a-fA-F]{64}$ ) ]] ||
    die "--ics-sha256 takes 64 hexadecimal characters and needs --ics-bundle"

# ---------------------------------------------------------------- checks --
preflight() {
    (( EUID == 0 )) || { echo "Run as root: sudo $0" >&2; exit 1; }
    touch "${LOG_FILE}"; chmod 0640 "${LOG_FILE}"
    [[ -f "${SRC_DIR}/lib/common.sh" && -d "${SRC_DIR}/zeek/site/ukcd" && -x "${SRC_DIR}/tools/pinned-key.sh" ]] || die "run from a complete clone of the repository"
    [[ -d /run/systemd/system ]] || die "systemd is not running"

    # shellcheck source=/dev/null
    . /etc/os-release
    if [[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 26.04 ]]; then
        ZEEK_REPO="${ZEEK_REPO_ROOT}/xUbuntu_26.04"
    elif [[ "${VERSION_ID:-}" == 13 && ( "${ID:-}" == debian || "${ID:-}" == raspbian || "${ID_LIKE:-}" == *debian* ) ]]; then
        ZEEK_REPO="${ZEEK_REPO_ROOT}/Debian_13"
    else
        die "supported systems are Ubuntu Server 26.04 LTS and Raspberry Pi OS / Debian 13 (found ${PRETTY_NAME:-unknown})"
    fi
    log "operating system: ${PRETTY_NAME:-unknown}"

    local arch
    arch="$(dpkg --print-architecture)"
    case "${arch}" in
        arm64) ;;
        armhf|armel) die "this is a 32-bit system: install the 64-bit version of Raspberry Pi OS or Ubuntu Server" ;;
        amd64) log "WARNING: amd64 system; this installer is meant for a Raspberry Pi (use wazuh-zeek-node on servers)" ;;
        *) die "unsupported architecture ${arch}" ;;
    esac

    local model=""
    [[ -r /proc/device-tree/model ]] && model="$(tr -d '\0' < /proc/device-tree/model)"
    if [[ "${model}" == "Raspberry Pi"* ]]; then
        log "hardware: ${model}"
        [[ "${model}" == "Raspberry Pi 4"* || "${model}" == "Raspberry Pi 5"* || "${model}" == "Raspberry Pi 500"* || "${model}" == "Raspberry Pi Compute Module "[45]* ]] ||
            log "WARNING: ${model} is slower than a Pi 4; expect to monitor only a small, quiet network"
    else
        log "WARNING: this does not look like a Raspberry Pi (${model:-no device-tree model})"
    fi

    local mem_mb
    mem_mb="$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)"
    if (( mem_mb < 1500 )); then
        die "${mem_mb} MB of memory is too little for Zeek; use a Pi with 2 GB or more (4 GB recommended)"
    elif (( mem_mb < 3500 )); then
        log "WARNING: ${mem_mb} MB of memory: keep ZEEK_WORKERS=auto and the default logs"
    fi

    local root_src
    root_src="$(findmnt -no SOURCE / 2>/dev/null || true)"
    if [[ "${root_src}" == /dev/mmcblk* ]]; then
        log "WARNING: the system runs from a microSD card (${root_src}). Zeek writes continuously; an SSD or NVMe drive will last far longer (see README.md)"
    fi
}

# --------------------------------------------------------------- config --
ensure_config() {
    install -d -m 0750 -o root -g root "${CONFIG_DIR}"
    if [[ ! -f "${CONFIG_FILE}" ]]; then
        install -m 0640 -o root -g root "${SRC_DIR}/config/zeek-pinode.conf.example" "${CONFIG_FILE}"
        log "installed an example configuration at ${CONFIG_FILE}"
        log "edit it (at least ZEEK_INTERFACES, ZEEK_LOCAL_NETS, WAZUH_MANAGER), put the Wazuh"
        log "registration password in ${CONFIG_DIR}/wazuh-registration.pass (mode 0600),"
        log "then run this script again"
        exit 3
    fi
    [[ "$(stat -c '%u' "${CONFIG_FILE}")" == 0 ]] || die "${CONFIG_FILE} must be owned by root"
    chmod go-w,o-rwx "${CONFIG_FILE}"

    local line
    line="$(grep -E '^ZEEK_INTERFACES=' "${CONFIG_FILE}" | tail -n 1 | cut -d= -f2- | tr -d "\"' ")"
    [[ -n "${line}" ]] || die "ZEEK_INTERFACES is not set in ${CONFIG_FILE}"
    IFS=',' read -r -a CAPTURE_IFACES <<< "${line}"
}

# ZEEK_ICS as the configuration file sets it ("no" when it does not).
ics_wanted() {
    local v
    v="$(grep -E '^ZEEK_ICS=' "${CONFIG_FILE}" | tail -n 1 | cut -d= -f2- | tr -d "\"' ")"
    [[ "${v}" == yes ]]
}

# ------------------------------------------------------ capture interface --
# The operating system must not give the capture interface an address, or
# the sensor would take part in the network it is watching. This refuses to
# take over the interface the Pi is managed through.
configure_capture_interfaces() {
    local iface default_dev nm=0 networkd=0 addressed=()
    default_dev="$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')"
    systemctl is-active --quiet NetworkManager.service && nm=1
    systemctl is-active --quiet systemd-networkd.service && networkd=1

    for iface in "${CAPTURE_IFACES[@]}"; do
        [[ "${iface}" =~ ^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$ ]] || die "invalid capture interface name ${iface}"
        [[ -e "/sys/class/net/${iface}" ]] || die "capture interface ${iface} does not exist (ip link lists the interfaces)"
        [[ ! -e "/sys/class/net/${iface}/wireless" ]] || die "${iface} is a Wi-Fi interface: Zeek must capture from a wired port"
        if [[ "${iface}" == "${default_dev}" ]]; then
            die "${iface} carries the default route: it is how this Pi reaches the network. Connect management through Wi-Fi or a USB Ethernet adapter first, then run this again (README.md, step 3)"
        fi
        if ip -o addr show dev "${iface}" scope global | grep -q .; then
            addressed+=("${iface}")
        fi
    done

    if (( nm )); then
        local list
        list="$(printf 'interface-name:%s;' "${CAPTURE_IFACES[@]}")"
        install -d -m 0755 /etc/NetworkManager/conf.d
        printf '# Installed by zeek-pinode install.sh: the capture interface(s) carry no address.\n[keyfile]\nunmanaged-devices=%s\n' "${list%;}" \
            > /etc/NetworkManager/conf.d/90-zeek-pinode.conf
        chmod 0644 /etc/NetworkManager/conf.d/90-zeek-pinode.conf
        log "NetworkManager will leave ${CAPTURE_IFACES[*]} unmanaged"
    fi
    if (( networkd )); then
        install -d -m 0755 /etc/systemd/network
        for iface in "${CAPTURE_IFACES[@]}"; do
            cat > "/etc/systemd/network/05-zeek-pinode-${iface}.network" <<EOF
# Installed by zeek-pinode install.sh: ${iface} is a Zeek capture interface.
# It takes no address and does not hold up boot waiting for the network.
[Match]
Name=${iface}

[Link]
ARP=no
Promiscuous=yes
RequiredForOnline=no
ActivationPolicy=always-up

[Network]
DHCP=no
LinkLocalAddressing=no
IPv6AcceptRA=no
EOF
            chmod 0644 "/etc/systemd/network/05-zeek-pinode-${iface}.network"
        done
        log "systemd-networkd will bring ${CAPTURE_IFACES[*]} up without an address"
    fi
    if (( ! nm && ! networkd )); then
        log "WARNING: neither NetworkManager nor systemd-networkd is running; make sure ${CAPTURE_IFACES[*]} is not given an address"
    fi
    if (( ${#addressed[@]} )); then
        log "WARNING: ${addressed[*]} still has an address from before; it is released at the next reboot (sudo reboot)"
    fi
}

# ------------------------------------------------------------ the clock --
ensure_time_sync() {
    # Most Pis have no battery-backed clock, so network time is essential.
    if [[ "$(timedatectl show -p NTP --value 2>/dev/null || true)" != yes ]]; then
        timedatectl set-ntp true 2>/dev/null || log "WARNING: could not enable network time; install chrony or systemd-timesyncd"
    fi
    log "network time: $(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown) (synchronised)"
}

# ------------------------------------------------------------ packages --
fetch_key() {   # $1 = URL, $2 = fingerprint, $3 = keyring path
    local tmp
    tmp="$(mktemp -d)"
    curl -fsS --proto '=https' --tlsv1.2 --max-time 60 -o "${tmp}/key.asc" "$1"
    # Exactly one key, with the pinned fingerprint: a file that also carried
    # another key would otherwise have that key trusted too.
    "${SRC_DIR}/tools/pinned-key.sh" "${tmp}/key.asc" "$2" "${tmp}/key.gpg" 2>&1 | tee -a "${LOG_FILE}" >&2 ||
        { rm -rf "${tmp}"; die "the signing key downloaded from $1 was refused"; }
    install -m 0644 -o root -g root "${tmp}/key.gpg" "$3"
    rm -rf "${tmp}"
}

install_base_packages() {
    log "installing base packages"
    apt-get update -q
    apt-get install -y -q --no-install-recommends ca-certificates curl gpg ethtool iproute2 procps python3 logrotate util-linux openssl
}

# The ICS parsers are built for one Zeek version, and Zeek does not start
# with parsers built for another. A sensor that has them therefore keeps its
# Zeek until the repository pins a bundle for the newer version (or one is
# given with --ics-bundle): true when Zeek must stay as it is.
keep_zeek_for_ics() {
    local have candidate
    [[ -s "${NODE_PREFIX}/ics-installed" && -z "${ICS_BUNDLE}" ]] || return 1
    ics_wanted || return 1
    have="$(dpkg-query -W -f '${Version}' "${ZEEK_PACKAGES[0]}" 2>/dev/null || true)"
    candidate="$(apt-cache policy "${ZEEK_PACKAGES[0]}" | awk '$1 == "Candidate:" {print $2}')"
    [[ -n "${have}" && -n "${candidate}" && "${candidate}" != "(none)" ]] || return 1
    # Compare Zeek versions, not package revisions: 9.0.2-0 and 9.0.2-1 are both Zeek 9.0.2.
    have="${have#*:}"; have="${have%%-*}"
    candidate="${candidate#*:}"; candidate="${candidate%%-*}"
    [[ "${candidate}" != "${have}" ]] || return 1
    [[ "${candidate}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || return 1
    if "${SRC_DIR}/bin/zeek-pinode-ics-install" --has-bundle "${candidate}" 2>/dev/null; then
        log "Zeek ${candidate} is available and an ICS parser bundle is pinned for it: upgrading from ${have}"
        return 1
    fi
    log "WARNING: Zeek ${candidate} is available, but no ICS parser bundle is pinned for it yet: keeping Zeek ${have}."
    log "WARNING: update this repository when the bundle is published and run install.sh again, or give one with --ics-bundle"
    return 0
}

install_packages() {
    log "adding the Zeek and Wazuh repositories (keys checked against pinned fingerprints)"
    fetch_key "${ZEEK_REPO}/Release.key" "${ZEEK_KEY_FINGERPRINT}" /usr/share/keyrings/zeek.gpg
    fetch_key "${WAZUH_KEY_URL}" "${WAZUH_KEY_FINGERPRINT}" /usr/share/keyrings/wazuh.gpg
    printf 'deb [signed-by=/usr/share/keyrings/zeek.gpg] %s/ /\n' "${ZEEK_REPO}" > /etc/apt/sources.list.d/zeek.list
    printf 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] %s stable main\n' "${WAZUH_REPO}" > /etc/apt/sources.list.d/wazuh.list
    # Only the Wazuh agent may come from the Wazuh repository.
    cat > /etc/apt/preferences.d/zeek-pinode-wazuh <<EOF
Package: *
Pin: origin packages.wazuh.com
Pin-Priority: -1

Package: wazuh-agent
Pin: origin packages.wazuh.com
Pin-Priority: 500
EOF
    apt-get update -q

    log "installing Zeek ${ZEEK_SERIES} and the Wazuh agent ${WAZUH_VERSION}"
    local zeek_packages=("${ZEEK_PACKAGES[@]}")
    if keep_zeek_for_ics; then
        zeek_packages=()
    else
        apt-mark unhold "${ZEEK_PACKAGES[@]}" >/dev/null 2>&1 || true
    fi
    apt-mark unhold wazuh-agent >/dev/null 2>&1 || true
    # The agent package must not configure itself from the environment.
    env -u WAZUH_MANAGER -u WAZUH_REGISTRATION_SERVER -u WAZUH_REGISTRATION_PASSWORD \
        apt-get install -y -q --no-install-recommends \
            "${zeek_packages[@]}" "wazuh-agent=${WAZUH_VERSION}"
    apt-mark hold wazuh-agent >/dev/null
    "${ZEEK_PREFIX}/bin/zeek" --version | tee -a "${LOG_FILE}" >&2
}

# --------------------------------------------------------------- files --
install_files() {
    local was="nothing" version=""
    IFS= read -r version < "${SRC_DIR}/VERSION" || true
    [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]{1,24})?$ ]] || die "the VERSION file does not hold a version number"
    if [[ -r "${NODE_PREFIX}/VERSION" ]]; then IFS= read -r was < "${NODE_PREFIX}/VERSION" || true
    elif [[ -d "${NODE_PREFIX}/bin" ]]; then was="an unversioned installation"; fi
    log "installing zeek-pinode ${version} (replacing ${was:-nothing})"
    getent group zeek >/dev/null || groupadd --system zeek
    if ! getent passwd zeek >/dev/null; then
        useradd --system --gid zeek --home-dir "${ZEEK_PREFIX}" --no-create-home --shell /usr/sbin/nologin zeek
    fi

    # zeek-sync sends the sensor's reports to Pulse. It is in the zeek group
    # so that it can read Zeek's health record and logs; it owns nothing but
    # its own state directory, which holds the sensor's signing key.
    getent group zeek-sync >/dev/null || groupadd --system zeek-sync
    if ! getent passwd zeek-sync >/dev/null; then
        useradd --system --gid zeek-sync --groups zeek --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin zeek-sync
    fi
    install -d -m 0750 -o root -g zeek "${NODE_STATE_DIR}"
    install -d -m 0700 -o zeek-sync -g zeek-sync "${NODE_STATE_DIR}/sync"

    install -d -m 0755 -o root -g root "${NODE_PREFIX}" "${NODE_PREFIX}/bin" "${NODE_PREFIX}/lib"
    install -m 0755 -o root -g root "${SRC_DIR}"/bin/zeek-pinode-* "${SRC_DIR}"/bin/wazuh-agent-configure "${NODE_PREFIX}/bin/"
    install -m 0644 -o root -g root "${SRC_DIR}/VERSION" "${NODE_PREFIX}/VERSION"
    install -m 0644 -o root -g root "${SRC_DIR}/lib/common.sh" "${SRC_DIR}/lib/intel-lists.conf" \
        "${SRC_DIR}/lib/ics-packages.conf" "${SRC_DIR}/lib/ics-bundles.conf" \
        "${SRC_DIR}/lib/managed-settings.conf" "${NODE_PREFIX}/lib/"

    install -d -m 0755 -o root -g root "${ZEEK_PREFIX}/share/zeek/site/ukcd"
    install -m 0644 -o root -g root "${SRC_DIR}"/zeek/site/ukcd/*.zeek "${SRC_DIR}"/zeek/site/ukcd/*.sig \
        "${ZEEK_PREFIX}/share/zeek/site/ukcd/"
    install -m 0644 -o root -g root "${SRC_DIR}/zeek/site/ukcd-local.zeek" "${ZEEK_PREFIX}/share/zeek/site/"

    install -d -m 0750 -o zeek -g zeek "${ZEEK_PREFIX}/logs" "${ZEEK_PREFIX}/spool"
    chown -R zeek:zeek "${ZEEK_PREFIX}/logs" "${ZEEK_PREFIX}/spool"
    install -d -m 0750 -o root -g zeek "${ZEEK_PREFIX}/etc"

    local u
    for u in zeek-nic-tune.service zeek.service zeek-health.service zeek-health.timer \
             zeek-recover.service zeek-intel-sync.service zeek-intel-sync.timer \
             zeek-sync.service zeek-sync.timer; do
        install -m 0644 -o root -g root "${SRC_DIR}/systemd/${u}" "/etc/systemd/system/${u}"
    done
    install -d -m 0755 /etc/systemd/system/wazuh-agent.service.d
    install -m 0644 "${SRC_DIR}/systemd/wazuh-agent-zeek-pinode.conf" /etc/systemd/system/wazuh-agent.service.d/zeek-pinode.conf
    install -m 0644 "${SRC_DIR}/systemd/zeek-pinode.logrotate" /etc/logrotate.d/zeek-pinode
    systemctl daemon-reload
}

# --------------------------------------------------------- ICS parsers --
# With ZEEK_ICS=yes, install the bundle of parsers built for this Zeek and
# hold Zeek at that version, so that an unattended upgrade cannot replace
# it with one the parsers were not built for. A sensor for which no bundle
# fits is still installed: it runs Zeek's own Modbus, DNP3 and MQTT
# analysers, and its health record says the parsers are missing.
install_ics() {
    local ics_install="${NODE_PREFIX}/bin/zeek-pinode-ics-install" args=() rc=0
    if ! ics_wanted; then
        if [[ -e "${NODE_PREFIX}/ics-installed" || -e "${ZEEK_PREFIX}/lib/zeek/plugins/packages" ]]; then
            "${ics_install}" --remove 2>&1 | tee -a "${LOG_FILE}" >&2
            apt-mark unhold "${ZEEK_PACKAGES[@]}" >/dev/null 2>&1 || true
            log "ZEEK_ICS is not yes: removed the ICS parsers; Zeek is no longer held at its version"
        fi
        return 0
    fi

    # Parsers left from a Zeek that has just been upgraded cannot be used and
    # would stop the new Zeek starting: remove them before anything else.
    "${ics_install}" --check >/dev/null 2>&1 || rc=$?
    if (( rc != 0 && rc != 3 )) && [[ -e "${NODE_PREFIX}/ics-installed" || -e "${ZEEK_PREFIX}/lib/zeek/plugins/packages" ]]; then
        "${ics_install}" --remove 2>&1 | tee -a "${LOG_FILE}" >&2
    fi
    rc=0

    [[ -n "${ICS_BUNDLE}" ]] && args+=(--bundle "${ICS_BUNDLE}")
    [[ -n "${ICS_SHA256}" ]] && args+=(--sha256 "${ICS_SHA256,,}")
    log "ZEEK_ICS=yes: installing the ICS parsers${ICS_BUNDLE:+ from ${ICS_BUNDLE}}"
    "${ics_install}" "${args[@]}" 2>&1 | tee -a "${LOG_FILE}" >&2 || rc=$?
    if (( rc != 0 )); then
        # What was installed before is still there. Keep it if this Zeek can
        # load it (exit 0, or 3: other commits than pinned); remove it if not.
        rc=0
        "${ics_install}" --check >/dev/null 2>&1 || rc=$?
        if (( rc == 3 )); then
            log "WARNING: the ICS parsers could not be brought up to date (above); the ones already installed stay in use"
        else
            "${ics_install}" --remove >/dev/null 2>&1 || true
            apt-mark unhold "${ZEEK_PACKAGES[@]}" >/dev/null 2>&1 || true
            log "WARNING: the ICS parsers are NOT installed (above). The sensor will run with Zeek's own Modbus, DNP3"
            log "WARNING: and MQTT analysers only, and its health record will say so. Run ${ics_install} to try again."
            return 0
        fi
    fi
    apt-mark hold "${ZEEK_PACKAGES[@]}" >/dev/null
    log "Zeek is held at $(dpkg-query -W -f '${Version}' "${ZEEK_PACKAGES[0]}"), the version the ICS parsers were built for"
}

# ------------------------------------------------------------ watchdog --
configure_watchdog() {
    (( WATCHDOG )) || return 0
    # The Pi's watchdog allows at most about 15 seconds.
    install -d -m 0755 /etc/systemd/system.conf.d
    printf '# Installed by zeek-pinode install.sh --watchdog: reboot a hung Pi.\n[Manager]\nRuntimeWatchdogSec=14s\nRebootWatchdogSec=2min\n' \
        > /etc/systemd/system.conf.d/zeek-pinode-watchdog.conf
    systemctl daemon-reexec
    log "hardware watchdog enabled (14 s)"
}

# ------------------------------------------------------------ firewall --
configure_firewall() {
    [[ -n "${FIREWALL_CIDR}" ]] || return 0
    log "enabling UFW: inbound denied except SSH from ${FIREWALL_CIDR}"
    apt-get install -y -q --no-install-recommends ufw
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow from "${FIREWALL_CIDR}" to any port 22 proto tcp comment 'zeek-pinode management' >/dev/null
    ufw --force enable >/dev/null
    ufw status verbose | tee -a "${LOG_FILE}" >&2
}

# ----------------------------------------------------------- configure --
configure() {
    local pass
    pass="$(awk -F= '/^WAZUH_REGISTRATION_PASSWORD_FILE=/{print $2}' "${CONFIG_FILE}" | tr -d "\"'")"
    pass="${pass:-${CONFIG_DIR}/wazuh-registration.pass}"
    [[ -s "${pass}" ]] || die "the Wazuh registration password file ${pass} is missing or empty"
    chown root:root "${pass}"; chmod 0600 "${pass}"

    # The zeek user's scripts read the configuration (it holds no secrets);
    # the registration password stays readable by root only.
    chgrp zeek "${CONFIG_DIR}" "${CONFIG_FILE}"
    chmod 0750 "${CONFIG_DIR}"; chmod 0640 "${CONFIG_FILE}"

    log "validating the configuration"
    ZEEK_PINODE_CONFIG="${CONFIG_FILE}" "${NODE_PREFIX}/bin/zeek-pinode-configure" --check
    ZEEK_PINODE_CONFIG="${CONFIG_FILE}" "${NODE_PREFIX}/bin/wazuh-agent-configure" --check
    if [[ "${CONFIG_FILE}" != "${CONFIG_DIR}/zeek-pinode.conf" ]]; then
        install -m 0640 -o root -g zeek "${CONFIG_FILE}" "${CONFIG_DIR}/zeek-pinode.conf"
    fi

    systemctl stop wazuh-agent >/dev/null 2>&1 || true
    "${NODE_PREFIX}/bin/wazuh-agent-configure"
}

start_services() {
    systemctl enable zeek-nic-tune.service zeek.service wazuh-agent.service zeek-health.timer >/dev/null
    if grep -Eq '^ZEEK_INTEL_SYNC=("|'\'')?no' "${CONFIG_DIR}/zeek-pinode.conf"; then
        systemctl disable --now zeek-intel-sync.timer >/dev/null 2>&1 || true
    else
        systemctl enable zeek-intel-sync.timer >/dev/null
    fi
    # The report to Pulse runs only on an enrolled sensor.
    if [[ -e "${NODE_STATE_DIR}/sync/sensor.json" ]]; then systemctl enable zeek-sync.timer >/dev/null; fi
    (( START )) || { log "--no-start: services enabled but not started"; return 0; }

    log "starting Zeek"
    systemctl restart zeek-nic-tune.service
    systemctl restart zeek.service
    log "starting the Wazuh agent"
    systemctl restart wazuh-agent.service
    systemctl start zeek-health.timer
    systemctl is-enabled --quiet zeek-intel-sync.timer && systemctl start zeek-intel-sync.timer zeek-intel-sync.service

    local _
    for _ in $(seq 1 24); do
        grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null && break
        sleep 5
    done
    if grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; then
        log "the Wazuh agent is connected to its manager"
    else
        log "WARNING: the Wazuh agent has not connected yet; see /var/ossec/logs/ossec.log"
    fi
    runuser -u zeek -- "${ZEEK_PREFIX}/bin/zeekctl" status | tee -a "${LOG_FILE}" >&2 || true
    runuser -u zeek -- "${NODE_PREFIX}/bin/zeek-pinode-health" >/dev/null 2>&1 || true
    log "health: $(tail -n 1 "${ZEEK_PREFIX}/logs/zeek_health.log" 2>/dev/null || echo 'not yet')"
    if [[ -e "${NODE_STATE_DIR}/sync/sensor.json" ]]; then systemctl start zeek-sync.timer; fi
}

# -------------------------------------------- operating system updates --
# Apply OS_AUTO_UPDATES and OS_AUTO_REBOOT. A sensor on which automatic
# updates cannot be set up is still installed and still monitors; its
# health record says that they are not in place.
configure_os_updates() {
    if ! ZEEK_PINODE_CONFIG="${CONFIG_DIR}/zeek-pinode.conf" "${NODE_PREFIX}/bin/zeek-pinode-os-updates" 2>&1 | tee -a "${LOG_FILE}" >&2; then
        log "WARNING: automatic operating system updates are NOT set up (above). The sensor is installed;"
        log "WARNING: run ${NODE_PREFIX}/bin/zeek-pinode-os-updates to try again, or set OS_AUTO_UPDATES=no."
    fi
}

# --------------------------------------------------------------- Pulse --
# Enrol the sensor with Pulse when asked to. A sensor that cannot be
# enrolled is still installed and still monitors: enrolment can be run
# again at any time with zeek-pinode-sync enrol.
enrol_with_pulse() {
    [[ -n "${PULSE_URL}" ]] || return 0
    local force=()
    [[ -e "${NODE_STATE_DIR}/sync/sensor.json" ]] && force=(--force)
    log "enrolling the sensor with Pulse at ${PULSE_URL}"
    if ZEEK_PINODE_CONFIG="${CONFIG_FILE}" "${NODE_PREFIX}/bin/zeek-pinode-sync" enrol --url "${PULSE_URL}" \
            --code-file "${PULSE_CODE_FILE}" "${force[@]}" 2>&1 | tee -a "${LOG_FILE}" >&2; then
        # A code works once: do not leave it lying about.
        rm -f -- "${PULSE_CODE_FILE}"
        if (( START )); then "${NODE_PREFIX}/bin/zeek-pinode-sync" checkin --now 2>&1 | tee -a "${LOG_FILE}" >&2 || true; fi
    else
        log "WARNING: the sensor is NOT enrolled with Pulse (above). It is installed and monitoring;"
        log "WARNING: run ${NODE_PREFIX}/bin/zeek-pinode-sync enrol --url ${PULSE_URL} with a fresh code to try again."
    fi
}

main() {
    preflight
    ensure_config
    install_base_packages
    configure_capture_interfaces
    ensure_time_sync
    install_packages
    install_files
    install_ics
    configure_watchdog
    configure_firewall
    configure
    configure_os_updates
    start_services
    enrol_with_pulse
    log "done"
}

main "$@"
