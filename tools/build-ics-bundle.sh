#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek Pi node: build an ICS parser bundle
# -----------------------------------------------------------------------------
#  Usage : tools/build-ics-bundle.sh OUTDIR
#
#  Builds the CISA ICSNPP parsers pinned in lib/ics-packages.conf against
#  the current Zeek package for this operating system and architecture, and
#  writes to OUTDIR:
#
#    zeek-pinode-ics_<zeek version>_<os>_<arch>.tar.gz
#    zeek-pinode-ics_<zeek version>_<os>_<arch>.tar.gz.sha256
#
#  The bundle holds the compiled plugins (plugins/packages), their scripts
#  (site/packages), the list of what was built (ics-installed) and a MANIFEST
#  naming the Zeek version, operating system and architecture it is for.
#  zeek-pinode-ics-install installs it on a sensor.
#
#  Run as root in a CLEAN, throwaway system of the target kind (Ubuntu 26.04
#  or Debian 13, arm64 or amd64): the "ics-bundles" workflow runs it in a
#  container on a runner of each architecture. It installs the Zeek
#  development packages and a compiler, which a sensor should never carry,
#  and it finishes by removing what it built and installing the bundle with
#  the sensor's own installer, as a check that the bundle is complete.
#
#  Needs HTTPS access to download.opensuse.org and github.com.
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
umask 022
export LC_ALL=C PATH=/opt/zeek/bin:/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive

SRC_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/.." && pwd -P)"
readonly SRC_DIR
readonly ZEEK_PREFIX="/opt/zeek"
readonly ZEEK_SERIES="${ZEEK_SERIES:-9.0}"
readonly ZEEK_REPO_ROOT="https://download.opensuse.org/repositories/security:/zeek"
readonly ZKG="${ZEEK_PREFIX}/bin/zkg"

log() { printf '%s [build-ics-bundle] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

OUT_DIR="${1:-}"
[[ -n "${OUT_DIR}" && -d "${OUT_DIR}" ]] || die "usage: $0 OUTDIR (an existing directory)"
(( EUID == 0 )) || die "run as root, in a throwaway system"
[[ ! -e "${ZEEK_PREFIX}" ]] || die "${ZEEK_PREFIX} exists: this must be a clean system, never a sensor"
[[ "${ZEEK_SERIES}" =~ ^[0-9]+\.[0-9]+$ ]] || die "ZEEK_SERIES must look like 9.0"

# The repository's own pin of the Zeek package signing key.
ZEEK_KEY_FINGERPRINT="$(sed -n 's/^readonly ZEEK_KEY_FINGERPRINT="\([0-9A-F]\{40\}\)"$/\1/p' "${SRC_DIR}/install.sh")"
[[ -n "${ZEEK_KEY_FINGERPRINT}" ]] || die "cannot read ZEEK_KEY_FINGERPRINT from install.sh"

# shellcheck source=/dev/null
. /etc/os-release
if [[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 26.04 ]]; then
    OS_NAME="ubuntu-26.04"; ZEEK_REPO="${ZEEK_REPO_ROOT}/xUbuntu_26.04"
elif [[ "${VERSION_ID:-}" == 13 && ( "${ID:-}" == debian || "${ID_LIKE:-}" == *debian* ) ]]; then
    OS_NAME="debian-13"; ZEEK_REPO="${ZEEK_REPO_ROOT}/Debian_13"
else
    die "bundles are built for Ubuntu 26.04 and Debian 13 (found ${PRETTY_NAME:-unknown})"
fi
ARCH="$(dpkg --print-architecture)"
[[ "${ARCH}" == arm64 || "${ARCH}" == amd64 ]] || die "unsupported architecture ${ARCH}"

# The pinned parsers: name, commit, URL. Validated before anything is built.
packages() {
    local name commit url extra
    while IFS=$' \t' read -r name commit url extra; do
        [[ -z "${name}" || "${name}" == \#* ]] && continue
        [[ "${name}" =~ ^icsnpp-[a-z0-9-]{1,40}$ && "${commit}" =~ ^[0-9a-f]{40}$ &&
           "${url}" == "https://github.com/cisagov/${name}" && -z "${extra}" ]] ||
            die "malformed line in lib/ics-packages.conf: ${name} ${commit} ${url}"
        printf '%s %s %s\n' "${name}" "${commit}" "${url}"
    done < "${SRC_DIR}/lib/ics-packages.conf"
}
packages > /dev/null
(( $(packages | wc -l) > 0 )) || die "lib/ics-packages.conf lists no parsers"

# ---------------------------------------------------------------- Zeek ----
log "installing Zeek ${ZEEK_SERIES} and its development packages for ${OS_NAME} ${ARCH}"
apt-get update -q
apt-get install -y -q --no-install-recommends ca-certificates curl gpg
key_dir="$(mktemp -d)"
curl -fsS --proto '=https' --tlsv1.2 --max-time 60 -o "${key_dir}/key.asc" "${ZEEK_REPO}/Release.key"
fpr="$(gpg --batch --show-keys --with-colons "${key_dir}/key.asc" | awk -F: '$1 == "fpr" {print $10; exit}')"
[[ "${fpr}" == "${ZEEK_KEY_FINGERPRINT}" ]] || die "Zeek repository key fingerprint mismatch: ${fpr}"
gpg --batch --yes --dearmor -o /usr/share/keyrings/zeek.gpg "${key_dir}/key.asc"
rm -rf -- "${key_dir}"
printf 'deb [signed-by=/usr/share/keyrings/zeek.gpg] %s/ /\n' "${ZEEK_REPO}" > /etc/apt/sources.list.d/zeek.list
apt-get update -q
apt-get install -y -q --no-install-recommends \
    "zeek-${ZEEK_SERIES}-core" "zeek-${ZEEK_SERIES}-core-dev" "zeek-${ZEEK_SERIES}-spicy-dev" "zeek-${ZEEK_SERIES}-zkg" \
    cmake make g++ git libpcap-dev libssl-dev zlib1g-dev python3

ZEEK_VERSION="$("${ZEEK_PREFIX}/bin/zeek" --version 2>&1 | sed -n 's/.*version \([0-9][0-9.]*[0-9]\).*/\1/p' | head -n 1)"
[[ "${ZEEK_VERSION}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "cannot read the Zeek version"
ZEEK_PACKAGE="$(dpkg-query -W -f '${Version}' "zeek-${ZEEK_SERIES}-core")"
log "Zeek ${ZEEK_VERSION} (package ${ZEEK_PACKAGE})"

# --------------------------------------------------------------- build ----
# Git must not prompt, read system configuration or use any transport but HTTPS.
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=https

zkg_version() {   # $1 = package name; prints the commit zkg has installed
    "${ZKG}" list installed 2>/dev/null |
        awk -v p="$1" '{ n = $1; sub(/.*\//, "", n) } n == p { v = $3; gsub(/[()]/, "", v); print v; exit }'
}

[[ -x "${ZKG}" ]] || die "zkg is not installed"
"${ZKG}" autoconfig --force >/dev/null
[[ -s "${ZEEK_PREFIX}/etc/zkg/config" ]] || die "zkg did not write its configuration"

while IFS=' ' read -r name commit url; do
    log "building ${name} at ${commit}"
    "${ZKG}" install --force --skiptests --version "${commit}" "${url}" ||
        die "${name} failed to build; see the zkg output above"
done < <(packages)

stage="$(mktemp -d)"
while IFS=' ' read -r name commit _; do
    have="$(zkg_version "${name}")"
    [[ "${have}" == "${commit}" ]] || die "${name} is at '${have}', not ${commit}"
    printf '%s %s\n' "${name}" "${commit}" >> "${stage}/ics-installed"
done < <(packages)

plugins="$("${ZEEK_PREFIX}/bin/zeek" -N)"
grep -q 'ICSNPP' <<< "${plugins}" || die "Zeek does not list the ICSNPP plugins"
"${ZEEK_PREFIX}/bin/zeek" -a packages || die "the parser scripts do not load"
log "built $(wc -l < "${stage}/ics-installed") parsers; Zeek loads them"

# -------------------------------------------------------------- bundle ----
install -d "${stage}/plugins" "${stage}/site"
cp -a "${ZEEK_PREFIX}/lib/zeek/plugins/packages" "${stage}/plugins/"
cp -a "${ZEEK_PREFIX}/share/zeek/site/packages" "${stage}/site/"
# zkg links some parsers' scripts into its clone of their source, which is
# not part of the bundle: replace each such link with what it points at.
# Relative links inside a parser (such as spicy-modules -> .) are kept.
while IFS= read -r -d '' link; do
    target="$(readlink -f -- "${link}")"
    rm -- "${link}"
    cp -a -- "${target}" "${link}"
done < <(find "${stage}" -type l -lname "${ZEEK_PREFIX}/var/*" -print0)
if find "${stage}" -type l -lname '/*' | grep -q .; then
    find "${stage}" -type l -lname '/*' -printf '%p -> %l\n' >&2
    die "the bundle would hold links to absolute paths (above)"
fi
find "${stage}" \( -name '*.pyc' -o -name '__pycache__' -o -name '.git' \) -prune -exec rm -rf -- {} +
chown -R 0:0 "${stage}"
chmod -R u=rwX,go=rX "${stage}"

built="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf '%s\n' \
    "zeek_version=${ZEEK_VERSION}" \
    "zeek_package=${ZEEK_PACKAGE}" \
    "os=${OS_NAME}" \
    "arch=${ARCH}" \
    "built=${built}" \
    "source_commit=${SOURCE_COMMIT:-unknown}" > "${stage}/MANIFEST"

bundle="zeek-pinode-ics_${ZEEK_VERSION}_${OS_NAME}_${ARCH}.tar.gz"
tar -C "${stage}" --sort=name --owner=0 --group=0 --numeric-owner --hard-dereference --mtime="${built}" \
    -cf - MANIFEST ics-installed plugins site | gzip -9 -n > "${OUT_DIR}/${bundle}"
( cd -- "${OUT_DIR}" && sha256sum -- "${bundle}" > "${bundle}.sha256" )
rm -rf -- "${stage}"
sha="$(cut -d' ' -f1 "${OUT_DIR}/${bundle}.sha256")"
log "wrote ${bundle} ($(stat -c '%s' "${OUT_DIR}/${bundle}") bytes, SHA-256 ${sha})"

# ---------------------------------------------------------------- check ----
# Remove what zkg installed and install the bundle with the sensor's own
# installer: it must accept every member and Zeek must load the result.
log "checking the bundle with zeek-pinode-ics-install"
rm -rf -- "${ZEEK_PREFIX}/lib/zeek/plugins/packages" "${ZEEK_PREFIX}/share/zeek/site/packages"
plugins="$("${ZEEK_PREFIX}/bin/zeek" -N)"
if grep -q 'ICSNPP' <<< "${plugins}"; then die "the parsers are still present after removal"; fi
install -d -m 0755 /opt/zeek-pinode
"${SRC_DIR}/bin/zeek-pinode-ics-install" --bundle "${OUT_DIR}/${bundle}" --sha256 "${sha}"
"${SRC_DIR}/bin/zeek-pinode-ics-install" --check
log "the bundle installs and loads: ${bundle}"
printf '%s %s %s %s\n' "${ZEEK_VERSION}" "${OS_NAME}" "${ARCH}" "${sha}" > "${OUT_DIR}/${bundle}.pin"
