#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek Pi node: tests of the ICS bundle installer
# -----------------------------------------------------------------------------
#  Usage : tests/ics-install-tests.sh
#
#  Runs bin/zeek-pinode-ics-install in a throwaway container against the
#  synthetic bundles from tests/make-test-bundles.py and a stand-in for Zeek.
#  No parser code is involved and nothing is downloaded but the container
#  image. It checks that the installer:
#
#    - refuses a bundle whose SHA-256 is neither pinned nor stated;
#    - refuses archive members outside the two parser directories, links
#      that leave them, devices and hard links, and bundles built for
#      another Zeek version, architecture or set of parsers;
#    - leaves the sensor as it was when it refuses or when Zeek does not
#      load what it installed;
#    - installs a good bundle without setuid bits, and reports parsers that
#      are installed, outdated, or built for another Zeek version.
#
#  Needs Docker. ICS_TEST_IMAGE picks the image (default ubuntu:26.04).
# =============================================================================

set -uo pipefail
export LC_ALL=C

if [[ "${1:-}" != "--inside" ]]; then
    ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
    exec docker run --rm -v "${ROOT}:/repo:ro" "${ICS_TEST_IMAGE:-ubuntu:26.04}" bash /repo/tests/ics-install-tests.sh --inside
fi

# ------------------------------------------------- inside the container ----
if ! command -v python3 >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    if ! { apt-get update -q && apt-get install -y -q --no-install-recommends python3; } >/dev/null; then
        echo "cannot install python3 in the test container" >&2; exit 2
    fi
fi

mkdir -p /opt/zeek-pinode/bin /opt/zeek-pinode/lib /opt/zeek/bin /opt/zeek/lib/zeek/plugins /opt/zeek/share/zeek/site /t
cp /repo/bin/zeek-pinode-ics-install /opt/zeek-pinode/bin/
cp /repo/lib/ics-packages.conf /opt/zeek-pinode/lib/
# The tests start with nothing pinned, whatever the repository pins.
grep '^#' /repo/lib/ics-bundles.conf > /opt/zeek-pinode/lib/ics-bundles.conf
readonly I=/opt/zeek-pinode/bin/zeek-pinode-ics-install
readonly PLUGINS=/opt/zeek/lib/zeek/plugins/packages

# A stand-in for Zeek: it "lists" the parsers only once /t/lists exists.
cat > /opt/zeek/bin/zeek <<'ZEOF'
#!/bin/sh
case "$1" in
  --version) echo "zeek version 9.0.2" ;;
  -N) [ -e /t/lists ] && echo "ICSNPP::Fake - test"; exit 0 ;;
  -a) exit 0 ;;
esac
ZEOF
chmod 0755 /opt/zeek/bin/zeek

# shellcheck source=/dev/null
. /etc/os-release
case "${ID}" in ubuntu) OS="ubuntu-${VERSION_ID}" ;; *) OS="debian-${VERSION_ID%%.*}" ;; esac
ARCH="$(dpkg --print-architecture)"
python3 -I /repo/tests/make-test-bundles.py /t /opt/zeek-pinode/lib/ics-packages.conf 9.0.2 "${OS}" "${ARCH}"

sha() { sha256sum "$1" | cut -d' ' -f1; }
pass=0; fail=0
ok()  { pass=$((pass + 1)); echo "  PASS $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; }
expect() {   # $1 = wanted exit status, $2 = description, rest = command
    local want="$1" what="$2" got; shift 2
    "$@" > /t/out 2>&1; got=$?
    if [[ "${got}" == "${want}" ]]; then ok "${what}"; else bad "${what} (exit ${got}, wanted ${want})"; tail -n 3 /t/out; fi
}
check() {    # $1 = description, rest = a test that must succeed
    local what="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "${what}"; else bad "${what}"; fi
}

expect 1 "--check with nothing installed" "${I}" --check
expect 2 "no bundle is pinned for this Zeek" "${I}"
expect 2 "--has-bundle with nothing pinned" "${I}" --has-bundle 9.0.2
expect 2 "a bundle that is neither pinned nor vouched for is refused" "${I}" --bundle /t/good.tar.gz
expect 1 "a wrong --sha256 is refused" "${I}" --bundle /t/good.tar.gz --sha256 "$(printf '0%.0s' {1..64})"
for b in traversal outside abs-link escape-link device hardlink wrong-zeek wrong-arch wrong-packages not-a-tar; do
    expect 1 "refuses ${b}" "${I}" --bundle "/t/${b}.tar.gz" --sha256 "$(sha "/t/${b}.tar.gz")"
done
check "nothing was written outside the parser directories" test ! -e /evil -a ! -e /etc/cron.d/evil -a ! -e /opt/zeek/evil
check "a refused bundle leaves no parsers behind" test ! -e "${PLUGINS}"

# A bundle that passes every check but does not load in Zeek is rolled back.
mkdir -p "${PLUGINS}/old" && echo keep > "${PLUGINS}/old/marker"
expect 1 "a bundle Zeek does not load is rolled back" "${I}" --bundle /t/good.tar.gz --sha256 "$(sha /t/good.tar.gz)"
check "what was installed before is back" grep -qx keep "${PLUGINS}/old/marker"
check "no record is written for a failed install" test ! -e /opt/zeek-pinode/ics-installed
check "nothing is left in staging" test ! -e /opt/zeek-pinode/ics-staging -a ! -e /opt/zeek-pinode/ics-previous

# The same bundle once Zeek lists the parsers.
touch /t/lists
expect 0 "a good bundle installs" "${I}" --bundle /t/good.tar.gz --sha256 "$(sha /t/good.tar.gz)"
expect 0 "--check passes" "${I}" --check
check "the previous parsers were replaced" test ! -e "${PLUGINS}/old" -a ! -e /opt/zeek-pinode/ics-previous
check "only the new parsers are under Zeek's plugin directory" test "$(ls /opt/zeek/lib/zeek/plugins)" = packages
check "the setuid bit was dropped" test "$(stat -c '%a %U' "${PLUGINS}/icsnpp-modbus/lib/plugin.so")" = "755 root"
check "a link inside a parser is kept" test "$(readlink "${PLUGINS}/icsnpp-modbus/spicy-modules")" = .

# Pinned in ics-bundles.conf.
echo "9.0.2 ${OS} ${ARCH} $(sha /t/good.tar.gz) https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/releases/download/ics-test/zeek-pinode-ics_9.0.2_${OS}_${ARCH}.tar.gz" \
    >> /opt/zeek-pinode/lib/ics-bundles.conf
expect 0 "--has-bundle with a pin" "${I}" --has-bundle 9.0.2
expect 2 "--has-bundle for another Zeek version" "${I}" --has-bundle 9.0.3
expect 0 "what is already installed is left alone" "${I}"
check "and it says so" grep -q "already installed" /t/out
expect 0 "--remove" "${I}" --remove
expect 1 "--check after --remove" "${I}" --check
expect 0 "a pinned bundle given as a file needs no --sha256" "${I}" --bundle /t/good.tar.gz
expect 1 "another file is refused where a bundle is pinned" "${I}" --bundle /t/wrong-packages.tar.gz

# The repository now pins another commit of one parser: usable, but outdated.
cp /opt/zeek-pinode/lib/ics-packages.conf /t/packages.keep
sed -i -E '0,/^(icsnpp-[a-z0-9-]+ +)[0-9a-f]{40}/s//\10000000000000000000000000000000000000000/' /opt/zeek-pinode/lib/ics-packages.conf
expect 3 "--check reports parsers at other commits as outdated" "${I}" --check
cp /t/packages.keep /opt/zeek-pinode/lib/ics-packages.conf
expect 0 "--check passes again" "${I}" --check

# Zeek upgraded underneath the parsers.
sed -i 's/9\.0\.2/9.0.3/' /opt/zeek/bin/zeek
expect 1 "--check fails once Zeek is another version" "${I}" --check
echo "malformed line here" >> /opt/zeek-pinode/lib/ics-bundles.conf
expect 1 "a malformed pin file is refused" "${I}" --has-bundle 9.0.3

echo
echo "${pass} passed, ${fail} failed"
(( fail == 0 ))
