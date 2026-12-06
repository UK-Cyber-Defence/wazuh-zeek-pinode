#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek Pi node: remove the installation
# -----------------------------------------------------------------------------
#  Usage : sudo ./uninstall.sh [--purge]
#
#  Stops and removes the sensor's systemd units and scripts, the ICS parsers
#  (and the hold that kept Zeek at their version), and the
#  capture-interface and watchdog settings (the capture interface is managed
#  by the operating system again after a reboot). Zeek, the Wazuh
#  agent, the configuration in /etc/zeek-pinode and Zeek's logs are kept unless
#  --purge is given, which also removes the packages, the repositories, the
#  configuration, the logs and the agent's key. Remove the agent from the
#  Wazuh manager separately.
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive

(( EUID == 0 )) || { echo "Run as root: sudo $0" >&2; exit 1; }
PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1

units=(zeek-health.timer zeek-intel-sync.timer zeek-sync.timer zeek-health.service zeek-intel-sync.service
       zeek-sync.service zeek-recover.service zeek.service zeek-nic-tune.service)
systemctl disable --now "${units[@]}" >/dev/null 2>&1 || true
for u in "${units[@]}"; do rm -f "/etc/systemd/system/${u}"; done
rm -f /etc/systemd/system/wazuh-agent.service.d/zeek-pinode.conf /etc/logrotate.d/zeek-pinode
rmdir /etc/systemd/system/wazuh-agent.service.d 2>/dev/null || true
systemctl daemon-reload
rm -rf /opt/zeek-pinode /opt/zeek/share/zeek/site/ukcd /opt/zeek/share/zeek/site/ukcd-local.zeek
# The ICS parsers, and the hold that kept Zeek at the version they were built for.
rm -rf /opt/zeek/lib/zeek/plugins/packages /opt/zeek/share/zeek/site/packages
mapfile -t zeek_packages < <(dpkg-query -W -f '${Package}\n' 'zeek-*-core' 'zeekctl-*' 2>/dev/null || true)
(( ${#zeek_packages[@]} == 0 )) || apt-mark unhold "${zeek_packages[@]}" >/dev/null 2>&1 || true
# Capture-interface, watchdog and automatic-update settings made by
# install.sh. unattended-upgrades stays installed, with the operating
# system's own settings.
rm -f /etc/NetworkManager/conf.d/90-zeek-pinode.conf /etc/systemd/network/05-zeek-pinode-*.network \
      /etc/systemd/system.conf.d/zeek-pinode-watchdog.conf /etc/apt/apt.conf.d/99zeek-pinode-auto-upgrades
systemctl daemon-reexec

if (( PURGE )); then
    systemctl disable --now wazuh-agent >/dev/null 2>&1 || true
    apt-mark unhold wazuh-agent >/dev/null 2>&1 || true
    apt-get purge -y -q wazuh-agent 'zeek-*' 'zeekctl-*' || true
    rm -f /etc/apt/sources.list.d/zeek.list /etc/apt/sources.list.d/wazuh.list \
          /etc/apt/preferences.d/zeek-pinode-wazuh /usr/share/keyrings/zeek.gpg /usr/share/keyrings/wazuh.gpg
    rm -rf /etc/zeek-pinode /var/lib/zeek-pinode /opt/zeek /var/ossec
    getent passwd zeek-sync >/dev/null && userdel zeek-sync
    getent passwd zeek >/dev/null && userdel zeek
    echo "purged; remove the agent from the Wazuh manager, and retire the sensor in Pulse, as well"
else
    systemctl restart wazuh-agent >/dev/null 2>&1 || true
    echo "removed the sensor units and scripts; Zeek, the agent, /etc/zeek-pinode and the logs are kept"
fi
