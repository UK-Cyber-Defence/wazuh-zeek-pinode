# Changelog

Every release of the Zeek Pi node is described here. Versions follow [Semantic Versioning](https://semver.org/): while the version carries a `-beta` suffix the sensor is not yet recommended for general deployment, and settings may still change between releases. Each release is a tag on `main` named after the version (`1.0.0-beta.3`); the version a sensor runs is in `/opt/zeek-pinode/VERSION` and in every health record.

## [1.0.0-beta.4] - unreleased

### Security

- **Zeek's control port no longer listens on every address.** With one capture interface and one worker, which is the default, Zeek runs standalone and listened for control connections on `27762/tcp` on every address of the Pi, with no authentication. Zeek's control interface accepts requests to stop Zeek and to read its settings. A sensor installed with `--firewall` was shielded by the firewall; one installed without it was not. Zeek's own ports are now bound to the loopback address, and the end-to-end test fails if any is not.
- **The check of downloaded signing keys accepted a file carrying a second key.** The installer and the ICS bundle build compared the first fingerprint in the key file with the pinned one and then trusted the whole file, so the genuine key followed by another key passed and both were trusted. `tools/pinned-key.sh` now refuses any file that does not hold exactly the one pinned key, and writes a keyring holding that key alone. `tests/key-tests.sh` tests it.

### Changed

- **`WAZUH_MANAGER` has no default.** It used to default to UK Cyber Defence's managers, so a sensor installed by anyone else pointed at them until told otherwise. It is now required, and the configuration check says so when it is missing.
- The README says how to deploy with your own Wazuh: the three rule files the manager needs, password enrolment, the agent group, and which settings matter. What is specific to a UK Cyber Defence deployment is in a section of its own.

### Added

- **Automatic operating system updates.** Two new settings, `OS_AUTO_UPDATES` (default `yes`) and `OS_AUTO_REBOOT` (default `03:30`). The installer sets up `unattended-upgrades` to install the operating system's security updates every day, and to restart the sensor at the given time when an update needs it. Zeek and the Wazuh agent are excluded by name and are never changed this way. `zeek-pinode-os-updates` applies the two settings after a change.
- The health record has two new fields: `os_updates` (`on` or `off`) and `reboot_required` (`yes` or `no`). A sensor with `OS_AUTO_UPDATES=yes` on which automatic updates are not in place reports itself as degraded. A waiting restart does not.

### Needs action when updating

- A configuration that does not set `WAZUH_MANAGER` must now set it. For a UK Cyber Defence deployment the value is `xdr.hedsec.cyber-defence.io`. A configuration made from the example file already has the line.
- Update every Pi sensor that was installed without `--firewall`: run `git pull && sudo ./install.sh`, which restarts Zeek with its ports on the loopback address. Until then, block `27762/tcp` to the sensor.
- After this update a sensor installs operating system security updates by itself and, when one needs it, restarts at 03:30 local time. To keep updates and never restart, add `OS_AUTO_REBOOT=no` to the configuration before running `install.sh`; to leave the operating system as it is, add `OS_AUTO_UPDATES=no`.
- Automatic updates need a route from the management interface to the operating system's package servers.
- On Raspberry Pi OS the kernel and firmware come from Raspberry Pi's own repository and are not covered: update those by hand as before.

## [1.0.0-beta.3] - 2026-12-06

### Added

- **Reporting to Pulse** (`zeek-pinode-sync`). An enrolled sensor sends Pulse its health, versions, capture interfaces, packet loss and agent state about every five minutes, in one outbound HTTPS request signed with an Ed25519 key that never leaves the sensor. Enrol with a one-time code from Pulse: `zeek-pinode-sync enrol --url ...`, or `install.sh --pulse-url ... --pulse-code-file ...`. The sensor opens no port, and carries on unchanged if Pulse is unreachable or revokes it. This release reports only (configuration schema 0): settings are not changed from Pulse.
- `lib/managed-settings.conf`, the settings Pulse may hold, and `zeek-pinode-settings`, which reports their present values at enrolment.
- A `zeek-sync` system account and the `zeek-sync` timer and service.
- `tests/sync-tests.sh` and `tests/pulse-mock.py`, a stand-in for Pulse's sensor interface.

### Needs action when updating

- To have a sensor appear in Pulse, enrol it after updating. Nothing changes for a sensor that is not enrolled.
- An enrolled sensor needs outbound HTTPS from its management interface to Pulse.

## [1.0.0-beta.2] - 2026-12-06

The first numbered release. It gathers everything built since the repository was created and adds versioning and site roles.

### Needs action when updating

- **Site roles moved from the Wazuh managers to the sensor.** Four new settings say what hosts are at the site: `ZEEK_DOMAIN_CONTROLLERS`, `ZEEK_ICS_MASTERS`, `ZEEK_ICS_ENGINEERING` and `ZEEK_APPROVED_INBOUND_HOSTS`. Copy the site's entries from the managers' `zeek-domain-controllers`, `zeek-ics-masters`, `zeek-ics-engineering` and `zeek-approved-inbound-hosts` lists into them. The rules in the ruleset repository now read the roles from the records and no longer use those lists: deploy the updated ruleset together with this release.
- Set `ZEEK_DOMAIN_CONTROLLERS` before the sensor goes live on a Windows network, or replication between domain controllers is reported as DCSync.

### Added

- A version number: the `VERSION` file, `"version"` in the health record, and the installer's log line saying what it replaced.
- Site roles (`zeek/site/ukcd/site-roles.zeek`): `ics_src_role` on `ics_wazuh` records, `orig_dc` and `resp_dc` on `dce_rpc_wazuh` records, and `resp_approved` on inbound administrative connections in `conn_wazuh`. They are held on the sensor because clients that share Wazuh managers would share a manager's lists, and two sites often use the same private addresses.
- ICS protocol parsers (`ZEEK_ICS=yes`): the fourteen CISA ICSNPP parsers, installed from a bundle built and tested in CI and pinned by SHA-256, never compiled on the Pi. Zeek is held at the bundle's version.
- Industrial control system reporting from Zeek's own Modbus, DNP3 and MQTT analysers (`ics_wazuh.log`).
- First sightings on plant networks (`ZEEK_OT_NETS`), with the `zeek-pinode-first-seen` command.
- Detections for remote access and tunnelling services, cryptocurrency mining, rogue DHCP servers, cleartext LDAP binds, SMB version 1, and filtered Kerberos, NTLM, DCE/RPC and SMB file logs for the Windows rules.
- A release workflow, a test that updates from the previous release, a security policy (`SECURITY.md`) and this changelog.

### Changed

- `WAZUH_LOGS=default` follows the standard set of logs as it grows; a configuration that still lists an earlier default is read as `default`.
- The agent's log collector queue is 32,768 lines, so records are not lost while the agent reloads.

### Known limitations

- Performance figures in the README are planning figures and have not been measured on hardware.
- The test capture exercises Modbus and DNP3 only among the ICS parsers' protocols, and no NTLM traffic.
