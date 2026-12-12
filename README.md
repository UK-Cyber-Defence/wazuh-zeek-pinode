<a href="https://cyber-defence.io"><picture><source media="(prefers-color-scheme: dark)" srcset="images/logo-dark.svg"><img src="images/logo-light.svg" alt="UK Cyber Defence" align="right" width="100" height="100"></picture></a>

# Wazuh Zeek Pi Node — UK Cyber Defence [![UK Cyber Defence][brand-shield]][site-url]
> A Zeek network sensor on a Raspberry Pi that reports to Wazuh: small, quiet and at home on any site.

[![CI][ci-shield]][ci-url]
[![Stars][stars-shield]][stars-url]
[![Forks][forks-shield]][forks-url]
[![Licence][license-shield]][license-url]
[![Last commit][commit-shield]][commit-url]
[![Raspberry Pi 4 | 5][pi-shield]][pi-url]
[![Zeek 9.0 LTS][zeek-shield]][zeek-url]
[![Wazuh 4.14][wazuh-shield]][wazuh-url]
[![Raspberry Pi OS 64-bit][pios-shield]][pios-url]
[![Ubuntu 26.04 LTS][ubuntu-shield]][ubuntu-url]
[![Community][matrix-shield]][matrix-url]
[![Visit us][site-shield]][site-url]

<p align="center">
  <a href="https://cyber-defence.io"><strong>UK Cyber Defence »</strong></a>
  <br />
  <a href="https://docs.zeek.org/">Zeek Docs</a> · <a href="https://documentation.wazuh.com/4.14/">Wazuh Docs</a> · <a href="https://www.raspberrypi.com/documentation/">Raspberry Pi Docs</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh">Wazuh Rules</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh-zeek-node">Server Edition</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/issues">Report an issue</a>
</p>

A network sensor built on a Raspberry Pi. It watches a network with [Zeek](https://zeek.org/) and reports what it finds to Wazuh managers (your own, or UK Cyber Defence's for clients of its SOC), where the Zeek rules in the public ruleset, [UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh), turn it into alerts in Pulse. It is the Raspberry Pi edition of [UK-Cyber-Defence/wazuh-zeek-node](https://github.com/UK-Cyber-Defence/wazuh-zeek-node): the same Zeek scripts, the same logs and the same rules, installed directly on the Pi with no containers, and tuned for a small, low-power, unattended device.

A Pi node suits places where a server would be out of proportion: a branch office, a small business, a vessel, a site office or a single internet link. It sits on a switch's mirror port, takes no address on the network it watches, and needs nothing from that network but the copy of its traffic.

This guide takes you from an unopened Raspberry Pi to a sensor whose alerts you have seen arrive in Wazuh. Work through the sections in order the first time.

## Contents

1. [What you need](#1-what-you-need)
2. [How the sensor is connected](#2-how-the-sensor-is-connected)
3. [Write the operating system](#3-write-the-operating-system)
4. [First boot and updates](#4-first-boot-and-updates)
5. [Set up the management connection](#5-set-up-the-management-connection)
6. [Mirror the traffic to the Pi](#6-mirror-the-traffic-to-the-pi)
7. [Prepare the Wazuh side](#7-prepare-the-wazuh-side)
8. [Install the sensor](#8-install-the-sensor)
9. [Check that it works](#9-check-that-it-works)
10. [Day-to-day operation](#10-day-to-day-operation)
11. [Configuration reference](#11-configuration-reference)
12. [What the sensor sends and detects](#12-what-the-sensor-sends-and-detects)
13. [Health checks and Pi-specific alerts](#13-health-checks-and-pi-specific-alerts)
14. [Security](#14-security)
15. [Troubleshooting](#15-troubleshooting)
16. [Removing the sensor](#16-removing-the-sensor)
17. [Testing and development](#17-testing-and-development)
18. [Licence](#18-licence)

## 1. What you need

| Item | Recommendation | Why |
|---|---|---|
| Raspberry Pi | Raspberry Pi 5 with 8 GB (Pi 5 with 4 GB, or Pi 4 with 4 GB, for quieter networks; 2 GB is the minimum) | Zeek needs memory and a fast core; the Pi 5 has roughly twice the Pi 4's speed. |
| Power supply | The official Raspberry Pi supply: 27 W USB-C for a Pi 5, 15 W USB-C for a Pi 4 | An under-powered Pi slows itself down and drops packets. The sensor reports under-voltage to Wazuh. |
| Cooling | The official Active Cooler (Pi 5) or a case with a fan or a passive heatsink case (Pi 4) | A Pi slows itself down at 80 °C; Zeek keeps one core busy all the time. |
| Storage | An NVMe SSD on an M.2 HAT+ (Pi 5), or a USB 3 SSD (Pi 4 or 5), of 128 GB or more | Zeek writes all the time. A microSD card works for a trial but wears out; an SSD is faster and lasts. |
| Management connection | A USB 3 Gigabit Ethernet adapter, or the Pi's Wi-Fi | The built-in Ethernet port becomes the capture port, so the Pi needs a second way onto the network for management and for reporting to Wazuh. |
| Traffic source | A managed switch with port mirroring (SPAN), or a network TAP | Copies the traffic to be watched to the Pi's capture port. |
| Cables and case | Two network cables; a case that fits the cooler and HAT | |
| Another computer | With [Raspberry Pi Imager](https://www.raspberrypi.com/software/) and an SSH client | To write the operating system and manage the Pi. |

The sensor runs on a 64-bit operating system only: **Raspberry Pi OS Lite (64-bit)**, based on Debian 13 "trixie", or **Ubuntu Server 26.04 LTS (64-bit)**. Both are tested; choose whichever your team already maintains. The 32-bit editions are refused.

As a starting point, a Pi 4 suits sustained traffic up to about 100 Mbit/s and a Pi 5 up to about 250 Mbit/s with the default settings. These are planning figures, not limits: the sensor measures its own packet loss and raises an alert in Wazuh (rule 150115) if it cannot keep up, which is the figure to trust for a particular network.

## 2. How the sensor is connected

```
                         ┌──────────────── Raspberry Pi ────────────────┐
   switch mirror port ──►│ eth0  (capture: no address, promiscuous)     │
   or network TAP        │                                               │
                         │ Zeek 9.0 ──► JSON logs ──► Wazuh agent ──────┼──► management network
   management network ◄──│ USB Ethernet or Wi-Fi (address, default route)│      │
                         └───────────────────────────────────────────────┘      ▼
                                                     Wazuh managers (1514/tcp, 1515/tcp)
                                                     the address in WAZUH_MANAGER  
```

The built-in Ethernet port (`eth0`) receives the mirrored traffic and never has an address, so nothing on the watched network can reach the sensor through it. The management connection (a USB Ethernet adapter or Wi-Fi) carries everything else. From the management connection the Pi needs to reach the following:

| Destination | Port | Purpose |
|---|---|---|
| Wazuh managers (the address in `WAZUH_MANAGER`) | 1514/tcp, 1515/tcp | Sending events; enrolling the agent (once). |
| `download.opensuse.org` | 443/tcp | Zeek packages (installation and updates). |
| `packages.wazuh.com` | 443/tcp | Wazuh agent package (installation and upgrades). |
| `raw.githubusercontent.com`, `github.com` | 443/tcp | The threat intelligence lists (daily) and this repository. |
| The operating system's mirrors (`deb.debian.org` and `archive.raspberrypi.com`, or `ports.ubuntu.com`) | 80/tcp, 443/tcp | Operating system updates. |
| A time server (the operating system's default, or your own) | 123/udp | Network time; most Pis have no battery clock. |

## 3. Write the operating system

If the Pi will boot from an NVMe or USB SSD, connect the SSD to your computer with a USB adapter and write the image to it directly. A Pi 5 with current firmware and no microSD card inserted boots from NVMe without further setting.

1. Start Raspberry Pi Imager. Choose your Pi model, then the operating system: *Raspberry Pi OS (other) → Raspberry Pi OS Lite (64-bit)*, or *Other general-purpose OS → Ubuntu → Ubuntu Server 26.04 LTS (64-bit)*. Choose the SSD or card as the storage.
2. When Imager offers to customise the operating system, accept and set:
   - **Hostname**: the sensor's name, for example `zeek-cust-01`. It becomes the Wazuh agent name.
   - **Username and password**: an administrator account (not `pi`), with a strong password.
   - **Wireless LAN**: only if Wi-Fi will be the management connection. Set the wireless country.
   - **Locale settings**: time zone `Etc/UTC`.
   - **SSH**: enabled, with **public-key authentication only**; paste your public key.
3. Write the image and fit the storage to the Pi.

## 4. First boot and updates

For the first boot, connect the Pi to a network on which it can get an address: through the USB adapter or Wi-Fi if you already can, otherwise through `eth0` for now (step 5 moves management off `eth0`). Power it on, find its address from your DHCP server, and log in:

```bash
ssh <admin-user>@<pi-address>
```

Bring the system up to date and, on Raspberry Pi OS, update the Pi's firmware, then restart:

```bash
sudo apt update && sudo apt full-upgrade -y
sudo rpi-eeprom-update -a        # Raspberry Pi OS only; not needed on Ubuntu
sudo reboot
```

## 5. Set up the management connection

The installer refuses to use `eth0` for capture while it is the Pi's route to the network, because it would cut you off. Set up the management connection first.

**Wi-Fi.** If you set Wi-Fi in Imager, it is already the management connection once `eth0` is unplugged. Check with `ip -br addr` that `wlan0` has an address.

**USB Ethernet on Raspberry Pi OS.** Plug in the adapter and connect it to the management network. NetworkManager configures it automatically. `ip -br addr` shows it (usually as `eth1`) with an address.

**USB Ethernet on Ubuntu Server.** Ubuntu configures only `eth0` out of the box. Plug in the adapter, find its name (it starts `enx`) with `ip -br link`, and give it a configuration using the example in this repository:

```bash
sudo apt install -y git
git clone https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode.git
cd wazuh-zeek-pinode
sudo install -m 0600 config/netplan-management-example.yaml /etc/netplan/60-zeek-pinode-management.yaml
sudo nano /etc/netplan/60-zeek-pinode-management.yaml     # put in your adapter's name
sudo netplan try                                           # keeps the change only if you confirm it
```

The example renames the adapter to `mgmt0`. Then reconnect over SSH using the management connection's address, and unplug the cable from `eth0`. Confirm that the default route now uses the management interface:

```bash
ip route show default            # must not mention eth0
```

## 6. Mirror the traffic to the Pi

Connect `eth0` to the switch port that receives the mirrored traffic, or to the monitor port of a TAP. On the switch, mirror the port that carries the traffic you want to watch (normally the uplink to the firewall or router, which sees everything entering and leaving the site) to the Pi's port, in both directions. The commands depend on the switch; on a Cisco IOS switch, for example:

```
monitor session 1 source interface GigabitEthernet1/0/1 both
monitor session 1 destination interface GigabitEthernet1/0/24
```

On UniFi, Aruba, HPE, Netgear and most other managed switches the setting is called *Port Mirroring* or *Monitor Port* in the web interface. Mirror no more traffic than the Pi can analyse: one uplink rather than the whole switch.

## 7. Prepare the Wazuh side

### With your own Wazuh

The sensor is open source and works with any Wazuh 4.14 deployment. Nothing in it contacts UK Cyber Defence unless you configure it to. Three things are needed on the manager, and a handful of settings on the sensor.

**On the manager**

1. **The rules.** Three files from the public ruleset, [UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh): `rules/132700-zeek.xml`, `rules/150000-zeek_sensor.xml` and `rules/150200-zeek_ics.xml`. They stand alone: 179 rules, numbered 132700 to 132733 and 150000 to 150256, which use Wazuh's built-in JSON decoder and no lists. Check that your own rules do not use those numbers, then copy the files in and restart the manager. On a cluster, do this on the master, which copies custom rules to the workers.

   ```bash
   git clone https://github.com/UK-Cyber-Defence/wazuh.git
   sudo install -o wazuh -g wazuh -m 0660 wazuh/rules/132700-zeek.xml wazuh/rules/150000-zeek_sensor.xml \
       wazuh/rules/150200-zeek_ics.xml /var/ossec/etc/rules/
   sudo systemctl restart wazuh-manager
   ```

   The ruleset's own README describes deploying the whole ruleset with its `deploy.sh`, which is another way to the same result.

2. **Enrolment by password.** The sensor's agent enrols with a password. In the `<auth>` section of the manager's `/var/ossec/etc/ossec.conf` set `<use_password>yes</use_password>`, put the password in `/var/ossec/etc/authd.pass` (owner `root:wazuh`, mode `0640`), and restart the manager. This is the arrangement the end-to-end test uses.

3. **The agent group.** With `ZEEK_CLIENT` empty the agent joins the group `default`, which always exists. If you set `ZEEK_CLIENT=CUST`, the agent asks for the group `Linux_CUST`, and enrolment fails unless that group exists: create it with `sudo /var/ossec/bin/agent_groups -a -g Linux_CUST -q`, or name groups of your own in `WAZUH_AGENT_GROUPS`.

The manager must be the same version as the agent or newer. The installer installs agent 4.14.11; `--wazuh-version` installs another 4.x release to match an older manager.

**On the sensor**

| Setting | What to put |
|---|---|
| `ZEEK_INTERFACES` | The capture interface or interfaces. |
| `ZEEK_LOCAL_NETS` | Your internal networks. The rules depend on this being right. |
| `WAZUH_MANAGER` | Your manager, or the load balancer in front of your managers. Required; there is no default. |
| `WAZUH_REGISTRATION_SERVER` | Only if enrolment is served from a different address. |
| `WAZUH_MANAGER_CA_FILE` | Recommended: the CA certificate of your manager, so that the agent will not hand the enrolment password to anything else. |
| `WAZUH_AGENT_GROUPS` | Only if the default described above does not suit. |
| `ZEEK_CLIENT` | Optional: a short label for the site, added to every record as `_client`. |
| `ZEEK_DOMAIN_CONTROLLERS` and the other site roles | Before the sensor goes live, or replication between domain controllers alerts as DCSync. |

Then install as described below. Alerts arrive on your manager under the rule numbers above; every record carries the sensor's name in `_sensor`.

**What contacts whom**

- The agent talks to the manager you name, and to nothing else.
- Once a day the sensor downloads threat intelligence lists from the public ruleset on GitHub (`raw.githubusercontent.com`). `ZEEK_INTEL_SYNC=no` turns that off, and `ZEEK_INTEL_BASE_URL` points it at lists of your own in the same format.
- Reporting to Pulse, UK Cyber Defence's portal, is off. It starts only if the sensor is enrolled with a code issued from Pulse, which is for UK Cyber Defence's own deployments.

### For a UK Cyber Defence deployment

A sensor deployed for a client of UK Cyber Defence's SOC is configured the same way, with these values:

- `WAZUH_MANAGER=xdr.hedsec.cyber-defence.io`.
- `ZEEK_CLIENT` is the client's short code as stored in Pulse (for example `CUST`). It is added to every record and decides the agent group.
- The agent group `Linux_<code>` must exist on the managers, or enrolment fails. On the Wazuh master node: `sudo /var/ossec/bin/agent_groups -a -g Linux_CUST -q`.
- The enrolment password comes from the SOC. Do not put it in email or tickets; copy it straight into the password file.
- The sensor is then enrolled with Pulse, with a single-use code issued from Pulse, so that it appears on the client's dashboard (see "Reporting to Pulse").

## 8. Install the sensor

On the Pi, as your administrator account:

```bash
sudo apt install -y git
git clone https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode.git   # skip if you cloned it in step 5
cd wazuh-zeek-pinode
sudo ./install.sh
```

The first run checks the Pi, installs an example configuration at `/etc/zeek-pinode/zeek-pinode.conf`, and stops so that you can fill it in. Edit it:

```bash
sudo nano /etc/zeek-pinode/zeek-pinode.conf
```

At minimum set `ZEEK_INTERFACES` (normally `eth0`), `ZEEK_LOCAL_NETS` (the internal address ranges, which Zeek uses to tell inbound from outbound traffic) and `WAZUH_MANAGER` (the manager the sensor reports to; see [section 7](#7-prepare-the-wazuh-side)). A UK Cyber Defence deployment also sets `ZEEK_CLIENT` (the short code). Every setting is explained in the file and in [section 11](#11-configuration-reference). Then store the enrolment password, readable by root alone, without echoing it to the screen or the shell history:

```bash
sudo install -m 0600 /dev/null /etc/zeek-pinode/wazuh-registration.pass
sudo nano /etc/zeek-pinode/wazuh-registration.pass        # paste the password, save
```

Run the installer again. `--firewall` takes the management network's range and closes every inbound port except SSH from that range, so make sure the range includes the computer you are connecting from; `--watchdog` makes the Pi restart itself if it ever hangs. Both are recommended:

```bash
sudo ./install.sh --firewall 192.168.1.0/24 --watchdog
```

The installer:

1. checks the Pi model, the operating system, memory, storage and network time, and refuses a 32-bit system or a capture interface that carries the default route;
2. tells NetworkManager or systemd-networkd to leave the capture interface without an address;
3. adds the Zeek and Wazuh package repositories, each trusted only through a signing key whose fingerprint is fixed in the script, and allows only the Wazuh agent to come from the Wazuh repository;
4. installs Zeek 9.0 and the Wazuh agent 4.14.11 (held at that version so that no update can make it newer than the managers);
5. creates the `zeek` user, installs the sensor's scripts in `/opt/zeek-pinode` and its systemd services;
6. with `ZEEK_ICS=yes`, downloads the bundle of ICS protocol parsers built for the installed Zeek, checks it against the SHA-256 fixed in this repository, installs it and holds Zeek at that version (see [the ICS protocol parsers](#the-ics-protocol-parsers));
7. checks the configuration and writes the Zeek and agent configuration;
8. with `OS_AUTO_UPDATES=yes`, which is the default, sets the operating system to install its security updates every day without touching Zeek or the agent, and to restart at `OS_AUTO_REBOOT` when an update needs it (see [day-to-day operation](#10-day-to-day-operation));
9. starts Zeek and then the agent;
10. reports whether the agent has connected to the managers, Zeek's status and the first health result.

Every step is logged to `/var/log/zeek-pinode-install.log`. If `eth0` still had an address from before, the installer says so: restart the Pi to release it.

```bash
sudo reboot
```

## 9. Check that it works

Log back in after the restart and work through these checks. Each should pass before you move on.

**Zeek is running.**

```bash
sudo -u zeek /opt/zeek/bin/zeekctl status
```

The `zeek` line shows `running`.

**The capture port is up and has no address.**

```bash
ip -br addr show eth0
```

It shows `UP` and no IP address.

**Zeek sees traffic.** After a minute or two, connection records appear:

```bash
sudo tail -n 3 /opt/zeek/logs/current/conn.log
sudo tail -n 1 /opt/zeek/logs/current/capture_loss.log
```

In the capture-loss line, `acks` should be above zero and `percent_lost` close to zero. If no records appear, the mirror port is not delivering traffic: see [Troubleshooting](#15-troubleshooting).

**The health check passes.**

```bash
sudo tail -n 1 /opt/zeek/logs/zeek_health.log
```

It shows `"health":"ok"`, the CPU temperature, `"clock_synced":"yes"` and `"throttled":"0x0"`.

**The agent is connected.**

```bash
sudo grep status= /var/ossec/var/run/wazuh-agentd.state
```

It shows `status='connected'`. The agent also appears under its name in the Wazuh agent list.

**An alert reaches Wazuh.** From any computer whose traffic the Pi watches, open `https://dns.google` in a browser. Within a minute or two Wazuh raises rule **150030** (*connected to DNS-over-HTTPS service dns.google*) for that computer, with `_sensor` set to the Pi's name and `_client` to the client code. If it does, the whole chain works: mirror port, Zeek, agent, managers and rules.

## 10. Day-to-day operation

The sensor looks after itself. Every five minutes a timer archives and expires Zeek's logs and runs the health check, which restarts Zeek if it has stopped (at most three times an hour, after which the alert stays raised for someone to look at). Once a day another timer refreshes the threat intelligence. Zeek's logs are rotated hourly and kept, compressed, for `ZEEK_LOG_RETENTION_DAYS` days (seven by default).

| Task | Command |
|---|---|
| Zeek status | `sudo -u zeek /opt/zeek/bin/zeekctl status` |
| Latest health result | `sudo tail -n 1 /opt/zeek/logs/zeek_health.log` |
| Agent connection | `sudo grep status= /var/ossec/var/run/wazuh-agentd.state` |
| Live logs | `/opt/zeek/logs/current/` |
| Archived logs | `/opt/zeek/logs/YYYY-MM-DD/` |
| The sensor's own messages | `journalctl -u zeek -u zeek-health -u zeek-intel-sync -u zeek-nic-tune` |
| Refresh the intelligence now | `sudo systemctl start zeek-intel-sync` |
| Apply a configuration change | `sudo systemctl restart zeek wazuh-agent` |
| Check the agent configuration only | `sudo /opt/zeek-pinode/bin/wazuh-agent-configure --check` |
| Are the ICS parsers installed for this Zeek? | `/opt/zeek-pinode/bin/zeek-pinode-ics-install --check` |
| Is the sensor reporting to Pulse? | `sudo /opt/zeek-pinode/bin/zeek-pinode-sync status` |
| Stop the sensor | `sudo systemctl stop wazuh-agent zeek` |

**Updating the sensor.** Pull the repository and run the installer again. It never overwrites the configuration or the password:

```bash
cd ~/wazuh-zeek-pinode && git pull && sudo ./install.sh
```

**Reporting to Pulse.** A sensor can report itself to the Pulse portal, where it then appears on the client's dashboard with its health, packet loss, versions and last contact. In Pulse, staff add the sensor to the client with the same name as `ZEEK_SENSOR_NAME`, and Pulse issues a one-time enrolment code. On the sensor:

```bash
sudo /opt/zeek-pinode/bin/zeek-pinode-sync enrol --url https://pulse.cyber-defence.io
```

and type the code at the prompt (or give `install.sh` `--pulse-url` and `--pulse-code-file`, which deletes the file once the code is used). Enrolment makes a signing key that never leaves the sensor and registers its public half with Pulse. From then on a timer sends one HTTPS request to Pulse about every five minutes, signed with that key. The sensor only calls out: nothing listens, and the only new requirement is outbound HTTPS from the management interface to Pulse.

The report holds the sensor's health record, the versions of the sensor, Zeek and the agent, the capture interfaces and measured packet loss, and whether the agent is connected. At enrolment the sensor also sends the present values of the settings listed in `lib/managed-settings.conf`, so that Pulse shows the sensor as it is. It never sends traffic, logs, the Wazuh enrolment password or its own key. This release reports only: settings are still changed on the sensor, not from Pulse.

The Pulse module that receives these reports is being built to the same specification; until it is in service there is nothing to enrol with, and a sensor that is not enrolled sends nothing. If Pulse cannot be reached, or revokes the sensor, the sensor carries on monitoring exactly as before; only what Pulse shows is affected. `sudo /opt/zeek-pinode/bin/zeek-pinode-sync status` says whether the sensor is enrolled and how the last report went.

**Releases.** Each release is a tag on `main` named after the version (`1.0.0-beta.3`, for example) and a GitHub Release, and `CHANGELOG.md` says what changed in it and what needs doing when updating. Install a release, not whatever `main` holds that day: after cloning, run `git checkout <version>` with the latest version from the [releases page](https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/releases). The version a sensor runs is in `/opt/zeek-pinode/VERSION` and in the `version` field of every health record, so it can be read on the managers. To update a sensor, read the new release's notes and then:

```bash
cd ~/wazuh-zeek-pinode && git fetch --tags && git checkout <version> && sudo ./install.sh
```

While the version carries a `-beta` suffix, settings may still change between releases. Security problems are reported as `SECURITY.md` describes.

**Operating system updates.** The sensor keeps its operating system patched by itself. With `OS_AUTO_UPDATES=yes`, which is the default, the installer sets up `unattended-upgrades` to run every day and install what the operating system's own configuration of it allows: on Ubuntu and on Debian that is their security updates. Zeek and the Wazuh agent are excluded by name, so an automatic update never changes either. When an update needs a restart, a new kernel for example, the sensor restarts at the time in `OS_AUTO_REBOOT` (03:30 by default, in the sensor's local time) and sees nothing for the minute or so that takes. With `OS_AUTO_REBOOT=no` it never restarts itself, and the `reboot_required` field of its health record says `yes` until someone restarts it. After changing either setting, apply it:

```bash
sudo /opt/zeek-pinode/bin/zeek-pinode-os-updates
```

Three limits are worth knowing. On Raspberry Pi OS the kernel and firmware come from Raspberry Pi's own repository, which the automatic updates do not cover, so those still need `sudo apt update && sudo apt full-upgrade -y` and a restart from time to time; on Ubuntu the kernel is covered. A sensor with no route to the operating system's package servers cannot update itself: set `OS_AUTO_UPDATES=no` and patch it another way. And the automatic updates need `apt-daily.timer` and `apt-daily-upgrade.timer`, which the installer enables.

**Updating Zeek.** Zeek's patch releases in the 9.0 series are not installed automatically, because Zeek has to be restarted afterwards. Install them by hand and restart Zeek:

```bash
sudo apt update && sudo apt full-upgrade -y && sudo systemctl restart zeek
```

A sensor with `ZEEK_ICS=yes` is the exception: its Zeek packages are held, so this leaves Zeek alone, because the ICS parsers are built for one Zeek version and Zeek does not start with parsers built for another. Zeek moves forward on such a sensor when the sensor itself is updated (`git pull && sudo ./install.sh`) and this repository pins a bundle of parsers for the newer Zeek; until it does, the installer says that it is keeping the current Zeek.

**Upgrading the Wazuh agent.** The agent is held at the version the managers run, because an agent must never be newer than its manager. Once the managers have been upgraded:

```bash
sudo ./install.sh --wazuh-version <managers' version, for example 4.14.12-1>
```

## 11. Configuration reference

All settings live in `/etc/zeek-pinode/zeek-pinode.conf` as `KEY=value` lines. The file is read, never executed: unknown keys are refused, every value is checked, and an empty value means the default. It must belong to root and must not be writable by anyone else. Apply a change with `sudo systemctl restart zeek wazuh-agent`.

| Key | Default | Meaning |
|---|---|---|
| `ZEEK_INTERFACES` | (required) | Capture interface(s), comma-separated. Normally `eth0`. A Wi-Fi interface is refused. |
| `ZEEK_WORKERS` | `auto` | Zeek workers per interface. `auto` means one, run as a single standalone Zeek process, which is right for a Pi. `2` or `3` runs a small Zeek cluster on a Pi with 8 GB or more. |
| `ZEEK_LOCAL_NETS` | RFC 1918 ranges and `fc00::/7` | The client's internal networks. The rules depend on these being right. |
| `ZEEK_LOCAL_ZONES` | | Internal DNS zones, used to spot internal names resolving to external addresses. |
| `ZEEK_SENSOR_NAME` | host name | Sensor and agent name. |
| `ZEEK_CLIENT` | | A short code for the site or organisation; added to every record as `_client` and used for the default agent group `Linux_<code>`. Optional with your own Wazuh. A UK Cyber Defence deployment uses the client's short code from Pulse. |
| `ZEEK_LOG_RETENTION_DAYS` | `7` | Days of compressed logs kept on the Pi. Raise it on an SSD. |
| `ZEEK_CAPTURE_FILTER` | | Optional BPF filter for all capture, for example `not (vlan 300)`. |
| `ZEEK_AF_PACKET_BUFFER_MB` | `64` | Capture ring buffer per worker (at most 512). |
| `ZEEK_NIC_TUNING` | `yes` | Turn off the capture port's offloads and enable promiscuous mode at start-up. |
| `ZEEK_SHIP_REJECTED` | `no` | Also send every refused connection attempt to Wazuh, for the Wazuh blog rules 132703 and 132704. The sensor's own scan detection reports scans either way. |
| `ZEEK_SCAN_IGNORE` | | Sources never reported as scanners, such as an authorised vulnerability scanner. |
| `ZEEK_ICS` | `no` | `yes` adds the CISA ICSNPP parsers for further industrial protocols, installed from a checksummed bundle and never compiled on the Pi (see [the ICS protocol parsers](#the-ics-protocol-parsers)). Run `install.sh` again after changing it. |
| `ZEEK_ICS_REPEAT_MINUTES` | `10` | An identical industrial operation is reported once and then at most once in this many minutes, with a count of the repeats. |
| `ZEEK_ALLOWED_SERVICE_DOMAINS` | | Domains of remote access tools, tunnelling services and file-sharing sites the client uses legitimately (for example `teamviewer.com`). They are never reported. |
| `ZEEK_DHCP_SERVERS` | | The network's DHCP servers. When set, any other host answering DHCP requests is reported as a rogue DHCP server. |
| `ZEEK_DOMAIN_CONTROLLERS` | | Site role: the domain controllers, as addresses or CIDR networks. Replication between listed controllers is not reported; a print spooler notification sent to one is (PrinterBug). Written on `dce_rpc_wazuh` records as `orig_dc` and `resp_dc`. |
| `ZEEK_ICS_MASTERS` | | Site role: SCADA servers, HMIs and historians that operate the process routinely. |
| `ZEEK_ICS_ENGINEERING` | | Site role: engineering workstations that program and configure controllers. |
| `ZEEK_APPROVED_INBOUND_HOSTS` | | Site role: internal hosts meant to be reached from the internet on an administrative port (a bastion or VPN concentrator). Written on `conn_wazuh` records as `resp_approved`. |
| `ZEEK_FIRST_SEEN` | `yes` | Report first sightings on industrial networks (see section 12). |
| `ZEEK_FIRST_SEEN_LEARN_DAYS` | `7` | Days after the first-seen database is created during which the sensor learns silently. `0` reports from the start. |
| `ZEEK_FIRST_SEEN_FORGET_DAYS` | `180` | A sighting not repeated for about this many days is forgotten, and reported if it returns. `0` never forgets. |
| `ZEEK_OT_NETS` | | Plant networks in which every new device is reported. Leave empty on office networks. |
| `ZEEK_INTEL_SYNC` | `yes` | Refresh the threat intelligence daily. |
| `ZEEK_INTEL_BASE_URL` | the public ruleset's `lists/` | Where the intelligence lists come from. |
| `PI_TEMP_WARN_C` | `80` | CPU temperature at which the health check reports the sensor as degraded (50 to 85). |
| `OS_AUTO_UPDATES` | `yes` | Install the operating system's security updates automatically every day. Zeek and the agent are never changed this way. Apply a change with `zeek-pinode-os-updates`. |
| `OS_AUTO_REBOOT` | `03:30` | When an update needs a restart, restart at this time (`HH:MM`, the sensor's local time). `no` never restarts; the health record then reports that a restart is needed. Apply a change with `zeek-pinode-os-updates`. |
| `WAZUH_MANAGER` | | Required. The Wazuh manager the agent reports to, or the load balancer in front of the managers. There is no default. |
| `WAZUH_MANAGER_PORT` | `1514` | |
| `WAZUH_REGISTRATION_SERVER` | `WAZUH_MANAGER` | Enrolment service. |
| `WAZUH_REGISTRATION_PORT` | `1515` | |
| `WAZUH_REGISTRATION_PASSWORD_FILE` | `/etc/zeek-pinode/wazuh-registration.pass` | The enrolment password; must be readable by its owner only. |
| `WAZUH_MANAGER_CA_FILE` | | CA certificate of the enrolment service. When set, the agent refuses to enrol with a manager it cannot verify. |
| `WAZUH_AGENT_NAME` | `ZEEK_SENSOR_NAME` | |
| `WAZUH_AGENT_GROUPS` | `Linux_<ZEEK_CLIENT>`, or `default` without `ZEEK_CLIENT` | Agent groups; each must exist on the managers. |
| `WAZUH_LOGS` | `default` | Zeek logs sent to Wazuh; see [section 12](#12-what-the-sensor-sends-and-detects). |
| `WAZUH_EPS` | `500` | Events per second the agent may send (at most 1,000). |
| `WAZUH_HOST_MONITORING` | `yes` | File integrity monitoring, configuration assessment, rootkit checks, inventory and the system journal for the Pi itself. |

## 12. What the sensor sends and detects

Zeek writes its logs as JSON. Every record carries `_path` (the log it came from), `_sensor` (the Pi's name) and `_client` (the client code), so it can be traced back once it reaches Graylog and Pulse. The Pi keeps the full logs; the agent sends only those the rules use, listed in `WAZUH_LOGS`. The word `default` there stands for the standard set below, which grows as the sensor gains detections, so a Pi whose `WAZUH_LOGS` contains `default` sends each new log when it is upgraded. Name a log to add it and put `-` before one to drop it, for example `WAZUH_LOGS=default modbus -software`. The standard set:

| Log | Volume | Used for |
|---|---|---|
| `notice` | low | Zeek's and the sensor's detections: scans, password guessing, DNS tunnelling, TLS weaknesses, Heartbleed, packet loss. |
| `intel` | low | Sightings of indicators from the UK Cyber Defence lists. |
| `conn_wazuh` | low | Only connections worth an alert: internet hosts reaching internal administrative or industrial services, internal hosts using SMB, RDP, industrial protocols and similar towards the internet, SSH on other ports, SOCKS or IRC to the internet, large uploads, long connections to the internet, cleartext services. |
| `files_wazuh` | low | Only executables, scripts, installers and disk images transferred, including executables named as documents or images. |
| `ics_wazuh` | low | Industrial control system operations (below). |
| `kerberos_wazuh`, `ntlm_wazuh`, `dce_rpc_wazuh`, `smb_files_wazuh` | low | Only the Windows records the rules use: Kerberoasting, Kerberos and NTLM password spraying, account guessing, DCSync, registry hive dumps, remote service, task and WMI execution, coerced authentication, PrintNightmare, Zerologon, tools written to administrative shares. |
| `dns` | high | DGA malware, DNS tunnelling, unusually long names. |
| `http`, `ssl` | medium | Log4Shell, payloads fetched by IP address, PowerShell web requests, path traversal, passwords over plain HTTP, DNS over HTTPS. |
| `ssh`, `ftp`, `snmp`, `rdp`, `software`, `smb_mapping` | low | Logins from the internet, cleartext FTP, default SNMP communities, legacy RDP, administrative shares, new software. |
| `capture_loss`, `reporter` | low | Sensor health. |

The full `kerberos`, `ntlm`, `dce_rpc` and `smb_files` logs are busy where Windows servers talk to each other; the `_wazuh` copies carry only what the rules use, and the rules match either. The health line in `/opt/zeek/logs/zeek_health.log` is always sent. Earlier releases wrote the whole default list into the configuration file; a `WAZUH_LOGS` that still holds one of those lists exactly is read as `default`. A list written by hand without `default` is used as it stands, and `wazuh-agent-configure` names the default logs it leaves out each time it runs.

When the agent restarts or reloads, as it does whenever the managers change its group's shared configuration, its log collector resumes each log from where it stopped and reads the backlog faster than the reloading agent takes it. The sensor raises the collector's queue from 1,024 lines to 32,768 (`logcollector.queue_size` in `local_internal_options.conf`), so a restart's backlog is queued rather than dropped.

The sensor adds its own Zeek scripts to Zeek's standard detections: port and address scan detection (`UKCD::Port_Scan`, `UKCD::Address_Scan`), DNS tunnelling detection (`UKCD::DNS_Tunnelling`), the use of about forty remote access tools, tunnelling services and anonymous file-sharing sites (`UKCD::Remote_Access_Tool`, `UKCD::Tunnel_Service`, `UKCD::File_Sharing_Service`, once per host and service per day), LDAP passwords sent without TLS (`UKCD::LDAP_Cleartext_Bind`), servers accepting SMB version 1 (`UKCD::SMBv1_In_Use`), rogue DHCP servers when `ZEEK_DHCP_SERVERS` is set (`UKCD::Unknown_DHCP_Server`), cryptocurrency miners signing in to a pool, and daily threat intelligence. `zeek-pinode-intel-sync` downloads the Hive lists and the malicious-ioc lists from the ruleset repository, checks every entry, and writes them in `/var/lib/zeek-pinode/intel/`. Zeek then matches the indicators against every connection, DNS lookup, web host name, TLS server name and file it sees. An indicator expires three days after its last refresh, so entries removed from the lists drop out of the sensor.

The alerts themselves come from the ruleset's rules 132700 to 132733, 150000 to 150142 and 150200 to 150256, described in its README under *Zeek Network Sensor Rules*. The Pi node and the server node produce identical records, so the same rules serve both.

### Industrial control systems

A Pi on a plant or building-management switch is often the only view of controllers, RTUs and building systems, which rarely run an agent. The sensor turns Zeek's own Modbus, DNP3 and MQTT analysis into one record per operation in `ics_wazuh.log`, with the same fields for every protocol: `ics_protocol`, `ics_category`, `ics_operation`, `ics_detail` (register addresses and values, the diagnostics sub-function, the DNP3 output and command, the MQTT client; never a password), `ics_unit`, `ics_status`, `ics_src` (the host that issued the operation), `ics_dst`, `ics_direction` and `ics_repeats`.

It reports writes to coils and registers, DNP3 output commands, stops, restarts and forced listen-only mode, program, UMAS, firmware and file transfers, configuration and clock changes, refused MQTT sign-ins, device identification, diagnostics, protocol errors, and outstations reporting a restart or trouble. Reads inside the monitored networks are the plant's polling and are never sent. An identical operation (the same hosts, protocol, operation, unit and result) is sent at most once every `ZEEK_ICS_REPEAT_MINUTES`, and the next record says how many were held back, so a register written every second reaches Wazuh every ten minutes, not every second; refused sign-ins repeat every ten seconds instead, so password guessing still arrives as a series. The script is the server node's `ics.zeek`, so both produce the same records.

The rules grade each operation by direction and by who issued it. Anything from the internet is level 12. Inside the network the site's roles decide, and the sensor holds them: `ZEEK_ICS_MASTERS` names the SCADA servers and HMIs whose routine writes are counted but not stored, and `ZEEK_ICS_ENGINEERING` the engineering workstations whose program and state changes are recorded at levels 3 to 7. Each record carries the issuing host's role as `ics_src_role` (`master`, `engineering`, `both` or `none`). A stop, restart or program download from a host with no role is level 12. Until both settings are filled in, every write, command and change is treated as coming from an unapproved host. The roles are kept on the sensor and not in lists on the managers because clients that share managers would share those lists, and two sites often use the same private addresses.

### The ICS protocol parsers

Zeek itself understands Modbus, DNP3 and MQTT. With `ZEEK_ICS=yes` the sensor also loads the [CISA ICSNPP](https://github.com/cisagov/ICSNPP) parsers, the same fourteen at the same commits as the server node (`lib/ics-packages.conf`): BACnet, EtherNet/IP and CIP, S7comm and S7comm-plus, OPC UA, PROFINET IO, GE SRTP, Omron FINS, ROC Plus, HART-IP, BSAP, GENISYS and C37.118 synchrophasors, with further detail for Modbus and DNP3. Their operations arrive in `ics_wazuh.log` in the same form as the others, so the same rules apply to them. Leave it at `no` on a network with no such equipment: each parser costs a little memory and processor time.

Building the parsers needs a compiler, the Zeek development packages and the better part of an hour, none of which belongs on a sensor, so the Pi never compiles them. This repository's `ics-bundles` workflow builds them on GitHub's runners into one bundle for each Zeek version, operating system (Ubuntu 26.04, and Debian 13 for Raspberry Pi OS) and architecture, installs each bundle on a test sensor, replays the test capture through it, and only then keeps it. `lib/ics-bundles.conf` lists the bundles a sensor may use, each with its URL and SHA-256. `install.sh` downloads the bundle that fits the sensor and hands it to `zeek-pinode-ics-install`, which installs it only if the SHA-256 is the listed one, the bundle states the sensor's own Zeek version, operating system and architecture, it holds exactly the parsers in `lib/ics-packages.conf`, and every file in it belongs in one of Zeek's two parser directories. It then checks that Zeek loads the parsers, and puts back what was there before if Zeek does not.

Because parsers built for one Zeek version stop another version starting, the installer holds the Zeek packages at the bundle's version (`apt-mark showhold` lists them), and the sensor checks before every start of Zeek that the parsers match the Zeek that is installed, removing them if they do not, so that a mismatch costs the extra protocols and never the sensor. If no bundle is listed for the sensor's Zeek, as can happen for a few days after a Zeek release, or the download fails, the sensor is installed and runs with Zeek's own three analysers; the installer says so, and the health record carries `"ics_parsers":"missing"` and is `degraded` until the parsers are installed:

```bash
cd ~/wazuh-zeek-pinode && git pull && sudo ./install.sh    # picks up a newly listed bundle
```

On a sensor with no route to github.com, download the bundle for its Zeek version, operating system and architecture from this repository's [releases](https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/releases) on another machine, copy it to the Pi and give it to the installer. A listed bundle needs nothing more; for one that is not listed, state its SHA-256 yourself, which is your statement that you trust the file:

```bash
sudo ./install.sh --ics-bundle /path/to/zeek-pinode-ics_9.0.2_debian-13_arm64.tar.gz
sudo ./install.sh --ics-bundle /path/to/bundle.tar.gz --ics-sha256 <64 hexadecimal characters>
```

Setting `ZEEK_ICS=no` and running `install.sh` again removes the parsers and the hold on Zeek.

### First sightings

A plant network changes rarely: the same masters poll the same controllers with the same functions for years, so something seen for the first time deserves a look, and is often the only sign of an intruder using legitimate protocol functions. The sensor records what it sees in an SQLite database, `/var/lib/zeek-pinode/state/first-seen.sqlite`, so reboots and upgrades do not make everything new again, and reports a device appearing on a network listed in `ZEEK_OT_NETS` (`UKCD::New_OT_Device`, rule 150139), two hosts talking over an industrial service for the first time (`UKCD::New_ICS_Peer`, 150140), and a host sending a device a write, control, state, program or configuration operation it has not sent that device before (`UKCD::New_ICS_Operation`, 150141, or 150142 at level 10 for a first stop, restart or program transfer).

For `ZEEK_FIRST_SEEN_LEARN_DAYS` (seven) after the database is created, sightings are recorded silently while the sensor learns the plant's normal traffic. Leave the Pi in place at least that long before relying on these alerts. A sighting that is not repeated for about `ZEEK_FIRST_SEEN_FORGET_DAYS` (180) is forgotten, so a device or an operation that returns after a long absence is reported again. Each sighting is looked up, with a read, at most once an hour; the database is written when something is new and about once a month to renew what is still being seen, so the SD card or SSD sees very few writes.

The database is managed with `zeek-pinode-first-seen`, while Zeek runs:

```sh
sudo /opt/zeek-pinode/bin/zeek-pinode-first-seen status                                   # when learning ends, what is known
sudo /opt/zeek-pinode/bin/zeek-pinode-first-seen list                                     # every entry, in the form approve and forget take
sudo /opt/zeek-pinode/bin/zeek-pinode-first-seen approve device 10.20.30.77               # a new HMI, before it is plugged in
sudo /opt/zeek-pinode/bin/zeek-pinode-first-seen approve peer 502/tcp 10.20.30.77 10.20.30.10
sudo /opt/zeek-pinode/bin/zeek-pinode-first-seen approve op modbus 10.20.30.77 10.20.30.10 WRITE_SINGLE_REGISTER
sudo /opt/zeek-pinode/bin/zeek-pinode-first-seen forget --host 10.20.30.77                # report everything about this host again
sudo /opt/zeek-pinode/bin/zeek-pinode-first-seen relearn                                  # learn silently again from now, keeping what is known
```

`approve` records a planned change before it happens, so that it is not reported; `forget` removes entries, so that they are reported if seen again; `relearn` restarts the learning period after a larger change to the plant. Zeek looks at the database again within the hour, so none of these needs a restart. The protocol and operation names are those in `ics_wazuh.log` (`ics_protocol`, `ics_operation`), and `list` prints every entry in the form the other commands take.

Industrial ports (Modbus, S7, DNP3, EtherNet/IP, BACnet, IEC 60870-5-104, OPC UA, Niagara Fox, CODESYS, Omron FINS, GE SRTP, PROFINET, HART-IP, MELSEC and others) are also checked at connection level, so an internet host reaching one, or an internal host using one towards the internet, raises an alert whether or not Zeek parses the protocol.

## 13. Health checks and Pi-specific alerts

The health check writes one line to `/opt/zeek/logs/zeek_health.log` every five minutes, which the agent sends to Wazuh. It reports one of three states.

| State | When | Wazuh rule |
|---|---|---|
| `ok` | Zeek running, the log disk below 90% full, the CPU below `PI_TEMP_WARN_C`, no current under-voltage or throttling, and the clock synchronised | none (not stored) |
| `degraded` | Any of: the log disk 90% full; the CPU at or above `PI_TEMP_WARN_C`; under-voltage or throttling now; the clock not synchronised; `ZEEK_ICS=yes` but the ICS parsers missing or not the set this release expects; `OS_AUTO_UPDATES=yes` but automatic updates not set up | 150118 (level 7) |
| `down` | A Zeek process is not running. Zeek is restarted automatically | 150119 (level 10) |

The message says which condition applies, and the `ics_parsers` field is `off`, `on`, `outdated` or `missing`. The `os_updates` field is `on` when automatic operating system updates are set up and `off` when they are not, and `reboot_required` is `yes` when an installed update is waiting for a restart; a waiting restart does not make the sensor degraded. Under-voltage means the power supply is too weak or its cable too thin: use the official supply. A high temperature means the Pi needs better cooling or more air around it. An unsynchronised clock matters because a Pi without a battery clock starts with the wrong time after a power cut, and every record would carry it; check that the Pi can reach a time server (port 123/udp). The `throttled` field records the firmware's flags, including events since boot (for example `0x50000` means under-voltage and throttling have happened since the last restart but are not happening now).

Packet loss is reported separately: rule 150115 when Zeek misses 10% or more of packets in a measuring period, and rule 150069 when the capture port sees almost no traffic, which nearly always means the mirror port has stopped delivering it.

## 14. Security

The sensor is designed to be safe on a sensitive network.

**Zeek and the capture port.** Zeek never runs as root. It runs as the `zeek` user with only the two Linux capabilities that packet capture needs, inside a systemd sandbox: read-only system, private temporary files, no device access, no new privileges, and only the network families it uses. All Zeek's own ports (cluster communication and metrics) listen on the Pi's loopback interface only. The capture port takes no address, answers no ARP, and has IPv6 disabled, so nothing on the watched network can talk to the sensor.

Zeek's own ports, the one `zeekctl` controls it through and those its processes use between themselves, are bound to the loopback address, so Zeek accepts no connection from the network. The end-to-end test fails if one of them listens anywhere else.

**The Wazuh agent.** It refuses remote commands and has active response disabled, so nothing on the Pi can be run from a manager. The enrolment password is readable by root alone and never appears in the configuration or the logs; set `WAZUH_MANAGER_CA_FILE` to make the agent verify the manager's certificate before enrolling.

**Packages and configuration.** Package repositories are trusted only through signing keys whose fingerprints are fixed in the installer, and only the Wazuh agent may come from the Wazuh repository. The configuration file is read, never executed, and refused if anyone but root can change it. The Zeek digest salt is random for each sensor, and Zeek's notice emails are disabled. The threat intelligence is downloaded over HTTPS with the certificate verified, and every entry is checked before Zeek sees it.

**The ICS parsers.** They are compiled code that runs inside Zeek, so they reach a sensor by one route only: a bundle whose SHA-256 is written in this repository, which is changed by reviewed commits. A bundle on the releases page that is not listed is not used by any sensor. The installer downloads over HTTPS from this repository's releases alone, executes nothing from a bundle, refuses any archive entry that is not a plain file, directory or relative link inside Zeek's two parser directories, and removes setuid and group-write bits. The parsers' source is fixed by commit in `lib/ics-packages.conf`, and the sensor carries no compiler.

**Reports to Pulse.** They are sent by an account, `zeek-sync`, that can read Zeek's records and the sensor's settings and change nothing. Each request is signed with an Ed25519 key readable by that account alone, over the method, path, time, a random nonce and the body, so a request cannot be altered or replayed, and Pulse holds only the public key. The sensor verifies Pulse's certificate, follows no redirect, and treats every answer as data: nothing received from Pulse is executed, and this release accepts no configuration from it.

**The Pi itself.** `--firewall` closes every inbound port except SSH from the management network. Use SSH keys only (set in Imager), leave `OS_AUTO_UPDATES=yes` so that the operating system's security updates are installed as they are published, and keep the Pi physically secure, since anyone holding its storage holds the client's network records.

## 15. Troubleshooting

**The installer stops with "carries the default route".** The capture interface is still how the Pi reaches the network. Complete [section 5](#5-set-up-the-management-connection) so that the default route uses the management interface, then run the installer again.

**`eth0` has an address after installation.** Restart the Pi; the installer's network settings take effect at boot. If it still has one, check that `/etc/NetworkManager/conf.d/90-zeek-pinode.conf` (Raspberry Pi OS) or `/etc/systemd/network/05-zeek-pinode-eth0.network` (Ubuntu) exists, and that nothing else (such as a netplan file naming `eth0`) gives it one. The sensor still works with an address on `eth0`, but it leaves ARP and IPv6 on so as not to cut itself off, and it should not stay that way.

**No records in `conn.log`.** The mirror port is not delivering traffic. Check the link light on `eth0` and `ip -s link show eth0` (the RX counter should rise), and check the switch's mirror session: the source port, the direction (both), and that the destination is the Pi's port. `sudo tcpdump -ni eth0 -c 20` shows whether any packets arrive at all.

**The agent will not connect or enrol.** Check the password file, that the group in `WAZUH_AGENT_GROUPS` exists on the managers, that no other agent already uses the same name, and that the Pi can reach the managers: `timeout 5 bash -c '</dev/tcp/xdr.hedsec.cyber-defence.io/1514' && echo open`, and the same for 1515. The agent's log is `/var/ossec/logs/ossec.log`. A message that a Zeek log could not be opened is normal once at start-up for logs Zeek has not written yet.

**High packet loss (rule 150115).** The Pi cannot keep up. Mirror less traffic (one uplink, or exclude a backup VLAN with `ZEEK_CAPTURE_FILTER`), make sure the Pi is not throttling (`zeek_health.log`), or on a Pi with 8 GB try `ZEEK_WORKERS=2`.

**The disk is filling (health `degraded`).** Lower `ZEEK_LOG_RETENTION_DAYS`, or move to a larger SSD. `sudo du -sh /opt/zeek/logs/*` shows where the space goes.

**The threat intelligence does not refresh.** Run `sudo systemctl start zeek-intel-sync` and read `journalctl -u zeek-intel-sync`. A failed download keeps the previous files and is retried the next day; behind a proxy, add `Environment=HTTPS_PROXY=...` to the service with `sudo systemctl edit zeek-intel-sync`. On a sensor without internet access, set `ZEEK_INTEL_SYNC=no` and load a copy of the ruleset's `lists/` directory by hand:

```bash
sudo -u zeek /opt/zeek-pinode/bin/zeek-pinode-intel-sync --source /path/to/wazuh/lists
```

**The health result says the ICS parsers are missing or outdated.** `/opt/zeek-pinode/bin/zeek-pinode-ics-install --check` says why. Usually no bundle is listed yet for the sensor's Zeek version, or github.com could not be reached during installation: update the repository and run `sudo ./install.sh` again, or give the bundle with `--ics-bundle`. `/var/log/zeek-pinode-install.log` holds the installer's own account. The sensor keeps working in the meantime, with Zeek's Modbus, DNP3 and MQTT analysers.

**Zeek keeps stopping.** Read `journalctl -u zeek` and `sudo -u zeek /opt/zeek/bin/zeekctl diag`. A Pi with too little memory for the chosen `ZEEK_WORKERS` is the usual cause; go back to `auto`.

## 16. Removing the sensor

```bash
cd ~/wazuh-zeek-pinode
sudo ./uninstall.sh            # removes the sensor's services, scripts, ICS parsers and network settings
sudo ./uninstall.sh --purge    # also removes Zeek, the agent, the configuration, the logs and the key
```

After `--purge`, remove the agent from the Wazuh managers as well, and restart the Pi so that the operating system manages `eth0` again.

## 17. Testing and development

`tests/run-tests.sh` tests the whole chain on any Linux machine with Docker, `tcpreplay`, `iproute2` and `python3-scapy`. It starts a throwaway Wazuh 4.14.11 manager, deploys a copy of the ruleset to it with the ruleset's own scripts, runs `install.sh` in a clean Ubuntu 26.04 or Debian 13 container (a container has no systemd, so the test then runs each service's commands itself, in the same order and as the same users), seeds the threat intelligence from the ruleset's lists, replays a synthetic capture into a virtual capture port, and checks that each expected rule raised an alert:

```bash
sudo tests/run-tests.sh /path/to/UK-Cyber-Defence/wazuh ubuntu
sudo tests/run-tests.sh /path/to/UK-Cyber-Defence/wazuh debian
```

With `--no-manager` the test starts no manager: it checks instead that the agent's configuration passes the agent's own tests, that Zeek wrote each expected record, and that every log the agent is configured to read exists. Wazuh publishes no arm64 manager image, so this is the mode for an arm64 machine such as a Pi.

`tests/sync-tests.sh` tests the agent that reports to Pulse against `tests/pulse-mock.py`, a stand-in that implements Pulse's side of enrolment and check-in as the Pulse network sensors module specification defines it: the signature against the specification's test vector, enrolment with a one-time code, what is reported, and what each side must refuse (a replayed or altered request, an unknown sensor, a stale clock, a redirect, an untrusted certificate, a revoked sensor). The end-to-end test also enrols its sensor with the stand-in and checks the report it receives.

`tests/ics-install-tests.sh` tests the ICS bundle installer on its own, in a throwaway container with synthetic bundles and a stand-in for Zeek: what it must refuse (a wrong or unlisted SHA-256, entries outside the parser directories, links that leave them, devices, bundles for another Zeek version, architecture or set of parsers), and that a refusal or a failed installation leaves the sensor as it was.

The `ci` workflow runs `shellcheck`, the Python checks, the bundle installer's tests and the end-to-end test for both operating systems on every push and weekly: with the test manager and its alerts on amd64, and with `--no-manager` on arm64, the Pi's architecture.

**Building and listing the ICS bundles.** The `ics-bundles` workflow runs `tools/build-ics-bundle.sh` in a clean Ubuntu 26.04 and Debian 13 container on an arm64 and an amd64 runner, and then runs the end-to-end test with `ZEEK_ICS=yes` and the bundle just built (`ICS_BUNDLE=/path/to/bundle.tar.gz tests/run-tests.sh ...` does the same by hand). It runs on pull requests that touch the parsers, the build or the installer, and weekly against the current Zeek package, when it warns if that Zeek version has no listed bundle. It also downloads every listed bundle and checks its SHA-256. Publishing is deliberate and has two steps, so that building a bundle and trusting it are separate decisions:

1. Run the workflow by hand on `main` with **publish** ticked. The tested bundles are attached to a new release, with `SHA256SUMS` and a file `ics-bundles.pins`.
2. Add the lines of `ics-bundles.pins` to `lib/ics-bundles.conf` in a pull request. Once it is merged, sensors that update install the parsers; lines for earlier Zeek versions stay, for sensors that have not moved yet.

To change a parser's version, change its commit in `lib/ics-packages.conf` (keeping it in step with the server node), let the pull request build and test the bundles, and after merging publish and list them as above.

| Path | Contents |
|---|---|
| `install.sh`, `uninstall.sh` | Installer and remover. |
| `bin/` | `zeek-pinode-configure` (Zeek configuration), `wazuh-agent-configure` (agent configuration), `zeek-pinode-nic-tune`, `zeek-pinode-health`, `zeek-pinode-intel-sync`, `zeek-pinode-first-seen`, `zeek-pinode-ics-install`, `zeek-pinode-sync` (reports to Pulse), `zeek-pinode-settings`, `zeek-pinode-os-updates` (automatic operating system updates), `zeek-pinode-touch-logs`. |
| `lib/` | Shared shell functions, configuration parsing and checking; the threat intelligence list table; the ICS parsers' commits (`ics-packages.conf`) and the bundles a sensor may install (`ics-bundles.conf`); the settings Pulse may hold (`managed-settings.conf`). |
| `tools/` | `build-ics-bundle.sh`, which the `ics-bundles` workflow runs to build the ICS parser bundles. Never run it on a sensor. |
| `zeek/site/` | Site policy and the UK Cyber Defence Zeek scripts (shared with the server node). |
| `systemd/` | Services, timers, the agent drop-in and the log rotation file. |
| `config/` | Example configuration and the example Ubuntu management-interface file. |
| `tests/` | End-to-end test and test capture generator; the ICS bundle installer's tests and their synthetic bundles; the Pulse agent's tests and the stand-in for Pulse they run against (`pulse-mock.py`). |

## 18. Licence

Released under the [MIT licence](LICENSE), copyright 2026 UK Cyber Defence Ltd. The repository contains only UK Cyber Defence's own work. Zeek (BSD licence) and the Wazuh agent (GNU GPL version 2) are installed from their publishers' repositories and remain under their own licences; [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) lists them.

## Author

**Peter Bassill** — [UK Cyber Defence](https://cyber-defence.io) ([peter@cyber-defence.io](mailto:peter@cyber-defence.io))

<!-- Badges -->
[brand-shield]: https://img.shields.io/badge/UK%20Cyber%20Defence-Detect%20%C2%B7%20Defend%20%C2%B7%20Disrupt-39b7c4
[site-shield]: https://img.shields.io/badge/Visit%20us-cyber--defence.io-39b7c4
[site-url]: https://cyber-defence.io
[stars-shield]: https://img.shields.io/github/stars/UK-Cyber-Defence/wazuh-zeek-pinode
[stars-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/stargazers
[forks-shield]: https://img.shields.io/github/forks/UK-Cyber-Defence/wazuh-zeek-pinode
[forks-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/network/members
[license-shield]: https://img.shields.io/github/license/UK-Cyber-Defence/wazuh-zeek-pinode
[license-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/blob/main/LICENSE
[commit-shield]: https://img.shields.io/github/last-commit/UK-Cyber-Defence/wazuh-zeek-pinode
[commit-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/commits/main
[wazuh-shield]: https://img.shields.io/badge/Wazuh-4.14-3595F9
[wazuh-url]: https://documentation.wazuh.com/4.14/
[matrix-shield]: https://img.shields.io/badge/Community-%23community%3Acomms.cyber--defence.io-000000?logo=matrix&logoColor=white
[matrix-url]: https://matrix.to/#/#community:comms.cyber-defence.io
[ci-shield]: https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/actions/workflows/ci.yml/badge.svg?branch=main
[ci-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode/actions/workflows/ci.yml
[zeek-shield]: https://img.shields.io/badge/Zeek-9.0%20LTS-00447C
[zeek-url]: https://zeek.org/
[ubuntu-shield]: https://img.shields.io/badge/Ubuntu-26.04%20LTS-E95420?logo=ubuntu&logoColor=white
[ubuntu-url]: https://ubuntu.com/server
[pi-shield]: https://img.shields.io/badge/Raspberry%20Pi-4%20%7C%205-A22846?logo=raspberrypi&logoColor=white
[pi-url]: https://www.raspberrypi.com/products/
[pios-shield]: https://img.shields.io/badge/Raspberry%20Pi%20OS-64--bit-A22846?logo=raspberrypi&logoColor=white
[pios-url]: https://www.raspberrypi.com/software/
