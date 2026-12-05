# Third-Party Notices

This repository contains only UK Cyber Defence's own work, released under the
MIT licence in [LICENSE](LICENSE). It contains no third-party code.

The installer downloads and installs the following software from its
publishers' own repositories. It is not part of this repository and is not
covered by its licence; each remains under its own licence:

| Software | Publisher | Licence | Installed from |
|---|---|---|---|
| Zeek and ZeekControl | The Zeek Project | BSD 3-Clause | `download.opensuse.org/repositories/security:/zeek/` |
| Wazuh agent | Wazuh, Inc. | GNU General Public License, version 2 | `packages.wazuh.com/4.x/apt/` |
| Operating system packages (Python, iproute2, ethtool and others) | Ubuntu / Debian / Raspberry Pi | Their respective licences | The operating system's own repositories |

The site policy in `zeek/site/ukcd-local.zeek` loads scripts that ship with
Zeek; those scripts are Zeek's and remain under Zeek's licence.

The indicator lists that `zeek-pinode-intel-sync` downloads come from the
UK Cyber Defence public Wazuh ruleset,
[UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh), under
that repository's licence.

The test tools use [Scapy](https://scapy.net/) (GNU GPL version 2),
`tcpreplay` (GNU GPL version 3) and the `wazuh/wazuh-manager` container image
(GNU GPL version 2) at test time only; none of them is included here.
