# Manual Ubuntu 26.04.1 setup

Use two disposable VMs; no code provisions or starts them. VirtualBox: Tools → Network → Host-only Network, host IP 192.168.56.1/24, disable DHCP or exclude .10 and .20, attach both guests to that network. VMware: use the same host-only VMnet, subnet 192.168.56.0/24, no NAT or host Internet Sharing. Disable host forwarding for this network too.

Identify adapters with `ip -br address`. From each console manually configure Netplan for the lab interface: `dhcp4: false`, `dhcp6: false`, `accept-ra: false`, `addresses: [192.168.56.10/24]` (VM2 .20). Do not configure a gateway. Use `sudo netplan try`. Inspect both IPv4 and IPv6 route tables and explicitly disable guest forwarding if enabled. Scripts detect the assigned lab IP's interface and reject default routes, gateways, unrelated global addresses and forwarding.

A temporary NAT adapter is permitted only for installing dependencies and synchronizing clocks. Disconnect it before experiments. Set `isolation_confirmed: true` only after checking host/hypervisor isolation. Guest checks alone cannot establish host isolation.

Install/copy instructions and exact commands are in the root README and each VM README. `--install` uses apt and pip; `--configure` refreshes root-owned capture code/config without downloading; `--check` verifies local network and peer ping. No SSH keys, SSH server or password automation are needed. Historical SSH config fields are unused. The root capture directory is group-readable by the account running setup; use a dedicated lab account.

Ubuntu Python and package compatibility must be verified on your VMs using setup and `scripts/environment_check.py`; Python 3.12–3.14 is supported by project metadata. Actual Ubuntu execution is pending, so compatibility is not claimed from macOS tests. Do not change system Python or silently upgrade pinned packages to hide failures.

For offline feature extraction, separately install the [original Java CICFlowMeter](cicflowmeter.md) on Linux x86_64. The VM Python installer handles capture/generation dependencies; it does not install Java or a Python CICFlowMeter substitute.
