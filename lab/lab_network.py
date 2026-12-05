"""Shared Linux lab isolation checks, including UTM host-only DHCP behavior.

Standard library only: the receiver installs this module in its root-owned helper
directory. These checks inspect guest configuration, not hypervisor isolation.
"""

import ipaddress
import json
import subprocess
from pathlib import Path

PRIVATE_V4 = tuple(
    ipaddress.ip_network(block)
    for block in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )
)
ULA = ipaddress.ip_network("fc00::/7")


def select_interface(addresses, selected=None):
    candidates, global_addresses = [], []
    for item in addresses:
        for addr in item.get("addr_info", []):
            if addr.get("scope") != "global":
                continue
            interface = ipaddress.ip_interface(f"{addr['local']}/{addr['prefixlen']}")
            global_addresses.append((item["ifname"], interface))
            if interface.version == 4 and (selected is None or item["ifname"] == selected):
                candidates.append((item["ifname"], str(interface.ip), interface.network))
    if len(candidates) != 1:
        detail = [(dev, str(addr)) for dev, addr in global_addresses]
        raise ValueError(
            f"Expected one lab IPv4 address; selected={selected!r}; addresses={detail}"
        )
    info = candidates[0]
    dev, own, network = info
    if not 24 <= network.prefixlen <= 30 or not any(network.subnet_of(n) for n in PRIVATE_V4):
        raise ValueError(f"Use a private /24 to /30 lab subnet: {own}/{network.prefixlen} on {dev}")
    for address_dev, interface in global_addresses:
        if address_dev != dev or (interface.version == 4 and str(interface.ip) != own):
            raise ValueError(f"Disconnect unrelated adapter/address: {interface} on {address_dev}")
        if interface.version == 6 and interface.ip not in ULA:
            raise ValueError(f"Unrelated global IPv6 address: {interface} on {address_dev}")
    return info


def validate_routes(routes, info, family):
    dev, own, _ = info
    for route in routes:
        default = route.get("dst") in ("default", "0.0.0.0/0", "::/0")
        gateway = route.get("gateway")
        # UTM can advertise the guest's own address as its DHCP default gateway.
        # Exempt only that exact IPv4 shape; never exempt the other VM or host.
        self_dhcp_default = (
            family == "-4"
            and default
            and gateway == own
            and route.get("dev") == dev
            and route.get("protocol") == "dhcp"
            and route.get("prefsrc", route.get("src", own)) == own
            and route.get("type", "unicast") == "unicast"
            and not route.get("nexthops")
            and not route.get("via")
        )
        if (
            default or gateway or route.get("nexthops") or route.get("via")
        ) and not self_dhcp_default:
            raise ValueError(
                f"Disconnect routed/NAT interfaces before collection: {family} route {json.dumps(route, sort_keys=True)}"
            )


def validate_peer(peer, routes, info):
    dev, own, network = info
    address = ipaddress.ip_address(peer)
    if (
        address.version != 4
        or address not in network
        or address
        in (
            network.network_address,
            network.broadcast_address,
            ipaddress.ip_address(own),
        )
    ):
        raise ValueError(f"Peer {peer} must be another host on {network} via {dev}")
    if len(routes) != 1:
        raise ValueError(f"Peer {peer} has ambiguous routes: {routes}")
    route = routes[0]
    if (
        route.get("dev") != dev
        or route.get("gateway")
        or route.get("via")
        or route.get("nexthops")
        or route.get("type", "unicast") != "unicast"
        or (route.get("prefsrc") or route.get("src")) != own
    ):
        raise ValueError(f"Peer {peer} must be directly connected via {dev}: {route}")


def inspect_network(selected=None, peer=None):
    def ip_json(*args):
        return json.loads(subprocess.check_output(["ip", "-j", *args]))

    info = select_interface(ip_json("address"), selected)
    for family in ("-4", "-6"):
        validate_routes(ip_json(family, "route", "show", "table", "all"), info, family)
    for family in ("ipv4", "ipv6"):
        if Path(f"/proc/sys/net/{family}/conf/all/forwarding").read_text().strip() != "0":
            raise ValueError(f"Disable {family} forwarding before collection")
    if peer is not None:
        validate_peer(peer, ip_json("-4", "route", "get", str(peer)), info)
    return info
