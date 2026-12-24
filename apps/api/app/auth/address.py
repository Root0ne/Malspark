"""The part of a client's address that names the client, for a count or a comparison."""

from __future__ import annotations

import ipaddress

# An IPv6 host changes the low 64 bits of its address as it likes (its privacy
# extensions do so by themselves); the /64 is the stable part. It names a network:
# a home or a server is given one whole, the hosts of one LAN share one.
IPV6_CLIENT_PREFIX = 64
# Where a translator writes the IPv4 addresses it stands in front of.
_TRANSLATED = ipaddress.IPv6Network("64:ff9b::/96")


def coarse_address(address: str) -> str:
    """``address`` as counts and comparisons key it; anything else is returned as it is.

    An IPv6 address is its /64 network; one that carries an IPv4 address, mapped
    (``::ffff:192.0.2.1``) or translated (``64:ff9b::192.0.2.1``), is that address.
    A port some proxies write behind the address changes with every connection and
    is left out.
    """
    parsed = parsed_address(address)
    if parsed is None:
        return address
    if isinstance(parsed, ipaddress.IPv4Address):
        return str(parsed)
    if parsed.ipv4_mapped is not None:
        return str(parsed.ipv4_mapped)
    if parsed in _TRANSLATED:
        return str(ipaddress.IPv4Address(int(parsed) & 0xFFFFFFFF))
    return str(ipaddress.IPv6Network((int(parsed), IPV6_CLIENT_PREFIX), strict=False))


def parsed_address(address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """``address`` without the port a proxy may write behind it, or ``None`` for no address.

    Read as ``192.0.2.1:443``, ``[2001:db8::1]:443`` (or ``[2001:db8::1]``), and as an
    IPv6 address with the port for one group more. One that reads whole is never cut,
    so there a port that could be a group is one.
    """
    host, colon, port = address.partition(":")
    if address.startswith("["):
        written = [address[1:].partition("]")[0]]
    elif colon and ":" not in port:
        written = [host]
    else:
        written = [address, address.rpartition(":")[0]]
    for candidate in written:
        try:
            return ipaddress.ip_address(candidate)
        except ValueError:
            continue
    return None
