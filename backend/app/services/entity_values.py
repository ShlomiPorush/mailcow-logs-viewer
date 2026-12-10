import ipaddress
import re
import unicodedata
from typing import List, Optional, Tuple

import idna

from .. import i18n

ADDRESS_MAX = 254
LOCAL_MAX = 64
DOMAIN_MAX = 253
IP_MAX = 64

KINDS = ("ip", "address", "domain")

_LABEL = re.compile(r'^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$')
_PREFIX = re.compile(r'^\d{1,3}$')


class InvalidValue(ValueError):
    pass


def _unsafe_char(value: str) -> bool:
    for ch in value:
        if ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"):
            return True
    return False


def _clean(value, max_length: int, what: str, slack: int = 0) -> str:
    if not isinstance(value, str):
        raise InvalidValue(i18n.t("Enter {0}.", i18n.t(what)))
    value = value.strip()
    if not value:
        raise InvalidValue(i18n.t("Enter {0}.", i18n.t(what)))
    if len(value) > max_length + slack:
        raise InvalidValue(i18n.t("That is too long for {0} ({1} characters at most).", i18n.t(what), max_length))
    if _unsafe_char(value):
        raise InvalidValue(i18n.t("Enter {0}, without spaces or control characters.", i18n.t(what)))
    return value


def normalize_ip(value) -> str:
    value = _clean(value, IP_MAX, i18n.mark("one IP address"))
    if "/" in value:
        raise InvalidValue(i18n.t("Enter one IP address, not a network."))
    if "%" in value:
        raise InvalidValue(i18n.t("Enter the IP address without an interface (the part after %)."))
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise InvalidValue(i18n.t("Enter one IP address, like 192.0.2.1 or 2001:db8::1."))
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


_MAPPED_PREFIXES = ("::ffff:", "0:0:0:0:0:ffff:", "0000:0000:0000:0000:0000:ffff:")


def ip_spellings(ip: str) -> List[str]:
    address = ipaddress.ip_address(ip)
    if address.version == 6:
        forms = [str(address), address.exploded]
        if address != ipaddress.IPv6Address(0) and int(address) >> 32 == 0:
            forms += _embedded_ipv4_forms(ipaddress.IPv4Address(int(address)), _COMPATIBLE_PREFIXES)
        return list(dict.fromkeys(forms + [f.upper() for f in forms]))
    forms = _embedded_ipv4_forms(address, _MAPPED_PREFIXES)
    return list(dict.fromkeys([str(address)] + forms + [f.upper() for f in forms]))


_COMPATIBLE_PREFIXES = ("::", "0:0:0:0:0:0:", "0000:0000:0000:0000:0000:0000:")


def _embedded_ipv4_forms(address: ipaddress.IPv4Address, prefixes) -> List[str]:
    packed = address.packed
    high, low = (packed[0] << 8) | packed[1], (packed[2] << 8) | packed[3]
    tails = (str(address), f"{high:x}:{low:x}", f"{high:04x}:{low:04x}")
    return [prefix + tail for prefix in prefixes for tail in tails]


def spellings_of_typed_ip(value) -> List[str]:
    try:
        return ip_spellings(normalize_ip(value))
    except InvalidValue:
        return [value.strip() if isinstance(value, str) else value]


def same_ip(stored, ip: str) -> bool:
    if not isinstance(stored, str):
        return False
    try:
        address = ipaddress.ip_address(stored.strip())
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address == ipaddress.ip_address(ip)


def fail2ban_entry_problem(value) -> Optional[str]:
    problem = i18n.mark("'ip' must be one IP address or one network, like 192.0.2.1 or 192.0.2.0/24")
    if not isinstance(value, str) or not value or len(value) > IP_MAX:
        return problem
    if _unsafe_char(value) or "," in value or "%" in value:
        return problem
    host, slash, prefix = value.partition("/")
    try:
        if slash:
            if not _PREFIX.match(prefix):
                return problem
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(host)
    except ValueError:
        return problem
    return None


def _to_ascii(value: str) -> str:
    if value.isascii():
        return value.lower()
    try:
        return idna.encode(value, uts46=True).decode("ascii").lower()
    except idna.IDNAError:
        raise InvalidValue(i18n.t("Enter a valid domain, like example.com."))


def normalize_domain(value) -> str:
    value = _clean(value, DOMAIN_MAX, i18n.mark("one domain"), slack=1)
    if value.endswith("."):
        value = value[:-1]
    if "@" in value or "/" in value or ":" in value:
        raise InvalidValue(i18n.t("Enter a domain, like example.com."))
    ascii_name = _to_ascii(value)
    if len(ascii_name) > DOMAIN_MAX:
        raise InvalidValue(i18n.t("That is too long for a domain ({0} characters at most).", DOMAIN_MAX))
    labels = ascii_name.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise InvalidValue(i18n.t("Enter a valid domain, like example.com."))
    if labels[-1].isdigit():
        raise InvalidValue(i18n.t("Enter a valid domain, like example.com."))
    return ascii_name


def domain_forms(domain: str) -> List[str]:
    forms = [domain]
    if "xn--" in domain:
        try:
            forms.append(idna.decode(domain).lower())
        except idna.IDNAError:
            pass
    return list(dict.fromkeys(forms))


def normalize_address(value) -> Tuple[str, str]:
    display = _clean(value, ADDRESS_MAX, i18n.mark("one email address"))
    local, at, domain = display.rpartition("@")
    if not at or not local:
        raise InvalidValue(i18n.t("Enter one email address, like ann@example.com."))
    if len(local) > LOCAL_MAX:
        raise InvalidValue(i18n.t("The part before @ is too long ({0} characters at most).", LOCAL_MAX))
    try:
        domain = normalize_domain(domain)
    except InvalidValue:
        raise InvalidValue(i18n.t("Enter one email address, like ann@example.com."))
    normalized = f"{local.lower()}@{domain}"
    if len(normalized) > ADDRESS_MAX:
        raise InvalidValue(i18n.t("That is too long for an email address ({0} characters at most).", ADDRESS_MAX))
    return normalized, display


def address_forms(address: str) -> List[str]:
    local, _, domain = address.rpartition("@")
    return [f"{local}@{d}" for d in domain_forms(domain)]


def address_domain(address: str) -> str:
    return address.rpartition("@")[2]


def normalize(kind: str, value) -> str:
    if kind == "ip":
        return normalize_ip(value)
    if kind == "address":
        return normalize_address(value)[0]
    if kind == "domain":
        return normalize_domain(value)
    raise ValueError(f"Unknown kind: {kind}")


def detect_kind(value) -> Optional[str]:
    if not isinstance(value, str):
        return None
    for kind in (("address",) if "@" in value else ("ip", "domain")):
        try:
            normalize(kind, value)
            return kind
        except InvalidValue:
            continue
    return None
