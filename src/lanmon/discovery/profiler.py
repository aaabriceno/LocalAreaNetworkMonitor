import ipaddress
import socket
from dataclasses import dataclass
from typing import Optional

import psutil


# Puertos representativos para fingerprinting rápido sin escaneo intrusivo masivo
COMMON_PROFILE_PORTS: tuple[int, ...] = (
    22,    # SSH (Linux / Network / Server)
    53,    # DNS (Router / Server)
    80,    # HTTP (Web / IoT / Router)
    139,   # NetBIOS (Windows / Samba)
    443,   # HTTPS
    445,   # SMB (Windows / NAS)
    515,   # LPD (Printer)
    631,   # IPP (Printer / CUPS)
    3389,  # RDP (Windows)
    8080,  # Alt HTTP / Admin UI
    9100,  # JetDirect (Printer)
    62078, # Apple lockdown (iOS)
)

_ROUTER_VENDORS = ("cisco", "mikrotik", "ubiquiti", "tp-link", "netgear", "asus", "d-link", "huawei", "linksys", "juniper", "aruba")
_PRINTER_VENDORS = ("hp", "hewlett", "epson", "brother", "canon", "xerox", "ricoh", "lexmark", "kyocera")
_IOT_VENDORS = ("espressif", "tuya", "shelly", "sonos", "ring", "nest", "philips", "xiaomi", "amazon", "google", "roku", "raspberry")
_MOBILE_VENDORS = ("apple", "samsung", "xiaomi", "oneplus", "motorola", "oppo", "vivo", "realme")


@dataclass(frozen=True)
class NetworkInterfaceInfo:
    """Describe una interfaz de red local activa y su subred CIDR."""
    name: str
    ip: str
    netmask: str
    subnet: str
    mac: Optional[str] = None


def discover_local_subnets(include_loopback: bool = False) -> list[NetworkInterfaceInfo]:
    """Enumera interfaces de red activas y calcula sus subredes IPv4."""
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    interfaces: list[NetworkInterfaceInfo] = []

    for iface_name, addr_list in addrs.items():
        iface_stat = stats.get(iface_name)
        if iface_stat is not None and not iface_stat.isup:
            continue

        ipv4_addr: Optional[str] = None
        netmask: Optional[str] = None
        mac_addr: Optional[str] = None

        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4_addr = addr.address
                netmask = addr.netmask
            elif hasattr(psutil, "AF_LINK") and addr.family == psutil.AF_LINK:
                mac_addr = addr.address.lower() if addr.address else None

        if not ipv4_addr or not netmask:
            continue

        try:
            iface_ip = ipaddress.IPv4Interface(f"{ipv4_addr}/{netmask}")
        except ValueError:
            continue

        if not include_loopback and iface_ip.ip.is_loopback:
            continue

        interfaces.append(
            NetworkInterfaceInfo(
                name=iface_name,
                ip=ipv4_addr,
                netmask=netmask,
                subnet=str(iface_ip.network),
                mac=mac_addr,
            )
        )

    return interfaces


def is_randomized_mac(mac: Optional[str]) -> bool:
    """Detecta si una MAC es administrada localmente / aleatoria (bit LAA activo)."""
    if not mac or mac.startswith("l3:") or ":" not in mac:
        return False
    try:
        first_octet = int(mac.split(":", 1)[0], 16)
    except ValueError:
        return False
    # Bit 0x02 = Locally Administered Address (LAA); excluir multicast (0x01)
    return bool(first_octet & 0x02) and not bool(first_octet & 0x01)


def infer_os_from_ttl(ttl: Optional[int]) -> Optional[str]:
    """Estima la familia de sistema operativo a partir del TTL inicial del paquete IP."""
    if ttl is None or ttl <= 0:
        return None
    if ttl <= 64:
        return "Linux/Unix/macOS"
    if ttl <= 128:
        return "Windows"
    return "Network/Embedded"


def classify_device(
    ip: str,
    mac: Optional[str] = None,
    hostname: Optional[str] = None,
    vendor: Optional[str] = None,
    open_ports: tuple[int, ...] = (),
    ttl: Optional[int] = None,
) -> tuple[str, Optional[str]]:
    """Clasifica el tipo probable de dispositivo y su SO a partir de sus señales.

    Returns:
        Tupla (device_type, os_guess).
    """
    vendor_l = (vendor or "").lower()
    host_l = (hostname or "").lower()
    ports_set = set(open_ports)
    os_guess = infer_os_from_ttl(ttl)

    # 1. Impresoras (por puertos de impresión o fabricante)
    if ports_set & {515, 631, 9100} or any(v in vendor_l for v in _PRINTER_VENDORS):
        return "Printer", os_guess or "Embedded"

    # 2. Gateways / Infraestructura de red
    last_octet = ip.rsplit(".", 1)[-1] if "." in ip else ""
    if any(v in vendor_l for v in _ROUTER_VENDORS) or (
        last_octet in {"1", "254"} and (53 in ports_set or 80 in ports_set or 443 in ports_set)
    ):
        return "Router/Network", os_guess or "Network OS"

    # 3. Dispositivos Apple
    if "apple" in vendor_l or 62078 in ports_set or "iphone" in host_l or "ipad" in host_l or "macbook" in host_l:
        if 62078 in ports_set or "iphone" in host_l or "ipad" in host_l:
            return "Mobile/Tablet", "iOS/iPadOS"
        return "Workstation/Apple", "macOS"

    # 4. Windows PCs / Servidores
    if ports_set & {139, 445, 3389} or "desktop-" in host_l or "win" in host_l:
        return "Workstation/PC", os_guess or "Windows"

    # 5. Servidores Linux / NAS
    if 22 in ports_set and (80 in ports_set or 443 in ports_set or "server" in host_l or "nas" in host_l):
        return "Server/NAS", os_guess or "Linux/Unix"

    if 22 in ports_set:
        return "Server/Linux", os_guess or "Linux/Unix"

    # 6. IoT / Smart Devices
    if any(v in vendor_l for v in _IOT_VENDORS) or any(k in host_l for k in ("esp", "tuya", "camera", "tv", "chromecast")):
        return "IoT/Smart Device", os_guess or "Embedded/IoT"

    # 7. Móviles
    if any(v in vendor_l for v in _MOBILE_VENDORS) or any(k in host_l for k in ("android", "galaxy", "pixel")):
        return "Mobile/Tablet", os_guess or "Android/Mobile"

    if last_octet in {"1", "254"}:
        return "Gateway/Router", os_guess

    return "Unknown", os_guess


class DeviceProfiler:
    """Realiza fingerprinting ligero (puertos TCP comunes y clasificación) de hosts."""

    def __init__(
        self,
        ports: tuple[int, ...] = COMMON_PROFILE_PORTS,
        timeout: float = 0.25,
    ):
        self.ports = ports
        self.timeout = timeout

    def probe_ports(self, ip: str) -> tuple[int, ...]:
        """Verifica qué puertos clave están abiertos vía TCP connect rápido."""
        open_ports: list[int] = []
        for port in self.ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            try:
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
            except OSError:
                continue
            finally:
                sock.close()
        return tuple(open_ports)

    def profile(
        self,
        ip: str,
        mac: Optional[str] = None,
        hostname: Optional[str] = None,
        vendor: Optional[str] = None,
        ttl: Optional[int] = None,
        scan_ports: bool = True,
    ) -> tuple[tuple[int, ...], str, Optional[str]]:
        """Retorna (open_ports, device_type, os_guess) para un dispositivo."""
        open_ports = self.probe_ports(ip) if scan_ports else ()
        device_type, os_guess = classify_device(
            ip=ip,
            mac=mac,
            hostname=hostname,
            vendor=vendor,
            open_ports=open_ports,
            ttl=ttl,
        )
        return open_ports, device_type, os_guess
