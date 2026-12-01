import ipaddress
import socket
import threading
import time
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

from scapy.all import ARP, Ether, conf, srp

from lanmon.discovery.profiler import (
    DeviceProfiler,
    classify_device,
    discover_local_subnets,
    is_randomized_mac,
)

_MIN_PREFIX_LENGTH = 16
_SOCKET_TIMEOUT_LOCK = threading.Lock()


@dataclass(frozen=True)
class Device:
    """Representa un dispositivo detectado en la red (inmutable)."""
    ip: str
    mac: str
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    subnet: Optional[str] = None
    device_type: Optional[str] = None
    os_guess: Optional[str] = None
    open_ports: tuple[int, ...] = ()
    latency_ms: Optional[float] = None
    discovery_method: str = "arp"


def validate_subnet(subnet: str) -> bool:
    """Valida formato CIDR y restringe rangos masivos no deseados."""
    try:
        network = ipaddress.ip_network(subnet, strict=True)
    except ValueError:
        return False
    return network.prefixlen >= _MIN_PREFIX_LENGTH


def _resolve_hostname_safe(ip: str) -> Optional[str]:
    """Resuelve DNS inverso para una IP capturando errores esperables de red."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, TimeoutError, OSError):
        return None


def _resolve_hostnames_parallel(
    ips: list[str],
    max_workers: int,
    timeout: float = 0.6,
) -> list[Optional[str]]:
    """Resuelve hostnames en paralelo protegiendo el timeout global de socket."""
    if not ips:
        return []
    pool_size = max(1, min(max_workers, len(ips)))
    with _SOCKET_TIMEOUT_LOCK:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            with ThreadPoolExecutor(max_workers=pool_size) as executor:
                return list(executor.map(_resolve_hostname_safe, ips))
        finally:
            socket.setdefaulttimeout(old_timeout)


class Scanner(ABC):
    """Interfaz abstracta para escáneres de red (Capa 2 o Capa 3)."""

    @abstractmethod
    def scan(self) -> list[Device]:
        pass


class ArpScanner(Scanner):
    """Escáner de red local basado en solicitudes ARP (Capa 2)."""

    def __init__(
        self,
        subnet: str,
        timeout: float = 2.0,
        max_workers: int = 15,
        iface: Optional[str] = None,
        profiler: Optional[DeviceProfiler] = None,
        profile_ports: bool = False,
    ):
        if not validate_subnet(subnet):
            raise ValueError(f"Subred inválida o rango demasiado amplio: {subnet}")
        self.subnet = subnet
        self.timeout = timeout
        self.max_workers = max_workers
        self.iface = iface
        self.profiler = profiler
        self.profile_ports = profile_ports

    def _resolve_hostname(self, ip: str) -> Optional[str]:
        """Intenta resolver el nombre de host mediante DNS inverso de forma segura."""
        with _SOCKET_TIMEOUT_LOCK:
            old_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(0.6)
            try:
                return _resolve_hostname_safe(ip)
            finally:
                socket.setdefaulttimeout(old_timeout)

    def _resolve_vendor(self, mac: str) -> Optional[str]:
        """Resuelve el fabricante a partir del prefijo OUI de la MAC o detecta MAC privada."""
        try:
            vendor = conf.manufdb._get_manuf(mac)
            if vendor and vendor != mac:
                return vendor
        except Exception:
            pass
        if is_randomized_mac(mac):
            return "Private/Randomized MAC"
        return None

    def scan(self) -> list[Device]:
        """Realiza el barrido ARP y resuelve metadatos en paralelo."""
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.subnet)
        srp_kwargs: dict = {"timeout": self.timeout, "verbose": False}
        if self.iface:
            srp_kwargs["iface"] = self.iface

        try:
            answered, _ = srp(packet, **srp_kwargs)
        except PermissionError as e:
            raise PermissionError(
                "Permisos insuficientes para enviar tramas Ethernet/ARP. "
                "Asigna CAP_NET_RAW o ejecuta con permisos adecuados."
            ) from e
        except Exception as e:
            raise RuntimeError(f"Fallo durante el envío de paquetes ARP: {e}") from e

        if not answered:
            return []

        raw_devices = [(resp.psrc, resp.hwsrc.lower()) for _, resp in answered]
        ips = [ip for ip, _ in raw_devices]
        hostnames = _resolve_hostnames_parallel(ips, self.max_workers)

        devices: list[Device] = []
        for (ip, mac), hostname in zip(raw_devices, hostnames):
            vendor = self._resolve_vendor(mac)
            open_ports: tuple[int, ...] = ()
            device_type: Optional[str] = None
            os_guess: Optional[str] = None

            if self.profiler is not None:
                open_ports, device_type, os_guess = self.profiler.profile(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                    scan_ports=self.profile_ports,
                )
            else:
                device_type, os_guess = classify_device(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                )

            devices.append(
                Device(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                    subnet=self.subnet,
                    device_type=device_type,
                    os_guess=os_guess,
                    open_ports=open_ports,
                    discovery_method="arp",
                )
            )

        return devices


class L3Scanner(Scanner):
    """Escáner para subredes enrutadas (Capa 3) usando sondas TCP sin raw sockets."""

    def __init__(
        self,
        subnet: str,
        probe_ports: tuple[int, ...] = (80, 443, 22, 445, 3389),
        timeout: float = 0.35,
        max_workers: int = 32,
        profiler: Optional[DeviceProfiler] = None,
        profile_ports: bool = False,
    ):
        if not validate_subnet(subnet):
            raise ValueError(f"Subred inválida o rango demasiado amplio: {subnet}")
        self.subnet = subnet
        self.probe_ports = probe_ports
        self.timeout = timeout
        self.max_workers = max_workers
        self.profiler = profiler
        self.profile_ports = profile_ports

    def _probe_host(self, ip: str) -> Optional[tuple[str, float, tuple[int, ...]]]:
        """Prueba si un host responde en puertos comunes y mide latencia en ms."""
        open_ports: list[int] = []
        first_latency: Optional[float] = None

        for port in self.probe_ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            start = time.monotonic()
            try:
                err = sock.connect_ex((ip, port))
                elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
                # 0 = puerto abierto; ECONNREFUSED también confirma que el host está vivo
                if err == 0:
                    open_ports.append(port)
                    if first_latency is None:
                        first_latency = elapsed_ms
            except OSError:
                continue
            finally:
                sock.close()

        if open_ports and first_latency is not None:
            return ip, first_latency, tuple(open_ports)
        return None

    def scan(self) -> list[Device]:
        """Escanea todos los hosts utilizables de la subred L3 en paralelo."""
        network = ipaddress.ip_network(self.subnet, strict=True)
        host_ips = [str(ip) for ip in network.hosts()]
        if not host_ips:
            return []

        pool_size = max(1, min(self.max_workers, len(host_ips)))
        with ThreadPoolExecutor(max_workers=pool_size) as executor:
            probe_results = list(executor.map(self._probe_host, host_ips))

        alive = [res for res in probe_results if res is not None]
        if not alive:
            return []

        alive_ips = [ip for ip, _, _ in alive]
        hostnames = _resolve_hostnames_parallel(alive_ips, self.max_workers)

        devices: list[Device] = []
        for (ip, latency_ms, probed_open_ports), hostname in zip(alive, hostnames):
            # En subredes L3 remotas no es visible la MAC L2 real detrás del router
            synthetic_mac = f"l3:{ip}"
            open_ports = probed_open_ports

            if self.profiler is not None and self.profile_ports:
                extra_ports, device_type, os_guess = self.profiler.profile(
                    ip=ip,
                    mac=synthetic_mac,
                    hostname=hostname,
                    scan_ports=True,
                )
                open_ports = tuple(sorted(set(probed_open_ports) | set(extra_ports)))
                device_type, os_guess = classify_device(
                    ip=ip,
                    mac=synthetic_mac,
                    hostname=hostname,
                    open_ports=open_ports,
                )
            else:
                device_type, os_guess = classify_device(
                    ip=ip,
                    mac=synthetic_mac,
                    hostname=hostname,
                    open_ports=open_ports,
                )

            devices.append(
                Device(
                    ip=ip,
                    mac=synthetic_mac,
                    hostname=hostname,
                    vendor=None,
                    subnet=self.subnet,
                    device_type=device_type,
                    os_guess=os_guess,
                    open_ports=open_ports,
                    latency_ms=latency_ms,
                    discovery_method="l3_tcp",
                )
            )

        return devices


class LocalHostScanner(Scanner):
    """Incluye las interfaces locales del propio equipo monitor en el inventario."""

    def __init__(self, interface: Optional[str] = None):
        self.interface = interface

    def scan(self) -> list[Device]:
        hostname = socket.gethostname()
        devices: list[Device] = []
        for iface in discover_local_subnets():
            if self.interface and iface.name != self.interface:
                continue
            if not iface.mac:
                continue
            vendor: Optional[str] = None
            try:
                resolved = conf.manufdb._get_manuf(iface.mac)
                if resolved and resolved != iface.mac:
                    vendor = resolved
            except Exception:
                vendor = None
            if vendor is None and is_randomized_mac(iface.mac):
                vendor = "Private/Randomized MAC"
            devices.append(
                Device(
                    ip=iface.ip,
                    mac=iface.mac,
                    hostname=f"{hostname} (This Host)",
                    vendor=vendor,
                    subnet=iface.subnet,
                    device_type="Monitor Host",
                    os_guess="Linux/Unix" if socket.has_ipv6 else None,
                    discovery_method="local_iface",
                )
            )
        return devices


class MultiSubnetScanner(Scanner):
    """Combina múltiples escáneres (L2 local + L3 remoto) y deduplica resultados."""

    def __init__(self, scanners: list[Scanner]):
        self.scanners = list(scanners)

    def scan(self) -> list[Device]:
        """Ejecuta todos los escáneres configurados consolidando por IP/MAC."""
        seen_by_ip: dict[str, Device] = {}
        for scanner in self.scanners:
            for dev in scanner.scan():
                existing = seen_by_ip.get(dev.ip)
                # Preferir descubrimiento L2 real (arp / local_iface) frente a L3 sintético
                if existing is None or (
                    existing.discovery_method == "l3_tcp" and dev.discovery_method != "l3_tcp"
                ):
                    seen_by_ip[dev.ip] = dev
        return list(seen_by_ip.values())
