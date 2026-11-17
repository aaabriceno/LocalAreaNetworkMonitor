import ipaddress
import socket
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

from scapy.all import ARP, Ether, conf, srp


_MIN_PREFIX_LENGTH = 16


@dataclass(frozen=True)
class Device:
    """Representa un dispositivo detectado en la red (inmutable)."""
    ip: str
    mac: str
    hostname: Optional[str] = None
    vendor: Optional[str] = None


def validate_subnet(subnet: str) -> bool:
    """Valida formato CIDR y restringe rangos masivos no deseados."""
    try:
        network = ipaddress.ip_network(subnet, strict=True)
    except ValueError:
        return False
    return network.prefixlen >= _MIN_PREFIX_LENGTH


class Scanner(ABC):
    """Interfaz abstracta para escáneres de red (Capa 2 o Capa 3)."""
    @abstractmethod
    def scan(self) -> list[Device]:
        pass


class ArpScanner(Scanner):
    """Escáner de red local basado en solicitudes ARP (Capa 2)."""

    def __init__(self, subnet: str, timeout: float = 2.0, max_workers: int = 15):
        if not validate_subnet(subnet):
            raise ValueError(f"Subred inválida o rango demasiado amplio: {subnet}")
        self.subnet = subnet
        self.timeout = timeout
        self.max_workers = max_workers

    def _resolve_hostname(self, ip: str) -> Optional[str]:
        """Intenta resolver el nombre de host mediante DNS inverso de forma segura."""
        old_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(0.6)
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.gaierror, TimeoutError, OSError):
            return None
        finally:
            socket.setdefaulttimeout(old_timeout)

    def _resolve_vendor(self, mac: str) -> Optional[str]:
        """Resuelve el fabricante a partir del prefijo OUI de la MAC."""
        try:
            vendor = conf.manufdb._get_manuf(mac)
            if vendor and vendor != mac:
                return vendor
            return None
        except Exception:
            return None

    def scan(self) -> list[Device]:
        """Realiza el barrido ARP y resuelve metadatos en paralelo."""
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.subnet)

        try:
            answered, _ = srp(packet, timeout=self.timeout, verbose=False)
        except PermissionError as e:
            raise PermissionError(
                "Permisos insuficientes para enviar tramas Ethernet/ARP. "
                "Asigna CAP_NET_RAW o ejecuta con permisos adecuados."
            ) from e
        except Exception as e:
            raise RuntimeError(f"Fallo durante el envío de paquetes ARP: {e}") from e

        if not answered:
            return []

        # Extraer pares (ip, mac)
        raw_devices = [(resp.psrc, resp.hwsrc.lower()) for _, resp in answered]

        # Extraer IPs únicas para resolución paralela de hostnames
        ips = [ip for ip, _ in raw_devices]
        pool_size = min(self.max_workers, len(ips))

        with ThreadPoolExecutor(max_workers=pool_size) as executor:
            hostnames = list(executor.map(self._resolve_hostname, ips))

        # Construir la lista final de objetos Device inmutables
        devices: list[Device] = []
        for (ip, mac), hostname in zip(raw_devices, hostnames):
            vendor = self._resolve_vendor(mac)
            devices.append(
                Device(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor
                )
            )

        return devices