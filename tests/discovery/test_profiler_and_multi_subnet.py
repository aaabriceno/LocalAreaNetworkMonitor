import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from lanmon.discovery.profiler import (
    DeviceProfiler,
    NetworkInterfaceInfo,
    classify_device,
    discover_local_subnets,
    infer_os_from_ttl,
    is_randomized_mac,
)
from lanmon.discovery.scanner import (
    Device,
    L3Scanner,
    LocalHostScanner,
    MultiSubnetScanner,
    Scanner,
)


def test_infer_os_from_ttl():
    assert infer_os_from_ttl(64) == "Linux/Unix/macOS"
    assert infer_os_from_ttl(128) == "Windows"
    assert infer_os_from_ttl(255) == "Network/Embedded"
    assert infer_os_from_ttl(None) is None


def test_classify_device_variants():
    assert classify_device("192.168.1.50", open_ports=(9100,))[0] == "Printer"
    assert classify_device("192.168.1.1", vendor="Cisco Systems", open_ports=(80,))[0] == "Router/Network"
    assert classify_device("192.168.1.20", vendor="Apple, Inc.", open_ports=(62078,)) == ("Mobile/Tablet", "iOS/iPadOS")
    assert classify_device("192.168.1.30", open_ports=(445, 3389)) == ("Workstation/PC", "Windows")
    assert classify_device("192.168.1.40", open_ports=(22, 443), hostname="nas-server") == ("Server/NAS", "Linux/Unix")
    assert classify_device("192.168.1.60", vendor="Espressif Inc.")[0] == "IoT/Smart Device"


@patch("lanmon.discovery.profiler.psutil.net_if_stats")
@patch("lanmon.discovery.profiler.psutil.net_if_addrs")
def test_discover_local_subnets_filters_loopback_and_down(mock_addrs, mock_stats):
    import psutil

    mock_stats.return_value = {
        "lo": SimpleNamespace(isup=True),
        "eth0": SimpleNamespace(isup=True),
        "wlan0": SimpleNamespace(isup=False),
    }
    mock_addrs.return_value = {
        "lo": [SimpleNamespace(family=socket.AF_INET, address="127.0.0.1", netmask="255.0.0.0")],
        "eth0": [
            SimpleNamespace(family=socket.AF_INET, address="192.168.10.25", netmask="255.255.255.0"),
            SimpleNamespace(family=psutil.AF_LINK, address="AA:BB:CC:DD:EE:01"),
        ],
        "wlan0": [SimpleNamespace(family=socket.AF_INET, address="10.0.0.5", netmask="255.255.255.0")],
    }

    subnets = discover_local_subnets()
    assert len(subnets) == 1
    assert subnets[0].name == "eth0"
    assert subnets[0].subnet == "192.168.10.0/24"
    assert subnets[0].mac == "aa:bb:cc:dd:ee:01"


@patch("lanmon.discovery.scanner._resolve_hostnames_parallel", return_value=["web-srv"])
@patch("lanmon.discovery.scanner.socket.socket")
def test_l3_scanner_detects_open_port_hosts(mock_socket_cls, mock_resolve):
    def sock_factory(*args, **kwargs):
        sock = MagicMock()
        def connect_ex(addr):
            ip, port = addr
            return 0 if (ip == "10.20.0.2" and port == 22) else 111
        sock.connect_ex.side_effect = connect_ex
        return sock

    mock_socket_cls.side_effect = sock_factory

    scanner = L3Scanner("10.20.0.0/30", probe_ports=(22, 80))
    devices = scanner.scan()

    assert len(devices) == 1
    assert devices[0].ip == "10.20.0.2"
    assert devices[0].mac == "l3:10.20.0.2"
    assert devices[0].open_ports == (22,)
    assert devices[0].discovery_method == "l3_tcp"
    assert devices[0].hostname == "web-srv"


def test_multi_subnet_scanner_prefers_arp_over_l3():
    class FakeScanner(Scanner):
        def __init__(self, devices):
            self._devices = devices

        def scan(self):
            return self._devices

    l3_dev = Device(ip="192.168.1.10", mac="l3:192.168.1.10", discovery_method="l3_tcp")
    arp_dev = Device(ip="192.168.1.10", mac="aa:bb:cc:dd:ee:ff", discovery_method="arp")
    remote_dev = Device(ip="10.0.5.10", mac="l3:10.0.5.10", discovery_method="l3_tcp")

    multi = MultiSubnetScanner([FakeScanner([l3_dev, remote_dev]), FakeScanner([arp_dev])])
    results = multi.scan()
    by_ip = {d.ip: d for d in results}

    assert len(results) == 2
    assert by_ip["192.168.1.10"].mac == "aa:bb:cc:dd:ee:ff"
    assert by_ip["10.0.5.10"].mac == "l3:10.0.5.10"


@patch("lanmon.discovery.profiler.socket.socket")
def test_device_profiler_probes_ports(mock_socket_cls):
    sock = MagicMock()
    sock.connect_ex.side_effect = lambda addr: 0 if addr[1] == 22 else 111
    mock_socket_cls.return_value = sock

    profiler = DeviceProfiler(ports=(22, 80))
    open_ports, dev_type, os_guess = profiler.profile("192.168.1.5", scan_ports=True)
    assert open_ports == (22,)
    assert dev_type == "Server/Linux"
    assert os_guess == "Linux/Unix"


def test_is_randomized_mac():
    assert is_randomized_mac("fe:bc:85:c7:a1:fb") is True
    assert is_randomized_mac("be:d8:f2:48:62:92") is True
    assert is_randomized_mac("e0:a1:ce:ef:21:f2") is False
    assert is_randomized_mac("l3:10.0.0.1") is False


@patch("lanmon.discovery.scanner.discover_local_subnets")
def test_local_host_scanner_returns_monitor_host(mock_discover):
    mock_discover.return_value = [
        NetworkInterfaceInfo(
            name="wlo1",
            ip="192.168.1.7",
            netmask="255.255.255.0",
            subnet="192.168.1.0/24",
            mac="4c:23:38:6c:56:15",
        )
    ]
    scanner = LocalHostScanner(interface="wlo1")
    devices = scanner.scan()
    assert len(devices) == 1
    assert devices[0].ip == "192.168.1.7"
    assert devices[0].device_type == "Monitor Host"
    assert devices[0].discovery_method == "local_iface"
