from lanmon.discovery.scanner import validate_subnet
from unittest.mock import patch, MagicMock
from lanmon.discovery.scanner import ArpScanner

def test_valid_cidr():
    assert validate_subnet("192.168.1.0/24") is True


def test_invalid_cidr_rejected():
    assert validate_subnet("not-a-subnet") is False


def test_absurd_range_rejected():
    assert validate_subnet("0.0.0.0/0") is False


@patch("lanmon.discovery.scanner.srp")
def test_scan_parses_arp_responses(mock_srp):
    mock_answered = MagicMock()
    mock_answered.__iter__.return_value = [
        (MagicMock(), MagicMock(psrc="192.168.1.10", hwsrc="aa:bb:cc:dd:ee:ff"))
    ]
    mock_srp.return_value = (mock_answered, MagicMock())

    scanner = ArpScanner("192.168.1.0/24")
    devices = scanner.scan()

    assert len(devices) == 1
    assert devices[0].ip == "192.168.1.10"
    assert devices[0].mac == "aa:bb:cc:dd:ee:ff"