import pytest

from lanmon.core.event_bus import EventBus
from lanmon.discovery.scanner import Device
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Tracker


@pytest.fixture
def db():
    database = Database(":memory:", key="test-key")
    yield database
    database.close()


def test_new_device_generates_joined_event(db):
    bus = EventBus()
    received = []
    bus.subscribe("device.joined", received.append)

    tracker = Tracker(db, event_bus=bus)
    devices = [Device(ip="192.168.1.10", mac="aa:bb:cc:dd:ee:ff", hostname="laptop", vendor="Dell")]

    events = tracker.update(devices, now=1000.0)

    assert len(events) == 1
    assert events[0].event_type == "joined"
    assert events[0].mac == "aa:bb:cc:dd:ee:ff"
    assert len(received) == 1
    assert received[0].payload.ip == "192.168.1.10"


def test_device_disappearing_generates_left_event(db):
    tracker = Tracker(db)
    dev = Device(ip="192.168.1.10", mac="aa:bb:cc:dd:ee:ff", hostname="laptop")

    tracker.update([dev], now=1000.0)
    events = tracker.update([], now=1010.0)

    assert len(events) == 1
    assert events[0].event_type == "left"
    assert events[0].mac == "aa:bb:cc:dd:ee:ff"
    assert db.get_last_known_devices(online_only=True) == []
    assert len(db.get_last_known_devices(online_only=False)) == 1


def test_steady_device_generates_no_events(db):
    tracker = Tracker(db)
    dev = Device(ip="192.168.1.10", mac="aa:bb:cc:dd:ee:ff")

    tracker.update([dev], now=1000.0)
    events = tracker.update([dev], now=1010.0)

    assert events == []


def test_ip_change_and_grace_scans(db):
    tracker = Tracker(db, offline_grace_scans=2)
    dev1 = Device(ip="192.168.1.10", mac="aa:bb:cc:dd:ee:ff")
    dev2 = Device(ip="192.168.1.25", mac="aa:bb:cc:dd:ee:ff")

    tracker.update([dev1], now=1000.0)
    events_ip = tracker.update([dev2], now=1010.0)
    assert len(events_ip) == 1
    assert events_ip[0].event_type == "ip_changed"
    assert events_ip[0].previous_ip == "192.168.1.10"
    assert events_ip[0].ip == "192.168.1.25"

    # Primer ciclo ausente dentro del periodo de gracia -> no debe emitir left aún
    assert tracker.update([], now=1020.0) == []
    # Segundo ciclo ausente -> ahora sí emite left
    events_left = tracker.update([], now=1030.0)
    assert len(events_left) == 1
    assert events_left[0].event_type == "left"


def test_ip_conflict_detected_on_duplicate_ip(db):
    tracker = Tracker(db)
    d1 = Device(ip="192.168.1.1", mac="00:11:22:33:44:55")
    d2 = Device(ip="192.168.1.1", mac="66:77:88:99:aa:bb")

    events = tracker.update([d1, d2], now=1000.0)
    conflict_events = [e for e in events if e.event_type == "ip_conflict"]
    assert len(conflict_events) == 2
