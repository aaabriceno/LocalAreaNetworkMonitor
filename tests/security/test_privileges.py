import sys
from unittest.mock import patch, MagicMock
from lanmon.security.privileges import check_required_privileges, drop_privileges


@patch("os.geteuid", return_value=0)
def test_root_has_privileges(mock_geteuid):
    if sys.platform == "win32":
        return
    assert check_required_privileges() is True


@patch("os.geteuid", return_value=1000)
def test_non_root_lacks_privileges(mock_geteuid):
    if sys.platform == "win32":
        return
    assert check_required_privileges() is False


@patch("pwd.getpwnam")
@patch("lanmon.security.privileges.prevent_privilege_escalation")
def test_drop_privileges_calls_uid_change(mock_prevent, mock_getpwnam):
    if sys.platform == "win32":
        return
    mock_entry = MagicMock()
    mock_entry.pw_uid = 1000
    mock_entry.pw_gid = 1000
    mock_getpwnam.return_value = mock_entry

    with patch("os.setresuid", create=True) as mock_setresuid, \
         patch("os.setresgid", create=True) as mock_setresgid:
        drop_privileges("nobody")
        mock_setresuid.assert_called_once_with(1000, 1000, 1000)
        mock_prevent.assert_called_once()


def test_has_net_raw_capability_parses_capeff(tmp_path):
    from io import StringIO
    from lanmon.security.privileges import has_net_raw_capability

    # Bit 13 (0x2000) = CAP_NET_RAW
    fake_status = StringIO("Name:\tpython3\nCapEff:\t0000000000002000\n")
    with patch("sys.platform", "linux"), patch("builtins.open", return_value=fake_status):
        assert has_net_raw_capability() is True

    fake_status_empty = StringIO("Name:\tpython3\nCapEff:\t0000000000000000\n")
    with patch("sys.platform", "linux"), patch("builtins.open", return_value=fake_status_empty):
        assert has_net_raw_capability() is False


def test_resolve_unprivileged_user(monkeypatch):
    from lanmon.security.privileges import resolve_unprivileged_user

    monkeypatch.setenv("SUDO_USER", "anthonybq")
    assert resolve_unprivileged_user() == "anthonybq"
    assert resolve_unprivileged_user("customuser") == "customuser"

    monkeypatch.setenv("SUDO_USER", "root")
    assert resolve_unprivileged_user() == "nobody"


@patch("lanmon.security.privileges.prevent_privilege_escalation", return_value=True)
@patch("lanmon.security.privileges._restrict_caps_to_net_raw_only", return_value=True)
@patch("pwd.getpwnam")
@patch("os.geteuid", return_value=0)
def test_drop_privileges_keep_net_raw_drops_uid_and_locks_kernel(
    mock_geteuid, mock_getpwnam, mock_restrict_caps, mock_prevent
):
    if sys.platform != "linux":
        return
    from lanmon.security.privileges import drop_privileges_keep_net_raw

    mock_entry = MagicMock(pw_uid=1000, pw_gid=1000)
    mock_getpwnam.return_value = mock_entry

    fake_libc = MagicMock()
    fake_libc.prctl.return_value = 0

    with patch("ctypes.CDLL", return_value=fake_libc), \
         patch("os.setresuid", create=True) as mock_setresuid, \
         patch("os.setresgid", create=True) as mock_setresgid:
        ok = drop_privileges_keep_net_raw("anthonybq")

    assert ok is True
    mock_setresgid.assert_called_once_with(1000, 1000, 1000)
    mock_setresuid.assert_called_once_with(1000, 1000, 1000)
    mock_restrict_caps.assert_called_once()
    mock_prevent.assert_called_once()