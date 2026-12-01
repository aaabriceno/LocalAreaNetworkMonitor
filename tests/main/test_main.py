from unittest.mock import patch

from lanmon.main import main


@patch("lanmon.main.can_capture_raw_packets", return_value=False)
def test_main_fails_fast_without_privileges(mock_privs, capsys):
    code = main([])
    assert code == 1
    captured = capsys.readouterr()
    assert "privilegios" in captured.err.lower()


@patch("lanmon.main.can_capture_raw_packets", return_value=True)
def test_main_fails_fast_without_db_key(mock_privs, monkeypatch, capsys):
    monkeypatch.delenv("LANMON_DB_KEY", raising=False)
    code = main([])
    assert code == 1
    captured = capsys.readouterr()
    assert "LANMON_DB_KEY" in captured.err


@patch("lanmon.main.drop_privileges_keep_net_raw", return_value=False)
@patch("os.geteuid", return_value=0)
@patch("lanmon.main.can_capture_raw_packets", return_value=True)
def test_main_fails_if_privilege_drop_fails_as_root(
    mock_privs, mock_euid, mock_drop, monkeypatch, capsys
):
    monkeypatch.setenv("LANMON_DB_KEY", "test-key")
    code = main([])
    assert code == 1
    captured = capsys.readouterr()
    assert "bajar privilegios" in captured.err.lower()
