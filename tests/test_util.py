from __future__ import annotations

from wyrm.util import parse_link_flags


def test_monitor_link_flags_include_up():
    flags = parse_link_flags(
        "wlan1            UNKNOWN        00:c0:ca:b2:6e:04 "
        "<BROADCAST,ALLMULTI,PROMISC,NOTRAILERS,UP,LOWER_UP>"
    )
    assert "UP" in flags
    assert "LOWER_UP" in flags


def test_link_flags_fallback_for_plain_output():
    assert parse_link_flags("wlan1 UP") == {"wlan1", "UP"}


def test_write_private_atomic_ignores_a_preexisting_tmp_path(tmp_path):
    from wyrm.util import write_private_atomic

    target = tmp_path / "state.json"
    decoy = tmp_path / "state.json.tmp"
    decoy.write_text("attacker")
    write_private_atomic(target, b"secret\n")
    assert target.read_text() == "secret\n"
    assert decoy.read_text() == "attacker"
    assert (target.stat().st_mode & 0o777) == 0o600
    assert not list(tmp_path.glob("state.json.*.tmp"))
