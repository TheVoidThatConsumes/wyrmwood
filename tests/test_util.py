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
