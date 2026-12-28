from __future__ import annotations

from hypothesis import HealthCheck, given, settings, strategies as st

from wyrm_uplink.openvpn import parse_ovpn
from wyrm_uplink.uplink import UplinkError, parse_config


@settings(max_examples=80, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.text(min_size=0, max_size=400))
def test_wireguard_parser_never_crashes_unexpectedly(tmp_path, text):
    try:
        parse_config(text, resolve=False)
    except UplinkError:
        pass


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.text(min_size=0, max_size=300))
def test_openvpn_parser_never_crashes_unexpectedly(tmp_path, text):
    try:
        parse_ovpn(text, tmp_path)
    except UplinkError:
        pass
