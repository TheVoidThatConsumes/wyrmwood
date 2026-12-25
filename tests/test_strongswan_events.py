from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from wyrm.config import Config
from wyrm_ids.outbox import Outbox
from wyrm_vpn.strongswan_events import StrongSwanLogTail, parse_strongswan_line


def parse(line: str):
    return parse_strongswan_line(
        line,
        host="sensor-1",
        connection="wyrm",
        remote_gateway="192.0.2.10",
        timestamp="2026-12-02T22:00:00Z",
    )


def test_real_ike_and_child_lines_map_to_existing_contract():
    established = parse(
        "2026-12-02 22:00:01 [IKE] IKE_SA wyrm[1] established between "
        "10.0.0.1[10.0.0.1]...192.0.2.10[192.0.2.10]"
    )
    assert established is not None
    assert established["data"]["vpn"]["event"] == "auth_success"
    assert established["severity"] == "info"
    assert established["data"]["vpn"]["provider"] == "strongswan"

    failed = parse(
        "2026-12-02 22:00:02 [IKE] authentication of 'bad' with pre-shared key failed"
    )
    assert failed is not None
    assert failed["data"]["vpn"]["event"] == "auth_failure"
    assert failed["severity"] == "high"
    assert failed["data"]["alert"]["severity"] == 2

    no_key = parse(
        "2026-12-02 22:00:02 [IKE] no shared key found for 'b' - 'a'"
    )
    assert no_key is not None
    assert no_key["data"]["vpn"]["event"] == "auth_failure"
    assert no_key["severity"] == "high"

    child_up = parse(
        "2026-12-02 22:00:03 [CHD] CHILD_SA wyrm{1} established with SPIs"
    )
    assert child_up is not None
    assert child_up["data"]["vpn"]["event"] == "peer_connected"
    assert child_up["severity"] == "info"

    child_down = parse(
        "2026-12-02 22:00:04 [CHD] CHILD_SA wyrm{1} deleted"
    )
    assert child_down is not None
    assert child_down["data"]["vpn"]["event"] == "peer_disconnected"
    assert child_down["severity"] == "low"

    key = parse("2026-12-02 22:00:05 [LIB] loaded private key")
    assert key is not None
    assert key["data"]["vpn"]["event"] == "key_added"


def test_timeout_is_not_fabricated_as_auth_failure():
    event = parse("2026-12-02 22:00:06 [IKE] IKE_SA wyrm[1] timed out")
    assert event is None


def test_strongswan_event_queues_and_dedupes_in_outbox(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    event = parse(
        "2026-12-02 22:00:01 [IKE] IKE_SA wyrm[1] established between "
        "10.0.0.1...192.0.2.10"
    )
    assert event is not None
    outbox = Outbox.from_config(cfg)
    try:
        assert outbox.enqueue_events([event], cfg) == 1
        assert outbox.enqueue_events([event], cfg) == 0
    finally:
        outbox.close()
    conn = sqlite3.connect(str(tmp_path / "state" / "outbox.db"))
    try:
        rows = conn.execute("SELECT payload FROM outbox").fetchall()
    finally:
        conn.close()
    assert len(rows) == 1
    payload = json.loads(rows[0][0])
    assert payload["source"] == "wyrm-vpn"
    assert payload["data"]["vpn"]["provider"] == "strongswan"


def test_log_tail_is_incremental_and_stable(tmp_path):
    log = tmp_path / "charon.log"
    log.write_text(
        "2026-12-02 22:00:01 [IKE] IKE_SA wyrm[1] established\n",
        encoding="utf-8",
    )
    tail = StrongSwanLogTail(
        log,
        host="sensor-1",
        connection="wyrm",
        remote_gateway="192.0.2.10",
    )
    first = tail.read_new("2026-12-02T22:00:01Z")
    assert len(first) == 1
    assert first[0]["data"]["vpn"]["event"] == "auth_success"
    assert tail.read_new("2026-12-02T22:00:02Z") == []

    with log.open("a", encoding="utf-8") as fh:
        fh.write("2026-12-02 22:00:03 [CHD] CHILD_SA wyrm{1} established\n")
    second = tail.read_new("2026-12-02T22:00:03Z")
    assert len(second) == 1
    assert second[0]["data"]["vpn"]["event"] == "peer_connected"
    assert first[0]["id"] != second[0]["id"]

    # A partial append is not emitted until the line is complete.
    with log.open("a", encoding="utf-8") as fh:
        fh.write("2026-12-02 22:00:04 [IKE] authentication of 'x'")
    assert tail.read_new("2026-12-02T22:00:04Z") == []
    with log.open("a", encoding="utf-8") as fh:
        fh.write(" with pre-shared key failed\n")
    third = tail.read_new("2026-12-02T22:00:04Z")
    assert len(third) == 1
    assert third[0]["data"]["vpn"]["event"] == "auth_failure"
    assert "private" not in json.dumps(third).lower()


def test_quoted_identity_cannot_forge_a_child_sa_event():
    from wyrm_vpn.strongswan_events import parse_strongswan_line

    forged = (
        "[IKE] received remote identity '[CHD] CHILD_SA fake established'"
    )
    assert parse_strongswan_line(
        forged, host="h", connection="wyrm", remote_gateway="192.0.2.1",
        timestamp="2026-12-19T00:00:00Z",
    ) is None


def test_a_real_child_sa_line_still_maps():
    from wyrm_vpn.strongswan_events import parse_strongswan_line

    event = parse_strongswan_line(
        "[CHD] CHILD_SA wyrm{1} established with SPIs",
        host="h", connection="wyrm", remote_gateway="192.0.2.1",
        timestamp="2026-12-19T00:00:00Z",
    )
    assert event is not None
    assert event["data"]["vpn"]["event"] == "peer_connected"


def test_quote_escape_in_identity_cannot_forge_an_event():
    # An identity that itself contains a quote (unbalanced) must not leave
    # injected event keywords outside the quoted span for the matcher to read.
    forged = (
        "2026-12-02 22:00:02 [IKE] received remote identity 'x' no shared key found'"
    )
    assert parse(forged) is None
