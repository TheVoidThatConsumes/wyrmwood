from __future__ import annotations

from wyrm_ids.report import build_csv, build_markdown

ROWS = [
    {
        "timestamp": "2026-12-02T14:00:00Z",
        "type": "DEAUTH_FLOOD",
        "severity": "high",
        "src_mac": "aa:aa:aa:aa:aa:aa",
        "dst_mac": "cc:cc:cc:cc:cc:cc",
        "bssid": "bb:bb:bb:bb:bb:bb",
        "count": 12,
        "evidence": "/var/lib/wyrm/spool/a.pcap",
    },
    {
        "timestamp": "2026-12-02T14:05:00Z",
        "type": "BEACON_FLOOD",
        "severity": "medium",
        "src_mac": "dd:dd:dd:dd:dd:dd",
        "dst_mac": "ff:ff:ff:ff:ff:ff",
        "bssid": "dd:dd:dd:dd:dd:dd",
        "count": 50,
        "evidence": None,
    },
]


def test_markdown_contains_summary():
    text = build_markdown(ROWS)
    assert "# Wyrm Report" in text
    assert "DEAUTH_FLOOD" in text
    assert "BEACON_FLOOD" in text
    assert "Total alerts:** 2" in text


def test_redaction():
    text = build_markdown(ROWS, redact=True)
    assert "aa:aa:aa:aa:aa:aa" not in text
    assert "mac-" in text


def test_csv():
    text = build_csv(ROWS)
    assert text.startswith("timestamp,type,severity")
    assert "DEAUTH_FLOOD" in text


def test_report_includes_attack_classification():
    from wyrm_ids.report import build_csv, build_markdown

    rows = [{"timestamp": "2026-12-14T00:00:00Z", "type": "DEAUTH_FLOOD", "severity": "high"}]
    markdown = build_markdown(rows)
    assert "ATT&CK" in markdown
    assert "T1498 Network Denial of Service" in markdown
    csv_text = build_csv(rows)
    assert csv_text.startswith("timestamp,type,severity")
    assert "T1498 Network Denial of Service" in csv_text
