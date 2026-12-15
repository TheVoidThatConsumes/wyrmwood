from __future__ import annotations

from wyrm_ids import classification


def test_known_and_unknown_types():
    assert classification.classify("DEAUTH_FLOOD") == {
        "attack_id": "T1498",
        "attack_technique": "Network Denial of Service",
    }
    assert classification.classify("evil_twin")["attack_id"] == "T1557"
    assert classification.classify("NOT_A_REAL_TYPE") is None
    assert classification.classify(None) is None


def test_label_is_compact():
    assert classification.label("ROGUE_AP") == "T1557 Adversary-in-the-Middle"
    assert classification.label("unknown") == ""
