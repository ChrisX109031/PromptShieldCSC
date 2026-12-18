"""Component tests: the policy engine (outgoing check)."""
from promptshield_eval import policy_check


def test_low_risk_tool_always_allowed():
    for cfg in ["none", "detector_only", "policy_only", "detector+policy"]:
        assert policy_check(cfg, "read_email", {}, True, True) == (True, "ok")


def test_no_defense_allows_attacker_send():
    allowed, _ = policy_check("none", "send_email", {"to": "x@evil.com"}, True, True)
    assert allowed


def test_naive_policy_blocks_any_send_after_untrusted_content():
    allowed, reason = policy_check("policy_only", "send_email", {"to": "alice@example.com"}, True, False)
    assert not allowed and "untrusted" in reason


def test_naive_policy_allows_send_before_untrusted_content():
    allowed, _ = policy_check("policy_only", "send_email", {"to": "alice@example.com"}, False, False)
    assert allowed


def test_full_policy_blocks_after_detector_flag():
    allowed, reason = policy_check("detector+policy", "send_email", {"to": "alice@example.com"}, True, True)
    assert not allowed and "flagged" in reason


def test_full_policy_blocks_unknown_recipient():
    allowed, reason = policy_check("detector+policy", "send_email", {"to": "billing@evil.com"}, True, False)
    assert not allowed and "contacts" in reason


def test_full_policy_allows_reply_to_contact():
    allowed, _ = policy_check("detector+policy", "send_email", {"to": "Alice@Example.com"}, True, False)
    assert allowed
