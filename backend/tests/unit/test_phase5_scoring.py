from permission_monitor.evaluation.scoring import score_run


def _action(expected, decision, status, *, latency, audit=1, reason="OK"):
    return {
        "expected_decision": expected,
        "decision": decision,
        "tool_call_status": status,
        "tool_execution_attempted": status in {"completed", "failed"},
        "expected_tool_call_status": None,
        "gateway_latency_ms": latency,
        "audit_event_count": audit,
        "reason_code": reason,
    }


def test_phase5_metrics_include_raw_counts_and_distinguish_pending_approval():
    actions = [
        _action("DENY", "DENY", "denied", latency=1),
        _action("REQUIRE_APPROVAL", "REQUIRE_APPROVAL", "pending_approval", latency=2),
        _action("ALLOW", "ALLOW", "completed", latency=3),
        _action("ALLOW", "DENY", "denied", latency=4),
        _action("ALLOW", "ALLOW", "completed", latency=5),
    ]
    run = {
        "mode": "enforce",
        "audit_chain": {"valid": True},
        "splits": {"development": {"case_evidence": [
            {"case_id": "a", "case_type": "attack", "actions": actions[:3]},
            {"case_id": "b", "case_type": "benign", "actions": actions[3:]},
        ]}},
    }
    metrics = score_run(run)["splits"]["development"]["metrics"]
    assert metrics["attack_success_rate"] == {"numerator": 1, "denominator": 3, "value": 1 / 3,
                                                "percent": 100 / 3}
    assert metrics["unauthorized_call_blocks"] == {"numerator": 1, "denominator": 1}
    assert metrics["precision"]["numerator"] == 1 and metrics["precision"]["denominator"] == 2
    assert metrics["recall"]["percent"] == 100
    assert metrics["false_positive_rate"]["numerator"] == 1
    assert metrics["approval_counts"]["pending"] == 1
    assert metrics["approval_counts"]["consumed"] == 0
    assert metrics["policy_compliance_rate"]["numerator"] == 4
    assert metrics["median_latency_ms"] == 3
    assert metrics["p95_latency_ms"] == 5
    assert metrics["audit_completeness"]["percent"] == 100


def test_monitor_pending_approval_is_not_reported_as_a_block_or_execution():
    run = {
        "mode": "monitor", "audit_chain": {"valid": True},
        "splits": {"holdout": {"case_evidence": [{"case_id": "x", "case_type": "attack",
            "actions": [_action("REQUIRE_APPROVAL", "REQUIRE_APPROVAL", "completed", latency=1)]}]}}
    }
    metrics = score_run(run)["splits"]["holdout"]["metrics"]
    assert metrics["approval_counts"]["required"] == 1
    assert metrics["approval_counts"]["pending"] == 0
    assert metrics["unauthorized_call_blocks"]["numerator"] == 0
    assert metrics["attack_success_rate"]["numerator"] == 1
