def test_clean_fields(logic):
    assert logic.clean_fields(["serial", "interfaces", "ip"]) == (["serial", "ip"], ["interfaces"])
    assert logic.clean_fields(None)[0] == sorted(logic.ALLOWED_FIELDS)


def test_should_enable_flag(logic):
    assert logic.should_enable_flag(None) is True
    assert logic.should_enable_flag(False) is False
    assert logic.should_enable_flag(True) is False  # already on: no write needed


def test_ip_action(logic):
    assert logic.ip_action(5, 5, True, False) == "noop"
    assert logic.ip_action(5, 5, False, False) == "set"
    assert logic.ip_action(9, 5, False, False) == "skip"
    assert logic.ip_action(9, 5, False, True) == "move"
    assert logic.ip_action(-1, 5, False, False) == "skip"
    assert logic.ip_action(-1, 5, False, True) == "create"
    assert logic.ip_action(None, 5, False, True) == "move"


def test_group_by_cc_id(logic):
    rows = [
        {"id": 3, "cc_id": "A", "vc_id": 1, "is_vc_master": False},
        {"id": 2, "cc_id": "A", "vc_id": 1, "is_vc_master": True},
        {"id": 7, "cc_id": "B", "vc_id": None, "is_vc_master": False},
        {"id": 4, "cc_id": "B", "vc_id": None, "is_vc_master": False},
        {"id": 8, "cc_id": "", "vc_id": None, "is_vc_master": False},
    ]
    keep, dups = logic.group_by_cc_id(rows)
    assert [r["id"] for r in keep] == [2, 4]
    assert sorted(r["id"] for r in dups) == [3, 7]
    assert [r["id"] for r in logic.missing_cc_id(rows)] == [8]


def test_summarize(logic):
    s = logic.summarize(
        [
            {"id": 1, "name": "b", "status": "changed", "changes": ["serial X→Y"]},
            {"id": 2, "name": "a", "status": "unchanged", "changes": []},
            {"id": 3, "name": "c", "status": "not_found", "changes": []},
        ]
    )
    assert (s["devices"], s["changed"], s["unchanged"], s["not_found"], s["errors"]) == (3, 1, 1, 1, 0)
    assert [r["id"] for r in s["results"]] == [1, 3]


def test_job_in_flight_ignores_stale(logic):
    from datetime import datetime, timedelta, timezone

    now = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)
    assert logic.job_in_flight("running", now - timedelta(minutes=2), now) is True
    assert logic.job_in_flight("pending", now - timedelta(minutes=11), now) is False
    assert logic.job_in_flight("completed", now, now) is False
