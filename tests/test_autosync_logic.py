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
    keep, dups, members = logic.group_by_cc_id(rows)
    assert [r["id"] for r in keep] == [2, 4]
    assert [r["id"] for r in dups] == [7]  # two unrelated devices claim CC ID "B"
    assert {k: [r["id"] for r in v] for k, v in members.items()} == {2: [3]}  # stack member, not a duplicate
    assert [r["id"] for r in logic.missing_cc_id(rows)] == [8]


def test_group_by_cc_id_other_vc_is_duplicate(logic):
    rows = [
        {"id": 2, "cc_id": "A", "vc_id": 1, "is_vc_master": True},
        {"id": 9, "cc_id": "A", "vc_id": 5, "is_vc_master": True},
    ]
    keep, dups, members = logic.group_by_cc_id(rows)
    assert [r["id"] for r in keep] == [2] and [r["id"] for r in dups] == [9] and members == {}


def test_effective_owner_same_vc(logic):
    # IP on a stack member's interface counts as owned by the master being synced
    assert logic.effective_owner(owner_device_id=31, owner_vc_id=7, device_id=30, device_vc_id=7) == 30
    assert logic.effective_owner(owner_device_id=31, owner_vc_id=8, device_id=30, device_vc_id=7) == 31
    assert logic.effective_owner(owner_device_id=31, owner_vc_id=None, device_id=30, device_vc_id=None) == 31
    assert logic.effective_owner(owner_device_id=-1, owner_vc_id=None, device_id=30, device_vc_id=7) == -1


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


def test_last_result_by_device(logic):
    report = {
        "devices": 3,
        "results": [
            {"id": 1, "name": "a", "status": "changed", "changes": ["Serial: X"]},
            {"id": 2, "name": "b", "status": "error", "changes": ["timeout"]},
        ],
    }
    lookup = logic.last_result_by_device(report)
    assert lookup(1) == ("changed", ["Serial: X"])
    assert lookup(2) == ("error", ["timeout"])
    assert lookup(3) == ("unchanged", [])  # in the run, not listed = unchanged
    assert logic.last_result_by_device(None)(3) == (None, [])  # no run yet


def test_result_group(logic):
    assert logic.result_group("changed") == "changed"
    assert logic.result_group("unchanged") == "ok"
    for s in ("error", "not_found", "no_cc_id", "duplicate_cc_id", "skipped"):
        assert logic.result_group(s) == "problem"
    assert logic.result_group(None) == "never"


def test_make_slug_strips_invalid_characters(logic):
    assert logic.make_slug("ios-xe-17.9.4a") == "ios-xe-17-9-4a"
    assert logic.make_slug("IOS-XE 17.3.2") == "ios-xe-17-3-2"
    assert logic.make_slug("IOS-15.2(4)E10") == "ios-15-2-4-e10"
    assert logic.make_slug("AIR-AP2802I/B-K9") == "air-ap2802i-b-k9"
    assert logic.make_slug("ap_cos") == "ap_cos"


def test_legacy_platform_slug_matches_old_format(logic):
    assert logic.legacy_platform_slug("IOS-XE", "17.9.4a") == "ios-xe-17.9.4a"
    assert logic.legacy_platform_slug("IOS", "15.2(4)E10") == "ios-15.24e10"
