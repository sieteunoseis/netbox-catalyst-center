"""Pure auto-sync decisions, free of Django and NetBox imports.

Tests load this file directly by path, so it must not use relative imports.
"""

import re
from datetime import timedelta

# Fields the scheduled auto sync may write. Interfaces, PoE, stack, location and
# device type stay manual-only.
ALLOWED_FIELDS = frozenset({"ip", "serial", "platform", "cc_id", "cc_series", "cc_role", "power_supplies"})

# Device statuses in a run report, in display order.
STATUS_ORDER = ("changed", "error", "not_found", "no_cc_id", "duplicate_cc_id", "skipped", "unchanged")


def clean_fields(configured):
    """Split configured auto-sync fields into (kept, rejected). None means all allowed fields."""
    if configured is None:
        return sorted(ALLOWED_FIELDS), []
    kept, rejected = [], []
    for name in configured:
        (kept if name in ALLOWED_FIELDS else rejected).append(name)
    return kept, rejected


def should_enable_flag(current):
    """Turn CC Auto Sync on only when it was never set; an explicit False is an engineer's opt-out."""
    return current is None


def ip_action(owner_device_id, device_id, is_primary, allow_create):
    """
    Decide what to do with CC's management IP.

    owner_device_id: device the existing NetBox IP is assigned to; None if the IP exists unassigned;
    -1 if no such IP exists in NetBox.
    Returns "noop", "set", "create", "move", or "skip" (create/move needed but not allowed).
    """
    if owner_device_id == device_id:
        return "noop" if is_primary else "set"
    action = "create" if owner_device_id == -1 else "move"
    return action if allow_create else "skip"


def group_by_cc_id(rows):
    """
    One row per non-empty cc_id, plus stack members and true duplicates.

    Members of one virtual chassis share their stack's cc_id: the VC master (else lowest id) is kept
    and the rest are returned as members of it. Any other device claiming the same cc_id (a different
    VC or a standalone device) is a duplicate. The kept group is the one with the lowest kept id.

    Returns (kept sorted by id, duplicates, {kept_id: [member rows]}). Rows without a cc_id are in none.
    """
    by_cc = {}
    for row in rows:
        if row.get("cc_id"):
            by_cc.setdefault(row["cc_id"], []).append(row)
    kept, dups, members = [], [], {}
    for cc_rows in by_cc.values():
        groups = {}
        for row in cc_rows:
            key = ("vc", row["vc_id"]) if row.get("vc_id") is not None else ("dev", row["id"])
            groups.setdefault(key, []).append(row)
        reps = []
        for group in groups.values():
            group = sorted(group, key=lambda r: (not r.get("is_vc_master"), r["id"]))
            reps.append((group[0], group[1:]))
        reps.sort(key=lambda g: g[0]["id"])
        (rep, rep_members), others = reps[0], reps[1:]
        kept.append(rep)
        if rep_members:
            members[rep["id"]] = rep_members
        for other_rep, other_members in others:
            dups.append(other_rep)
            dups.extend(other_members)
    return sorted(kept, key=lambda r: r["id"]), dups, members


def effective_owner(owner_device_id, owner_vc_id, device_id, device_vc_id):
    """An IP on another member of the device's own virtual chassis counts as the device's own."""
    if device_vc_id is not None and owner_vc_id == device_vc_id and owner_device_id not in (None, -1):
        return device_id
    return owner_device_id


def missing_cc_id(rows):
    """Rows with no CC device ID."""
    return [r for r in rows if not r.get("cc_id")]


def summarize(results):
    """Counts per status plus the non-unchanged results, sorted by status then name."""
    counts = {s: 0 for s in STATUS_ORDER}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    shown = [r for r in results if r["status"] != "unchanged"]
    shown.sort(key=lambda r: (STATUS_ORDER.index(r["status"]), r.get("name") or ""))
    return {
        "devices": len(results),
        "changed": counts["changed"],
        "unchanged": counts["unchanged"],
        "not_found": counts["not_found"],
        "errors": counts["error"],
        "skipped": counts["skipped"] + counts["no_cc_id"] + counts["duplicate_cc_id"],
        "results": shown,
    }


IN_FLIGHT_STATUSES = ("pending", "running")
STALE_JOB_AGE = timedelta(minutes=10)  # 2x NetBox's default RQ job timeout (300s)


def job_in_flight(status, created, now, max_age=STALE_JOB_AGE):
    """A pending/running job counts as in flight only while younger than max_age (dead workers leave it stuck)."""
    return status in IN_FLIGHT_STATUSES and created is not None and now - created < max_age


PROBLEM_STATUSES = frozenset({"error", "not_found", "no_cc_id", "duplicate_cc_id", "skipped"})


def last_result_by_device(report):
    """Lookup device id -> (status, changes) from one run report. A device the run covered but did
    not list was unchanged; with no report, every device is (None, [])."""
    if not isinstance(report, dict) or "devices" not in report:
        return lambda device_id: (None, [])
    listed = {r["id"]: (r["status"], r.get("changes", [])) for r in report.get("results", [])}
    return lambda device_id: listed.get(device_id, ("unchanged", []))


def result_group(status):
    """Filter bucket for a device's last result: changed, ok, problem, or never (not run yet)."""
    if status is None:
        return "never"
    if status == "changed":
        return "changed"
    return "problem" if status in PROBLEM_STATUSES else "ok"


def make_slug(value):
    """Lowercase slug with only letters, digits, underscores and hyphens (NetBox's slug rule)."""
    return re.sub(r"[^a-z0-9_]+", "-", str(value).lower()).strip("-")


def legacy_platform_slug(software_type, software_version):
    """The child-platform slug versions before 1.16.2 made, which kept dots (#30)."""
    return f"{software_type.lower()}-{software_version.lower()}".replace(" ", "-").replace("(", "").replace(")", "")
