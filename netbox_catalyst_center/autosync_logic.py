"""Pure auto-sync decisions, free of Django and NetBox imports.

Tests load this file directly by path, so it must not use relative imports.
"""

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
    One row per non-empty cc_id: the VC master if one shares it, else the lowest id.

    Returns (kept, duplicates); kept is sorted by id. Rows without a cc_id are in neither list.
    """
    groups = {}
    for row in rows:
        if row.get("cc_id"):
            groups.setdefault(row["cc_id"], []).append(row)
    kept, dups = [], []
    for members in groups.values():
        members = sorted(members, key=lambda r: (not r.get("is_vc_master"), r["id"]))
        kept.append(members[0])
        dups.extend(members[1:])
    return sorted(kept, key=lambda r: r["id"]), dups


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
