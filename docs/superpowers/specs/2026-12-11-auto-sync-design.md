# Auto Sync worker + menu cleanup — design

Date: 2026-12-11 · Plugin: netbox-catalyst-center (after 1.15.0) · Status: draft for approval

## Intent

Engineers bring devices from Catalyst Center (CC) into NetBox by importing them or by
running a manual sync. Today that data starts going stale the moment they do. The goal:
once a device has come from CC, NetBox keeps it current automatically, one way
(CC → NetBox), with a page that shows what the worker is doing and what it changed.

The plugin menu is also a flat list of 7 items that reads poorly under the shared
Plugins menu; it gets reorganized at the same time.

## Goals

- A scheduled background job updates flagged devices from CC.
- Engineers control which devices are flagged, per device.
- A plugin page shows last/next run, a Run now button, and per-run, per-device changes.
- One copy of the sync logic, used by both the manual Sync button and the worker.
- A shorter, workflow-ordered menu.

## Non-goals

- NetBox → CC writes of any kind.
- Auto-syncing interfaces, PoE, or stack/VC state (they stay manual).
- Auto-syncing wireless *clients* (devices whose lookup method is `client`). Network
  devices only.
- Deleting or decommissioning NetBox devices that vanished from CC.

## Anti-goals (failure even if it "works")

- The worker creating, renaming or deleting interfaces/IPs on a schedule.
- Manual sync and auto sync behaving differently for the same field.
- Dev (netbox-dev) running the job against the shared prod database.
- Changes landing without a changelog entry / attributable user.

## Decisions (made with the user)

| Topic | Decision |
|---|---|
| Fields | **Fixed set from settings (option A).** Default: primary IP, serial, platform, CC custom fields (`cc_device_id`, `cc_series`, `cc_role`), power supplies. Interfaces/PoE/stack excluded. |
| Opt-in flag | New boolean custom field **`cc_auto_sync`** ("CC Auto Sync") on `dcim.device`. Import and manual sync set it `True`; engineers can untick it. On first creation it is set `True` on devices that already have a non-empty `cc_device_id` (12 today). |
| Direction | One way, CC → NetBox; a field is written only when the CC value differs. |
| Schedule | Hourly default; `auto_sync_interval` minutes, `0` = manual only (Run now still works). |
| Where it runs | Prod NetBox worker only (dev has its own Redis and no worker, same as netbox-graylog). |
| Change attribution | `sync_user` setting (prod: `wordenj`); Run now attributes to the clicking user. Same as netbox-graylog. |
| Missing in CC | Listed as "not in CC" in the run report; nothing deleted; flag left on. |
| CC down | Run fails with the error shown on the page; next run retries. |
| Approach | **One batch job** (below). |
| Menu | 6 items, below. |

## Approaches considered

1. **One scheduled batch job (chosen).** A single `JobRunner` registered with
   `system_job(interval=…)` loops over flagged devices, one CC login per run, stores a
   report in `job.data`. Mirrors netbox-graylog's `SidecarSyncJob` and its Jobs page.
   Trade-off: a bad device is a line in the report, not its own failed job.
2. **Scheduler fans out one job per device.** Per-device history on each device's Jobs
   tab and per-device retries, but dozens of jobs/hour in NetBox's job list, a CC login
   per job, and the page must stitch runs together. Worth it only at hundreds of devices
   (12 flagged today).
3. **Windmill script via NetBox API (dropped).** Duplicates sync logic outside the
   plugin and loses the in-plugin page.

## Design

### 1. Shared sync service (refactor first)

Move the body of `SyncDeviceFromDNACView._do_sync` (views.py) and its helpers
(`_sync_custom_fields`, `_sync_ip_address`, power-supply sync, platform/device-type
helpers) into a new module `netbox_catalyst_center/sync.py`:

```python
def sync_device(device, client, fields: set[str], *, overwrite_ips=False) -> SyncResult
# SyncResult: success, error, changes: list[str], not_found: bool
```

- Field names are the existing request keys without the `sync_` prefix:
  `ip, serial, location, device_type, platform, cc_id, cc_series, cc_role,
  interfaces, poe, power_supplies, stack`.
- `SyncDeviceFromDNACView` becomes a thin wrapper: parse body → fields set → `sync_device`
  → JSON. Its response shape must not change (templates depend on it).
- After a successful manual sync, set `cc_auto_sync = True` (unless the user unticked it
  before — see "builder calls").
- `ImportDevicesView` sets `cc_auto_sync = True` on created devices (and VC members).

### 2. Job

`netbox_catalyst_center/jobs.py`, modelled on netbox-graylog `jobs.py`:

```python
class AutoSyncJob(JobRunner):
    class Meta: name = "Catalyst Center auto sync"
    def run(self, *a, **kw): self.job.data = run_auto_sync(user=self.job.user, log=self.logger)
if AUTO_SYNC_INTERVAL > 0:
    AutoSyncJob = system_job(interval=AUTO_SYNC_INTERVAL)(AutoSyncJob)
```

`run_auto_sync`:
- Device set: `custom_field_data__cc_auto_sync=True`, lookup method `network_device`,
  `select_related` IP/platform/type/VC, `defer('config_context')`.
- One `get_client()`; if none or CC auth fails → raise (job errors).
- Per device: `sync_device(device, client, AUTO_SYNC_FIELDS)` inside its own
  `transaction.atomic()` + `tracking(sync_user)`; one device's exception is caught,
  logged, and recorded — it does not abort the run.
- Updates `cc_last_sync` only when the CC lookup succeeded.
- `job.data`:
  ```json
  {"devices": 42, "changed": 5, "unchanged": 35, "not_found": 1, "errors": 1,
   "fields": ["ip","serial",...],
   "results": [{"id": 12, "name": "ap-3f-12", "status": "changed",
                "changes": ["serial X→Y", "platform 17.9→17.12"]}, ...]}
  ```
  `results` lists only changed / not_found / error devices (keeps the row small).

### 3. Settings (`default_settings`)

```python
"auto_sync_interval": 60,       # minutes; 0 = manual only
"auto_sync_fields": ["ip", "serial", "platform", "cc_id", "cc_series", "cc_role", "power_supplies"],
"sync_user": "",                # username scheduled runs change-log as
```
`auto_sync_fields` is validated against the allowed set at load; `interfaces`, `poe`,
`stack` are rejected for auto sync (logged warning, dropped).

### 4. Custom field

Add `cc_auto_sync` (boolean, label "CC Auto Sync", group "Catalyst Center",
`ui_visible="always"`, `ui_editable="yes"`) to `fields_config` in the existing
`post_migrate` handler in `__init__.py`, where the other `cc_*` fields are created.
When that `get_or_create` reports `created=True`, backfill `cc_auto_sync=True` on devices
with a non-empty `cc_device_id` (one-time, so later opt-outs are never overwritten).
No schema migration is needed.

### 5. Auto Sync page

URL `auto-sync/`, permission `plugin_perms("dcim.view_device")`; Run now is a POST
requiring `plugin_perms("dcim.change_device")`; enqueue with `AutoSyncJob.enqueue(user=…)`
and refuse if one is already pending/running (graylog's `job_in_flight`).

```
Auto Sync                                   [Run now]
Last run: 10:00 ✓  42 devices · 5 changed · 1 not in CC · 0 errors
Next run: 11:00     Interval: 60 min     Fields: IP, serial, platform, CC fields, PSUs
Flagged devices: 42  (link → device list filtered cf_cc_auto_sync=True)
──────────────────────────────────────────────
Recent runs (last 20)
  10:00 ✓  5 changed   ▸ expand: device → changes
  09:00 ⚠  error: CC timeout
```

Device tab: a small line "Auto Sync: on · last synced <cc_last_sync>" (or "off").

### 6. Menu

```
Devices            (sync_devices; Inventory Comparison's mismatch list merged in)
Import Devices
Auto Sync          (new)
Configs            (Config Audit + Config Diff as two tabs on one page)
Neighbors
Settings           (configure permission)
```
- `comparison/` redirects to `sync-devices/`; `audit/` and `diff/` keep working and
  render as tabs of the Configs page.
- When `top_level_menu=True`, the same items are grouped (Inventory: Devices, Import,
  Auto Sync · Configs · Topology · Settings).
- All items keep `plugin_perms(...)` from 1.15.0.

## Constraints

- Dev and prod share one PostgreSQL DB; dev has no worker. Test writes only inside
  `transaction.atomic()` + raise, or against a device the user names.
- Templates are cached by Granian: restart netbox-dev after template edits.
- Lint: black, isort, flake8 (line length 120). Version bump: minor (1.16.0) in
  `pyproject.toml` and `__init__.py`; CHANGELOG entry.
- Prod deploy needs `sync_user` set in `biccapps-docker-compose/netbox/configuration/plugins.py`.

## Calls made after review (Claude's, cautious by default — user may override)

1. **IP never created or moved on a schedule.** Auto sync's `ip` only sets primary IP when
   the CC management IP already exists *and is assigned to this device*. If it would need
   creating or moving from another device, the run reports it as "needs manual sync" and
   changes nothing. Manual sync keeps today's create/move behaviour (`allow_ip_create=True`).
2. **`cc_last_sync` written only when something else changed.** No hourly save/changelog
   noise for unchanged devices. "Last checked" comes from the latest job instead (device
   tab: "Auto Sync: on · last checked <job time> · last changed <cc_last_sync>").
3. **Manual sync / import set `cc_auto_sync=True` only when it is null.** An explicit
   False (engineer opted out) is left alone.
4. **Scheduled runs match by `cc_device_id` (UUID) only** — new client method
   `get_network_device_by_id`. Flagged devices with an empty ID are reported as
   "no CC ID — run manual sync" and skipped. No hostname/substring matching in the worker.
5. **Client returns a structured `not_found: True`** alongside `error` for a 404 / empty
   lookup, so "not in CC" is not inferred from error text.
6. **PSUs only.** `power_supplies` in auto sync updates PSU InventoryItems only; module
   InventoryItems stay manual (`_sync_hardware_items` gets a `kinds` filter).

## Left to the builder

- How to merge Comparison's mismatch section into Sync Devices (layout, which columns).
- Configs tab mechanics (one view with `?tab=` vs two views sharing a template).
- VC handling: follow what manual sync does today for VC members (lookup by VC name);
  sync once per VC rather than once per member if that falls out naturally.
- Job report retention: rely on NetBox's job retention setting.
- Tests: unit tests for `sync_device` field selection and `run_auto_sync` aggregation with
  a mocked client.
