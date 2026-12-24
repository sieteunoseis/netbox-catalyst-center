# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.17.0] - 2026-12-24

### Added
- `tab_requires_plugin_permission` setting (default `True`) (#26). With `require_plugin_permission` on, set it to `False` to keep the device and endpoint Catalyst Center tabs visible to users without `netbox_catalyst_center.view_catalystcenter`, while the menu and plugin pages stay hidden

### Changed
- The device and endpoint tabs hide controls the user has no permission for (#26). Without `dcim.change_device`, the sync checkboxes are read-only and Select All, Sync Selected, Add to PnP and Add to Inventory are hidden; Lookup DNS & Assign IP also needs `ipam.add_ipaddress`. The Auto Sync page and Discover Neighbors links show only to users who can open those pages. The endpoints already returned 403; this only stops showing buttons that would fail

### Fixed
- Auto-created Platforms, Device Types and Manufacturers now get valid slugs (letters, digits, `_`, `-`), so they can be edited in NetBox (#30). Before, a version like `17.9.4a` gave the slug `ios-xe-17.9.4a`, which NetBox's edit form rejects. Platforms with an old dotted slug are found on the next import or sync and their slug is fixed in place (`ios-xe-17-9-4a`)

## [1.16.1] - 2026-12-16

### Fixed
- Access points now get a NetBox Platform on import and sync (#27). Catalyst Center returns no `softwareType` for APs, only `softwareVersion`, so the platform was skipped. A new `software_type_by_family` setting (default `{"Unified AP": "IOS-XE"}`) supplies the parent platform by device family; set it to `"AP-COS"` to keep AP versions apart from the controller's

## [1.16.0] - 2026-12-11

### Added
- **Auto Sync**: a background job (hourly by default, `auto_sync_interval`) updates devices flagged **CC Auto Sync** from Catalyst Center, one way. It matches by CC device ID, writes only `auto_sync_fields` (default: IP, serial, platform, CC custom fields, power supplies), and never creates or moves IPs. Changes are change-logged as `sync_user`, which is required for scheduled runs. Stacks are synced once on the VC master, with per-member serials
- **Auto Sync page** with schedule, last run, a **Synced devices** table (each flagged device's last result, last change and CC link; filter by changed/problems; opted-out list), recent runs with per-device changes, and **Run now**; Auto Sync status line on the device tab
- **CC Auto Sync** custom field. Import and manual sync turn it on (an explicit opt-out is kept); devices with a CC device ID are opted in when the field is created
- Catalyst Center client: `get_network_device_by_id`, and a `not_found` flag on "not found" results

### Changed
- Menu reorganized: **Devices** (Sync + Overview tabs; Overview is the former Inventory Comparison), **Import Devices**, **Auto Sync**, **Configs** (Audit + Diff tabs), **Neighbors**, **Settings**
- Device sync code moved from the view into `sync.py` (`sync_device`), shared by manual sync and the job
- Manual sync finds the management IP at any prefix length (e.g. an existing `/24` record), preferring the device's current primary IP, instead of only an exact `/32`
- An unknown hostname now reports "Device not found in Catalyst Center inventory" (with similar names) instead of "No result from Catalyst Center API"

## [1.15.0] - 2026-12-11

### Security
- Ten views had no login or permission check, so any user could reach them, including read-only users holding only `dcim.view_device`. Import, sync, Add to PnP/Inventory and Test Connection now need `dcim.add_device` / `dcim.change_device` (Test Connection: `configure_catalystcenter` or `dcim.add_device`). Search, Inventory Comparison and PnP CSV export need `dcim.view_device`. Endpoint sync needs `netbox_endpoints.change_endpoint` (#26)

### Added
- `require_plugin_permission` setting (default `False`): when `True`, the menu, tabs and all plugin views also require `netbox_catalyst_center.view_catalystcenter`, so read-only groups no longer see the plugin (#26)
- The **Catalyst Center** object type can now be selected in Admin > Permissions (actions **View** and **configure**). Before, `configure_catalystcenter` could only be held by superusers

### Changed
- Migration `0003` gives the permission-anchor model an empty table and makes its object type public. Run `manage.py migrate`

## [1.14.2] - 2026-12-10

### Fixed
- SFPs in short-form ports (`TwentyFiveGigE1/0/6`, `HundredGigE…`, e.g. C9500-24Y4C) are now imported as Inventory Items; the transceiver filter only matched `Ethernet`/`Gigabit`, and lookups now also match NetBox's normalized interface names (#25)

## [1.14.1] - 2026-12-03

### Fixed
- "Add to Inventory" discoveries now match a manual Catalyst Center discovery: no preferred-loopback management IP and no NETCONF credential. The old `UseLoopBack` default made CLI validation fail on devices such as a VG400 that answered ping/SNMP on their primary IP

### Added
- `discovery_preferred_mgmt_ip` (default `"None"`, or `"UseLoopBack"`) and `discovery_include_netconf` (default `False`) settings for "Add to Inventory" discoveries

## [1.14.0] - 2026-12-03

### Added
- "Add to Inventory" now returns the Catalyst Center discovery ID and shows a "View discovery" link (`/navRef/discoveryDetails?discoveryID=…`) on Sync Devices and the device tab; the device tab no longer auto-reloads when the link is shown

### Fixed
- Add to PnP / Inventory errors now show Catalyst Center's actual message (e.g. `NCOB01359: MDF ID corresponding to device PID not found`) instead of a bare "400 Bad Request"

## [1.13.0] - 2026-12-03

### Added
- Sync Devices: select Catalyst Center devices missing from NetBox and import them (site, optional location, role, sync interfaces; max 25 per import) without leaving the page; each row shows Imported/Skipped/Error
- Sync Devices: per-row "Inventory" (discover by primary IP) and "PnP" (by serial + device type) buttons to add NetBox devices missing from Catalyst Center
- `CatalystCenterClient.format_device_summary()` so search and Sync Devices build the same import payload

### Changed
- "Device Diff" renamed to "Sync Devices" (`/plugins/catalyst-center/sync-devices/`); the old `device-diff/` URL redirects
- Sync Devices: the Catalyst Center family filter now only narrows the "missing from NetBox" list; NetBox devices are always matched against the full Catalyst Center inventory
- Menu reorganized: Inventory (Sync Devices, Import Devices, Inventory Comparison), Configs (Config Audit, Config Diff), Topology (Neighbor Discovery), Settings
- Sync Devices preselects the "Routers" and "Switches and Hubs" families on first visit (clear them to include APs, voice, etc.)
- Action buttons only show for users with `dcim.add_device` (import) or `dcim.change_device` (add to Catalyst Center)

## [1.12.0] - 2026-12-02

### Added
- "Device Diff" page (Catalyst Center → Devices menu): device-level diff of NetBox vs Catalyst Center inventory in either or both directions, filterable by NetBox status/roles and Catalyst Center device family; matches by short hostname, then management IP vs primary IP, then any serial (stack serials included). Only NetBox devices from a Cisco manufacturer are compared. Ported from the `f/DNAC/dnac_netbox_device_diff` Windmill script

## [1.11.0] - 2026-11-23

### Added
- Network/uplink modules (e.g. `C9300-NM-8X`) are synced as InventoryItems with part ID and serial, placed on the matching stack member; runs with "Sync Interfaces" or the renamed "Sync Power Supplies & Modules" option (#22)
- Virtual Chassis import now sets `vc_priority` from the real StackWise switch priority (`/network-device/{id}/stack`) and makes the ACTIVE switch the chassis master; falls back to 255/128 if the call fails (#23)
- "Sync Stack Priorities" sync option to update priorities and master on already-imported Virtual Chassis (#23)

### Fixed
- Trailing spaces in Catalyst Center `productId` values are stripped (PSU part IDs were stored padded)
- PSU/module InventoryItems default to manufacturer Cisco when Catalyst Center leaves it blank

## [1.10.0] - 2026-11-17

### Added
- `tab_weight` setting (default `9001`) to control where this plugin's tab sits on object pages, so tab order can be set in config instead of code
- `top_level_menu` setting (default `True`); set `False` to list this plugin's menu items under the shared "Plugins" menu instead of its own top-level sidebar menu

### Changed
- Plugin display name shortened to "Catalyst Center" (was "NetBox Catalyst Center") so it matches the sidebar menu label

## [1.9.0] - 2026-05-05

### Added

- New **Sync Power Supplies** checkbox in the device tab's "Sync from Catalyst Center" panel. Pick it to sync PSUs without running a full interface sync. (PSU sync still runs as a side-effect of "Sync Interfaces" since both share the same equipment endpoint.)

### Fixed

- `_sync_power_supplies()` now skips empty PSU slots — entries reported by Catalyst Center for unpopulated bays (no `productId` and no `serial`) no longer create blank `InventoryItem` rows.

## [1.8.0] - 2026-05-05

### Added

- Sync **power supply** details from Catalyst Center to NetBox during interface sync. The plugin already calls CC's `/network-device/{id}/equipment` endpoint to fetch transceiver data; we now also extract entries whose `vendorEquipmentType` or name identifies them as power supplies and write each as a device-level `InventoryItem` (name from CC, plus `part_id`, `serial`, `manufacturer`, `description`, `discovered=True`). The sync is idempotent — re-running on an unchanged device updates nothing. For virtual-chassis devices, a PSU named `"Switch N - Power Supply X"` is assigned to the matching member device; otherwise the master receives it. Resolves [#3](https://github.com/sieteunoseis/netbox-catalyst-center/issues/3).

## [1.7.0] - 2026-05-05

### Added

- Optional **Location** dropdown on the device import page. Cascades from the selected Site (client-side filter) and is passed through to both single-device and virtual-chassis imports. Resolves [#20](https://github.com/sieteunoseis/netbox-catalyst-center/issues/20).

### Changed

- Device-type lookup during import now matches the [netbox-community devicetype-library](https://github.com/netbox-community/devicetype-library) convention. Catalyst Center returns the part number as `platformId` (e.g. `C9300-48P`); the plugin now resolves it as: (1) `part_number__iexact`, (2) `model__iexact`, (3) create new. Previously only `model` was matched, so library device types with their console-port, power-port, and module-bay templates were bypassed and a duplicate empty device type was created. Resolves [#18](https://github.com/sieteunoseis/netbox-catalyst-center/issues/18).
- The manual "Management" interface added during import now reuses an existing template-instantiated interface of the same name (NetBox auto-instantiates device-type component templates on `Device.save()`) instead of erroring on a unique-key collision.

### Fixed

- The "_N_ devices found" badge on the import page is now readable — switched all import-page badges to Bootstrap 5.3's `text-bg-*` auto-contrast classes (the dynamic JS-applied `bg-primary` had no explicit `text-white`, rendering invisible against the blue background).

## [1.6.2] - 2026-05-05

### Fixed

- Fix `ProgrammingError: relation "netbox_catalyst_center_catalystcenter" does not exist` on NetBox 4.5+ when navigating to `/core/system/`. The unmanaged permission-anchor model is now flagged with `_netbox_private = True`, and a data migration sets `ObjectType.public = False` so NetBox's object-count loop excludes it. Resolves [#19](https://github.com/sieteunoseis/netbox-catalyst-center/issues/19).

## [1.6.0] - 2026-03-09

### Added

- **CDP/LLDP Neighbor Discovery** (Closes #15)
  - New page under **Catalyst Center > Configs > Neighbor Discovery**
  - Runs `show cdp neighbors detail` and/or `show lldp neighbors detail` via Command Runner API
  - Parses output and cross-references with NetBox devices and interfaces
  - Displays table with local interface, neighbor device, remote interface, platform, and cable status
  - Color-coded status badges: Connected (green), No Cable (yellow), Mismatch (red), Unknown (gray)
  - Links to NetBox device and interface pages when matches are found
  - **Bulk cable creation**: select discovered connections and create cables directly in NetBox
  - Protocol selection: CDP, LLDP, or both
  - Uses same Command Runner async pattern as Config Diff and Config Audit

- **Generic CLI Command Runner** (`run_cli_command` client method)
  - Reusable method for executing arbitrary CLI commands via Catalyst Center Command Runner API
  - Supports caching to reduce API calls for repeated commands

## [1.5.1] - 2026-02-26

### Added

- **VC Template Interface Matching** (Closes #13)
  - Prevents duplicate interfaces on Virtual Chassis members when device types have interface templates
  - Device type templates use fixed numbering (e.g., `GigabitEthernet1/0/1`) but Catalyst Center returns member-specific names (e.g., `GigabitEthernet2/0/1` for member 2) — the sync now matches these correctly
  - New `vc_rename_template_interfaces` setting (default: `True`): when True, renames template interfaces to match CC naming; when False, keeps template names but still updates properties from CC
  - New `create_interface_templates` setting (default: `False`): auto-creates InterfaceTemplates on newly created device types from synced CC interface data

- **Configurable Interface Name Mapping** (`interface_name_map` setting)
  - User-defined prefix-to-full-name mappings for interface name normalization
  - Checked before built-in mappings, allowing overrides for custom abbreviations or typos in templates
  - Example: `{"GE": "GigabitEthernet", "fc": "FibreChannel", "GigibitEthernet": "GigabitEthernet"}`

- **Expanded Built-in Interface Name Normalization**
  - Added: `HundredGigE` → `HundredGigabitEthernet`, `TwentyFiveGigE` → `TwentyFiveGigabitEthernet`, `FortyGigE` → `FortyGigabitEthernet`
  - Added: `Hu` → `HundredGigabitEthernet`, `Twe` → `TwentyFiveGigabitEthernet`, `Fo` → `FortyGigabitEthernet`, `Tw` → `TwoGigabitEthernet`
  - Added: `GE` → `GigabitEthernet`, `e` → `Ethernet`

### Changed

- **Optimized VC Interface Sync** — interface lookups are now built once per device instead of per-interface, reducing database queries during virtual chassis imports
- `Tw` prefix now maps to `TwoGigabitEthernet` (was `TwentyFiveGigE`); use `Twe` for TwentyFiveGigabitEthernet

## [1.3.5] - 2026-01-30

### Added

- **Transceiver/SFP Sync as Inventory Items** (Closes #11)
  - Syncs transceiver data from Catalyst Center `equipment` API as NetBox Inventory Items
  - Stores: product ID (e.g., `SFP-10G-LR`), serial number, manufacturer
  - Links each transceiver to its interface via `component` field
  - Normalizes manufacturer names (e.g., `CISCO-AVAGO` → `Cisco`)
  - Works with both standalone devices and Virtual Chassis members
  - Uses Inventory Items approach per [NetBoxLabs best practices](https://netboxlabs.com/blog/sfp-modeling-modules-over-inventory-items/) for sync-from-external-source workflows

- **Subinterface Parent Relationships**
  - Automatically sets `parent` field on subinterfaces (e.g., `TenGigabitEthernet1/1/8.2012` → `TenGigabitEthernet1/1/8`)
  - Works during interface sync for both standalone and Virtual Chassis devices

- **TwoGigabitEthernet Interface Support** (Closes #10)
  - Added mapping for `TwoGigabitEthernet` interfaces to `2.5gbase-t` NetBox type

### Fixed

- **Interface Speed Mapping** - Catalyst Center API returns speed in kbps (not bps); removed incorrect `/1000` division
- **Subinterface VC Member Assignment** - Physical subinterfaces (e.g., `TenGigabitEthernet2/1/8.3012`) now correctly assigned to member 2 based on base interface slot number
- **Virtual Chassis Device Type Sync** (Closes #9) - Member devices now correctly sync device type from Catalyst Center platform ID

## [1.3.1] - 2026-01-26

### Fixed

- **PyPI Release**: Re-release of v1.3.0 due to PyPI version conflict (incomplete upload before PR merge)

## [1.3.0] - 2026-01-26

### Added

- **Virtual Chassis Import for Stacked Switches** (PR #5)
  - Import stacked switches as NetBox Virtual Chassis with separate member devices
  - Creates one device per stack member (hostname.1, hostname.2, etc.)
  - Assigns physical interfaces to correct member based on slot number (e.g., 2/0/1 → member 2)
  - Assigns logical interfaces (VLANs, Loopbacks, Port-channels) to master device
  - Shows "Stack (N)" badge in search results for stacked devices
  - Virtual Chassis link displayed in import results
  - Configurable via `enable_virtual_chassis` setting (default: disabled)
- **Interface Sync from Catalyst Center** (GitHub Issue #1)
  - Sync network interfaces from Catalyst Center to NetBox
  - Creates new interfaces if they don't exist, updates existing ones
  - Syncs interface attributes: description, MAC address, MTU, speed, duplex, enabled status, **mode (access/tagged)**
  - Creates IP addresses for interfaces with IPs configured
  - Maps Catalyst Center interface types to NetBox types (1000base-t, 10gbase-x-sfpp, lag, virtual)
  - Sets LAG membership for interfaces that belong to port-channels
  - **Import page now includes "Sync Interfaces" option** to import all interfaces during device import
  - **Journal logging**: Creates device journal entry with CC interface data (JSON) after sync
- **POE Data Capture**
  - Interface API now captures POE fields from Catalyst Center (poe_enabled, poe_status, power values)
- **POE Sync Feature** (GitHub Issue #1)
  - New "Sync POE Data" option on device Catalyst Center tab
  - Fetches POE details from separate CC API endpoint (`/network-device/{id}/interface/poe-detail`)
  - Updates NetBox interface `poe_mode` (PSE for switch ports) and `poe_type` (802.3af/at/bt)
  - Maps IEEE class to NetBox POE types: class0-3→802.3af, class4→802.3at, class5-8→802.3bt
  - **Fallback to max_port_power**: For ports without connected devices, derives poe_type from port's maximum power capability
  - Creates journal entry with POE data after sync
  - **POE sync during import**: Automatically syncs POE data after interfaces are created during device import
  - **Import results show POE count**: Displays blue POE badge alongside interface count

### Changed

- Import now populates Platform (software type/version hierarchy)
- Import now populates custom fields (cc_device_id, cc_series, cc_role, cc_last_sync)
- Import now uses "other" interface type instead of "virtual" for Management interface
- Search results now include software_type field
- Sync UI now shows current NetBox value vs new CC value with visual comparison
- Sync UI highlights already-synced fields with green background and checkmark
- Sync checkboxes auto-unchecked when values already match
- **Virtual Chassis members use chassis name for Catalyst Center lookups** (hostname without member suffix)
- Serial number sync now shows member-specific serial for Virtual Chassis members

### Fixed

- Interface type mapping now correctly identifies subinterfaces (e.g., TenGigabitEthernet1/1/8.2012) as "virtual"
- Fixed bug where GigabitEthernet interfaces were incorrectly classified as 10GE due to "te" substring match
- Interface type detection now uses proper prefix matching instead of substring matching
- **Fixed interface type mapping priority**: Name-based detection now runs BEFORE speed-based detection
  - Prevents FortyGigabitEthernet/TenGigabitEthernet ports from being classified as 10base-t when CC reports low negotiated speed (e.g., disconnected ports)
  - Interface names are now definitive: FortyGigabitEthernet → 40gbase-x-qsfpp, TenGigabitEthernet → 10gbase-x-sfpp, etc.
- **Bluetooth interfaces now mapped to IEEE 802.15.1** instead of "Other" (Fixes #6)
- **Fixed Virtual Chassis member_count** not updating correctly during import
- **Fixed interface assignment for VC members**: Interfaces, serials, and POE data now correctly filter by member position
- Expanded logical interface prefix detection (stackport, stacksub, cpu, etc.)

## [1.2.3] - 2025-01-23

### Fixed

- Code formatting fixes for CI compliance

## [1.2.2] - 2025-01-23

### Changed

- Optimized database queries with `select_related()` and `prefetch_related()` for better performance

## [1.2.0] - 2025-01-22

### Added

- **Extended Sync Functionality**
  - Sync Device Type from Catalyst Center platform ID (e.g., C9300-48P)
  - Sync Platform with hierarchy: software type (IOS-XE) as parent, version (17.9.4a) as child
  - Sync custom fields for Catalyst Center data:
    - `cc_device_id` - Catalyst Center UUID for linking to CC UI
    - `cc_series` - Device series (e.g., "Cisco Catalyst 9300 Series")
    - `cc_role` - Network role (ACCESS, DISTRIBUTION, CORE, BORDER ROUTER)
    - `cc_last_sync` - Timestamp of last sync from Catalyst Center
  - "Select All" button for sync options

- **Auto-Create Custom Fields**
  - Custom fields are automatically created when the plugin loads
  - Fields grouped under "Catalyst Center" in the device edit form
  - `ui_visible: if-set` - fields only show when populated

### Changed

- Improved sync UI with three columns: Basic Fields, Device Type & Platform, Custom Fields
- Device Type sync creates `Cisco/{platform_id}` for specific hardware tracking

## [1.1.0] - 2025-01-21

### Added

- **Device Import Feature**
  - Search Catalyst Center inventory by hostname, IP address, or MAC address
  - Wildcard support for searches (e.g., `switch*`, `192.168.*`)
  - Import devices from Catalyst Center into NetBox (one-way import)
  - Auto-detect device role from Catalyst Center device family
  - Duplicate detection shows devices already in NetBox
  - Maximum 25 devices per import batch

- **Import Page UI**
  - Dedicated import page under Catalyst Center menu
  - Search results with platform, serial number, and role information
  - Select/deselect devices for import
  - Choose default site and optionally override device role

### Changed

- Improved device role mapping using Catalyst Center device family (Wireless Controller, Switches and Hubs, Routers, etc.)
- Platform deduplication for devices with repeated platform IDs
- Updated navigation menu with Import Devices link

### Fixed

- Fixed incorrect device matching when hostname contains similar prefix to another device
- Fixed search returning no results for exact hostname/IP matches (DNAC API pagination)

## [1.0.1] - 2025-01-21

### Fixed
- Fixed version alignment between pyproject.toml and git tags
- Updated changelog with proper version history

## [1.0.0] - 2025-01-21

### Added

- **Network Device Integration**
  - Device Details Tab on Device detail pages showing Catalyst Center data
  - Reachability status display (Reachable, Ping Reachable, Unreachable)
  - Software version, platform, and series information
  - Compliance status for PSIRT, IMAGE, CONFIG, and EOX checks
  - Security advisories (PSIRT) with links to Cisco security portal
  - Sync functionality to update NetBox with IP address, serial number, and SNMP location

- **Wireless Client Support**
  - Real-time IP address lookup for wireless clients
  - Connection status with health score
  - Access point information including SSID and location
  - Signal quality metrics (RSSI, SNR, data rate)

- **Configuration**
  - Configurable device mappings to control which devices show the tab
  - Multi-strategy lookup: IP address, hostname, or fetch all with local filtering
  - API response caching to reduce load on Catalyst Center
  - SSL verification toggle for self-signed certificates

- **Settings Page**
  - View current configuration
  - Test connection button
  - Device mappings display

### Technical

- Built for NetBox 4.0+ (not compatible with NetBox 3.x)
- Python 3.10+ required
- Apache 2.0 license

[Unreleased]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.3.5...HEAD
[1.3.5]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.3.1...v1.3.5
[1.3.1]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.2.3...v1.3.0
[1.2.3]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.2.1...v1.2.2
[1.2.0]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/sieteunoseis/netbox-catalyst-center/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/sieteunoseis/netbox-catalyst-center/releases/tag/v1.0.0
