# NetBox Catalyst Center Plugin

<img src="https://raw.githubusercontent.com/sieteunoseis/netbox-catalyst-center/main/docs/icon.png" alt="NetBox Catalyst Center Plugin" width="100" align="right">

A NetBox plugin that integrates Cisco Catalyst Center (formerly DNA Center) with NetBox, displaying network device details, wireless client information, compliance status, and security advisories.

![NetBox Version](https://img.shields.io/badge/NetBox-4.0+-blue)
![Python Version](https://img.shields.io/badge/Python-3.10+-green)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![CI](https://github.com/sieteunoseis/netbox-catalyst-center/actions/workflows/ci.yml/badge.svg)](https://github.com/sieteunoseis/netbox-catalyst-center/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/netbox-catalyst-center)](https://pypi.org/project/netbox-catalyst-center/)

## Features

### Network Device Integration
- **Device Details Tab**: Adds a "Catalyst Center" tab to Device detail pages
- **Reachability Status**: Shows device reachability and collection status
- **Software Information**: Displays software version, platform, and series
- **Compliance Status**: Shows PSIRT, IMAGE, CONFIG, and EOX compliance
- **Security Advisories**: Lists PSIRT advisories with links to Cisco security portal
- **Sync to NetBox**: Sync IP address, serial number, and SNMP location from Catalyst Center

### Wireless Client Support
- **Real-time IP Lookup**: Shows current IP address for wireless clients
- **Connection Status**: Displays connected/disconnected state with health score
- **AP Information**: Shows connected access point, SSID, and location
- **Signal Quality**: Displays RSSI, SNR, and data rate for wireless clients

### Device Import
- **Search Catalyst Center**: Search by hostname, IP address, or MAC address with wildcard support
- **One-Way Import**: Import devices from Catalyst Center into NetBox (one-way only)
- **Auto-detect Device Role**: Automatically maps Catalyst Center device family to NetBox roles
- **Duplicate Detection**: Shows which devices already exist in NetBox
- **Interface Sync**: Import all interfaces with type mapping, LAG membership, and IP addresses
- **POE Sync**: Sync POE mode and type (802.3af/at/bt) for switch interfaces

### Virtual Chassis Support
- **Stacked Switch Import**: Import switch stacks as NetBox Virtual Chassis
- **Member Devices**: Creates one device per stack member (hostname.1, hostname.2, etc.)
- **Interface Assignment**: Physical interfaces assigned to correct member by slot number
- **Configurable**: Enable via `enable_virtual_chassis` setting (default: disabled)

### General Features
- **Configurable Device Mappings**: Control which devices show the tab and lookup method
- **Multi-strategy Lookup**: IP address → hostname → fetch all with local filtering
- **Caching**: Caches API responses to reduce load on Catalyst Center

## Screenshots

### Device Tab - Network Device View
![Network Device Tab](https://raw.githubusercontent.com/sieteunoseis/netbox-catalyst-center/main/screenshots/netbox-catalyst-center.png)

### Device Tab - Wireless Client View
![Wireless Client Tab](https://raw.githubusercontent.com/sieteunoseis/netbox-catalyst-center/main/screenshots/netbox-catalyst-center-client.png)

### Import Devices from Catalyst Center
![Import Devices](https://raw.githubusercontent.com/sieteunoseis/netbox-catalyst-center/main/docs/netbox-catalyst-center-import.png)

### Settings Page
![Settings](https://raw.githubusercontent.com/sieteunoseis/netbox-catalyst-center/main/screenshots/netbox-catalyst-center-settings.png)

### Dashboard Widget
Catalyst Center health widget showing device reachability and compliance summary.

![Dashboard Widget](https://raw.githubusercontent.com/sieteunoseis/netbox-catalyst-center/main/screenshots/netbox-catalyst-center-widget.png)

## Requirements

- NetBox 4.0 or higher (tested on NetBox 4.x only)
- Cisco Catalyst Center (DNA Center) 2.x or higher
- Python 3.10+

> **Note:** This plugin is developed and tested exclusively on NetBox 4.x. It is not compatible with NetBox 3.x due to API and model changes.

## Installation

### From PyPI (recommended)

```bash
pip install netbox-catalyst-center
```

### From Source

```bash
git clone https://github.com/sieteunoseis/netbox-catalyst-center.git
cd netbox-catalyst-center
pip install -e .
```

### Docker Installation

Add to your NetBox Docker requirements file:

```bash
# requirements-extra.txt
netbox-catalyst-center
```

Or for development:

```bash
# In docker-compose.override.yml, mount the plugin:
volumes:
  - /path/to/netbox-catalyst-center:/opt/netbox/netbox/netbox_catalyst_center
```

## Configuration

Add the plugin to your NetBox configuration:

```python
# configuration.py or plugins.py

PLUGINS = [
    'netbox_catalyst_center',
]

PLUGINS_CONFIG = {
    'netbox_catalyst_center': {
        # Required: Catalyst Center URL
        'catalyst_center_url': 'https://dnac.example.com',

        # Required: API credentials
        'catalyst_center_username': 'api-user',
        'catalyst_center_password': 'your-password',

        # Optional settings
        'timeout': 30,           # API timeout in seconds (default: 30)
        'cache_timeout': 60,     # Cache duration in seconds (default: 60)
        'verify_ssl': False,     # Verify SSL certificates (default: False)

        # Virtual Chassis: Import stacked switches as virtual chassis (default: False)
        # When enabled, stacks create one device per member with interfaces assigned by slot
        'enable_virtual_chassis': False,

        # Device mappings (REQUIRED) - Controls which devices show the Catalyst Center tab
        # Each mapping specifies:
        #   - manufacturer: Regex pattern to match device manufacturer (slug or name)
        #   - device_type: Optional regex pattern to match device type (slug or model)
        #   - lookup: How to find the device in Catalyst Center:
        #       "network_device" - Uses IP → hostname → fetch all (for switches, routers, APs)
        #       "client" - Uses MAC address via Client API (for wireless clients)
        'device_mappings': [
            # All Cisco devices - lookup as network devices
            {'manufacturer': 'cisco', 'lookup': 'network_device'},

            # Vocera badges - lookup by MAC address as wireless clients
            {'manufacturer': 'vocera', 'lookup': 'client'},

            # Example: Specific device type only
            # {'manufacturer': 'cisco', 'device_type': 'catalyst-9300', 'lookup': 'network_device'},
        ],
    }
}
```

### Display Options

Optional `PLUGINS_CONFIG["netbox_catalyst_center"]` keys that control where the plugin appears in the UI:

| Setting | Default | Description |
|---------|---------|-------------|
| `tab_weight` | `9001` | Position of this plugin's tab on object pages (lower = further left). Tabs with equal weight fall back to registration order. |
| `require_plugin_permission` | `False` | `True` = the menu, tabs and all plugin views also require `netbox_catalyst_center.view_catalystcenter` (see [Permissions](#permissions)). |
| `tab_requires_plugin_permission` | `True` | With `require_plugin_permission` on, `False` keeps the device/endpoint tabs visible (read-only) without that permission; the menu and pages stay hidden. |
| `top_level_menu` | `True` | `True` = own top-level sidebar menu. `False` = items listed under the shared **Plugins** menu, to shorten the sidebar. |
| `discovery_preferred_mgmt_ip` | `"None"` | Management IP Catalyst Center keeps for devices added with **Add to Inventory**: `"None"` = the discovered IP (same as a manual UI discovery), `"UseLoopBack"` = the device's loopback. |
| `software_type_by_family` | `{"Unified AP": "IOS-XE"}` | Parent Platform for devices Catalyst Center reports without a `softwareType` (APs), keyed by CC family. The version becomes the child, e.g. `IOS-XE/17.12.7.13`. Use `{"Unified AP": "AP-COS"}` to keep AP versions apart from the controller's. |
| `discovery_include_netconf` | `False` | Also send the global NETCONF credential with **Add to Inventory** discoveries. |

> **Note:** The `device_mappings` configuration is required. Without it, the Catalyst Center tab will not appear on any devices.

### Auto Sync

A background job keeps devices that came from Catalyst Center up to date, one way (Catalyst Center → NetBox).

- **Which devices:** those with the **CC Auto Sync** custom field ticked. Importing a device or running a manual sync turns it on; set it to **No** to opt a device out (manual sync leaves an explicit opt-out alone). Devices that already had a CC device ID are opted in when the field is first created.
- **Matching:** by CC device ID (`cc_device_id`) only. Flagged devices without one are listed as "no CC ID — run manual sync". Stack members share their stack's ID: the stack is synced once on the VC master, and each member gets its own serial. Two unrelated devices with the same ID are reported as duplicates.
- **What it writes:** the fields in `auto_sync_fields`, only when Catalyst Center's value differs. Interfaces, PoE, stack, location and device type are never auto-synced.
- **IPs:** the job never creates an IP or moves one from another device; those cases show as "needs manual sync".
- **Not in Catalyst Center:** reported, never deleted.
- **Where it runs:** the NetBox worker (`manage.py rqworker`). Changes are change-logged as `sync_user` (or the user who clicked **Run now**).
- **Page:** *Catalyst Center > Auto Sync* shows schedule, last run, a **Synced devices** table (last result per device, filter by Changed / Problems, opted-out devices), recent runs with per-device changes, and **Run now**. The device tab shows the device's Auto Sync status.

| Setting | Default | Description |
|---------|---------|-------------|
| `auto_sync_interval` | `60` | Minutes between runs. `0` = manual **Run now** only. |
| `auto_sync_fields` | `["ip", "serial", "platform", "cc_id", "cc_series", "cc_role", "power_supplies"]` | Fields the job may overwrite. Manual-only fields are ignored with a warning. |
| `sync_user` | `""` | Username scheduled runs are change-logged as. **Required**: without it scheduled runs fail with an error instead of writing un-logged changes (Run now uses the clicking user). |

### Permissions

Every page and action checks NetBox permissions:

| Area | Required permission |
|------|---------------------|
| Device tab, Devices (Sync + Overview), Auto Sync page, Configs (Audit + Diff), Neighbors, PnP CSV export | `dcim.view_device` |
| Auto Sync **Run now** | `dcim.change_device` |
| Import Devices page and import | `dcim.add_device` |
| Sync from Catalyst Center, Add to PnP, Add to Inventory | `dcim.change_device` |
| Assign primary IP | `dcim.change_device` + `ipam.add_ipaddress` |
| Create cables (Neighbors) | `dcim.add_cable` |
| Endpoint tab / endpoint sync (netbox-endpoints) | `netbox_endpoints.view_endpoint` / `change_endpoint` |
| Settings page | `netbox_catalyst_center.configure_catalystcenter` |
| Test connection | `configure_catalystcenter` or `dcim.add_device` |

To hide the plugin from groups that need `dcim.view_device` for normal NetBox use, set `require_plugin_permission`:

```python
PLUGINS_CONFIG = {
    "netbox_catalyst_center": {
        "require_plugin_permission": True,
    }
}
```

Then the menu, tabs and every plugin view also require `netbox_catalyst_center.view_catalystcenter`. Grant it in **Admin > Authentication > Permissions**: object type **Catalyst Center**, action **View**. On the same object type, the **configure** action grants the Settings page to non-superusers.

To hide the menu from read-only groups but keep the device tab for them, also set `"tab_requires_plugin_permission": False`. The tab then needs only `dcim.view_device` (or `netbox_endpoints.view_endpoint`). The tab shows only the controls a user can use: without `dcim.change_device` the sync fields are read-only and the Select All, Sync Selected, Add to PnP and Add to Inventory buttons are hidden, and the Auto Sync page and Discover Neighbors links show only to users who can open those pages.

### Catalyst Center API User

Create an API user in Catalyst Center with these permissions:
- **Network Services** > **Read** - For client lookups
- **System** > **Read** - For device inventory

## Usage

Once installed and configured:

1. Navigate to any Device in NetBox
2. Click the **Catalyst Center** tab
3. View real-time client details from Catalyst Center

### Device Name as MAC Address

The plugin uses the **device name** as the MAC address for lookups. This works well for:
- Vocera badges (serial number = MAC address)
- Other wireless devices where name matches MAC

For devices where the name doesn't match the MAC, consider:
- Using a custom field for MAC address
- Naming devices with their MAC address

### What's Displayed

| Field | Description |
|-------|-------------|
| Connection Status | Connected/Disconnected with health score |
| IP Address | Current IPv4 address |
| MAC Address | Client MAC address |
| SSID | Connected wireless network |
| VLAN | Assigned VLAN ID |
| Connected AP | Access point name and interface |
| Location | Physical location from Catalyst Center |
| Signal Quality | RSSI, SNR, and data rate |

## Troubleshooting

### Client not found

- Verify the device name in NetBox matches the client MAC address in Catalyst Center
- Check that the client has connected to the network recently
- MAC format should be `xxxxxxxxxxxx` (no colons) or `xx:xx:xx:xx:xx:xx`

### Connection errors

- Verify `catalyst_center_url` is accessible from NetBox container
- Check that the API credentials are correct
- For self-signed certificates, set `verify_ssl: False`

### Authentication errors

- Verify the API user has required permissions
- Check that the password hasn't expired

## Development

### Setup

```bash
git clone https://github.com/sieteunoseis/netbox-catalyst-center.git
cd netbox-catalyst-center
pip install -e ".[dev]"
```

### Code Style

```bash
black netbox_catalyst_center/
flake8 netbox_catalyst_center/
```

## Documentation

Full documentation is available in the [GitHub Wiki](https://github.com/sieteunoseis/netbox-catalyst-center/wiki).

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history and breaking changes.

## License

Apache License 2.0 - See [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Submit a pull request

## Support

If you find this plugin helpful, consider supporting development:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-yellow?style=flat&logo=buy-me-a-coffee)](https://buymeacoffee.com/automatebldrs)

## Related Projects

- [netbox-graylog](https://github.com/sieteunoseis/netbox-graylog) - Display Graylog logs in NetBox
