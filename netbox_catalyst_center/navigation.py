"""
Navigation menu items for NetBox Catalyst Center Plugin
"""

from django.conf import settings
from netbox.plugins import PluginMenu, PluginMenuItem

from .permissions import PLUGIN_CONFIGURE_PERM, plugin_perms


def _item(url_name, text, *perms):
    return PluginMenuItem(link=f"plugins:netbox_catalyst_center:{url_name}", link_text=text, permissions=list(perms))


# Ordered by workflow: find/compare devices, import, keep synced, then configs and topology.
_menu = PluginMenu(
    label="Catalyst Center",
    groups=(
        (
            "Inventory",
            (
                _item("sync_devices", "Devices", *plugin_perms("dcim.view_device")),
                _item("import_page", "Import Devices", *plugin_perms("dcim.add_device")),
                _item("auto_sync", "Auto Sync", *plugin_perms("dcim.view_device")),
            ),
        ),
        ("Configs", (_item("config_audit", "Configs", *plugin_perms("dcim.view_device")),)),
        ("Topology", (_item("neighbor_discovery", "Neighbors", *plugin_perms("dcim.view_device")),)),
        ("Settings", (_item("settings", "Settings", PLUGIN_CONFIGURE_PERM),)),
    ),
    icon_class="mdi mdi-lan",
)


# top_level_menu=False puts this plugin's items under the shared "Plugins" menu
# (grouped by plugin name) instead of its own top-level sidebar menu.
if settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {}).get("top_level_menu", True):
    menu = _menu
else:
    menu_items = tuple(item for group in _menu.groups for item in group.items)
