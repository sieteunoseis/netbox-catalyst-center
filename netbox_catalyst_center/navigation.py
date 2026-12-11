"""
Navigation menu items for NetBox Catalyst Center Plugin
"""

from django.conf import settings
from netbox.plugins import PluginMenu, PluginMenuItem

from .permissions import PLUGIN_CONFIGURE_PERM, plugin_perms

_menu = PluginMenu(
    label="Catalyst Center",
    groups=(
        (
            "Inventory",
            (
                PluginMenuItem(
                    link="plugins:netbox_catalyst_center:sync_devices",
                    link_text="Sync Devices",
                    permissions=list(plugin_perms("dcim.view_device")),
                ),
                PluginMenuItem(
                    link="plugins:netbox_catalyst_center:import_page",
                    link_text="Import Devices",
                    permissions=list(plugin_perms("dcim.add_device")),
                ),
                PluginMenuItem(
                    link="plugins:netbox_catalyst_center:auto_sync",
                    link_text="Auto Sync",
                    permissions=list(plugin_perms("dcim.view_device")),
                ),
                PluginMenuItem(
                    link="plugins:netbox_catalyst_center:comparison",
                    link_text="Inventory Comparison",
                    permissions=list(plugin_perms("dcim.view_device")),
                ),
            ),
        ),
        (
            "Configs",
            (
                PluginMenuItem(
                    link="plugins:netbox_catalyst_center:config_audit",
                    link_text="Config Audit",
                    permissions=list(plugin_perms("dcim.view_device")),
                ),
                PluginMenuItem(
                    link="plugins:netbox_catalyst_center:config_diff",
                    link_text="Config Diff",
                    permissions=list(plugin_perms("dcim.view_device")),
                ),
            ),
        ),
        (
            "Topology",
            (
                PluginMenuItem(
                    link="plugins:netbox_catalyst_center:neighbor_discovery",
                    link_text="Neighbor Discovery",
                    permissions=list(plugin_perms("dcim.view_device")),
                ),
            ),
        ),
        (
            "Settings",
            (
                PluginMenuItem(
                    link="plugins:netbox_catalyst_center:settings",
                    link_text="Configuration",
                    permissions=[PLUGIN_CONFIGURE_PERM],
                ),
            ),
        ),
    ),
    icon_class="mdi mdi-lan",
)


# top_level_menu=False puts this plugin's items under the shared "Plugins" menu
# (grouped by plugin name) instead of its own top-level sidebar menu.
if settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {}).get("top_level_menu", True):
    menu = _menu
else:
    menu_items = tuple(item for group in _menu.groups for item in group.items)
