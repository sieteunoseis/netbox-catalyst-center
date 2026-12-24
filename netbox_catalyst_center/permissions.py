"""Shared permission helpers for the Catalyst Center plugin."""

from django.conf import settings

# Grant via Admin > Permissions: object type "Catalyst Center", action "view".
PLUGIN_VIEW_PERM = "netbox_catalyst_center.view_catalystcenter"
PLUGIN_CONFIGURE_PERM = "netbox_catalyst_center.configure_catalystcenter"

# When True, the menu, device/endpoint tabs and every plugin view also require PLUGIN_VIEW_PERM,
# so read-only groups that hold dcim.view_device no longer see the plugin.
REQUIRE_PLUGIN_PERMISSION = bool(
    settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {}).get("require_plugin_permission", False)
)

# With require_plugin_permission on, set this False to keep the device/endpoint tabs visible
# (read-only) to users without PLUGIN_VIEW_PERM, while the menu and plugin pages stay hidden (#26).
TAB_REQUIRES_PLUGIN_PERMISSION = REQUIRE_PLUGIN_PERMISSION and bool(
    settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {}).get("tab_requires_plugin_permission", True)
)


def plugin_perms(*perms):
    """Return `perms` as a tuple, prefixed with the plugin view permission when it is required."""
    return ((PLUGIN_VIEW_PERM,) if REQUIRE_PLUGIN_PERMISSION else ()) + perms


def tab_perm(default):
    """Permission for a ViewTab (single string): the plugin view permission when tabs require it."""
    return PLUGIN_VIEW_PERM if TAB_REQUIRES_PLUGIN_PERMISSION else default


def tab_perms(*perms):
    """Like plugin_perms, for the views that load a tab's content."""
    return ((PLUGIN_VIEW_PERM,) if TAB_REQUIRES_PLUGIN_PERMISSION else ()) + perms
