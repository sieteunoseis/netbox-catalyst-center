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


def plugin_perms(*perms):
    """Return `perms` as a tuple, prefixed with the plugin view permission when it is required."""
    return ((PLUGIN_VIEW_PERM,) if REQUIRE_PLUGIN_PERMISSION else ()) + perms


def tab_perm(default):
    """Permission for a ViewTab (single string): the plugin view permission when required."""
    return PLUGIN_VIEW_PERM if REQUIRE_PLUGIN_PERMISSION else default
