from django.db import models


class CatalystCenter(models.Model):
    """
    Permission anchor for the Catalyst Center plugin. Holds no rows.

    Public so it can be selected in an ObjectPermission (Admin > Permissions), which makes
    the plugin's permissions grantable to non-superusers:
      - view       -> netbox_catalyst_center.view_catalystcenter (menu, device tab, read views
                      when PLUGINS_CONFIG `require_plugin_permission` is True)
      - configure  -> netbox_catalyst_center.configure_catalystcenter (Settings page)
    """

    class Meta:
        # NetBox registers each codename as an ObjectPermission action and checks
        # "<app>.<action>_<model>", so "configure" -> netbox_catalyst_center.configure_catalystcenter
        default_permissions = ()
        permissions = (("configure", "Can configure Catalyst Center plugin settings"),)
        verbose_name = "Catalyst Center"
        verbose_name_plural = "Catalyst Center"
