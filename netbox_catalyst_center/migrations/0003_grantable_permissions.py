"""Give the CatalystCenter permission-anchor model a real (empty) table and make it public.

Until now the model was unmanaged and private (see 0002), so it could not be picked in an
ObjectPermission and its permissions were effectively superuser-only. With an empty table,
NetBox's /core/system/ object count works, so the ObjectType can be public and admins can
grant `view` / `configure` on it.
"""

from django.db import migrations, models


def set_public(value):
    def _set(apps, schema_editor):
        ContentType = apps.get_model("contenttypes", "ContentType")
        try:
            ct = ContentType.objects.get(app_label="netbox_catalyst_center", model="catalystcenter")
        except ContentType.DoesNotExist:
            return
        with schema_editor.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE core_objecttype SET public = %s WHERE contenttype_ptr_id = %s",
                [value, ct.id],
            )

    return _set


class Migration(migrations.Migration):

    dependencies = [
        ("contenttypes", "0002_remove_content_type_name"),
        ("netbox_catalyst_center", "0002_mark_stub_model_private"),
    ]

    operations = [
        # The old model was unmanaged, so this only drops it from migration state.
        migrations.DeleteModel(name="CatalystCenter"),
        migrations.CreateModel(
            name="CatalystCenter",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
            ],
            options={
                "default_permissions": (),
                "permissions": (("configure", "Can configure Catalyst Center plugin settings"),),
                "verbose_name": "Catalyst Center",
                "verbose_name_plural": "Catalyst Center",
            },
        ),
        migrations.RunPython(set_public(True), reverse_code=set_public(False)),
    ]
