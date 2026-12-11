"""Background job: Catalyst Center auto sync (interval in minutes; 0 = manual "Run now" only)."""

from django.conf import settings
from netbox.jobs import JobRunner, system_job

from .sync import auto_sync_fields, run_auto_sync

_CONFIG = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
AUTO_SYNC_INTERVAL = int(_CONFIG.get("auto_sync_interval", 60) or 0)
AUTO_SYNC_FIELDS = auto_sync_fields()


class AutoSyncJob(JobRunner):
    class Meta:
        name = "Catalyst Center auto sync"

    def run(self, *args, **kwargs):
        self.job.data = run_auto_sync(user=self.job.user, log=self.logger)


if AUTO_SYNC_INTERVAL > 0:
    AutoSyncJob = system_job(interval=AUTO_SYNC_INTERVAL)(AutoSyncJob)
