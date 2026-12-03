from django.conf import settings
from django.db import models


class ScanProfile(models.Model):
    """A named choice of discovery and check families. ``system_key`` marks the profiles Penty seeds (one per key)."""
    DISCOVERY_CHOICES = [(m, m) for m in ('none', 'passive', 'standard', 'deep')]

    name = models.CharField(max_length=120, unique=True)
    description = models.TextField(blank=True, default='')
    system_key = models.CharField(max_length=40, null=True, blank=True, unique=True)
    discovery = models.CharField(max_length=8, choices=DISCOVERY_CHOICES, default='standard')
    checks = models.JSONField(default=list, blank=True)
    # Penty asked for this run: scanners do not skip a host because another scan covered it within their window.
    force = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['name']

    def __str__(self):
        return self.name


class PentyScan(models.Model):
    """A scan Penty started: the profile it ran with (a snapshot, so editing the profile never changes a scan already queued), the hosts it was
    asked to scan and Penty's own reference to it."""
    scan = models.OneToOneField('startScan.ScanHistory', on_delete=models.CASCADE, related_name='penty')
    profile = models.ForeignKey(ScanProfile, on_delete=models.SET_NULL, null=True, blank=True, related_name='scans')
    profile_name = models.CharField(max_length=120, blank=True, default='')
    discovery = models.CharField(max_length=8, default='standard')
    checks = models.JSONField(default=list, blank=True)
    stages = models.JSONField(default=list, blank=True)
    hosts = models.JSONField(default=list, blank=True)
    force = models.BooleanField(default=True)
    external_ref = models.CharField(max_length=120, blank=True, default='', db_index=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f'Penty scan {self.scan_id} ({self.profile_name})'


class DiscoveredPath(models.Model):
    """A directory or file the directory scan (``penty_api.dirscan``) found answering on a web host of a target: one row per target, host,
    scheme, port and path, refreshed each time a scan sees it again. ``last_scan`` is the scan that saw it last (what Penty reads per scan)."""
    domain = models.ForeignKey('targetApp.Domain', on_delete=models.CASCADE, related_name='penty_paths')
    project_id = models.IntegerField(null=True, blank=True, db_index=True)
    last_scan = models.ForeignKey('startScan.ScanHistory', on_delete=models.SET_NULL, null=True, blank=True, related_name='penty_paths')
    host = models.CharField(max_length=253)
    scheme = models.CharField(max_length=5)
    port = models.IntegerField()
    path = models.CharField(max_length=500)
    status = models.IntegerField()
    title = models.CharField(max_length=200, blank=True, default='')
    length = models.BigIntegerField(default=0)
    location = models.CharField(max_length=500, blank=True, default='')
    server = models.CharField(max_length=60, blank=True, default='')
    source = models.CharField(max_length=20, blank=True, default='')
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=['domain', 'host', 'scheme', 'port', 'path'], name='penty_path_unique')]
        indexes = [models.Index(fields=['last_scan', 'host'], name='penty_path_scan_host')]

    def __str__(self):
        return f'{self.scheme}://{self.host}:{self.port}{self.path}'
