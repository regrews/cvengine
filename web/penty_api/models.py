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
