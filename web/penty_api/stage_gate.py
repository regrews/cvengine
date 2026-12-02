"""Whether a pipeline stage runs for a scan. A scan Penty did not start has no ``PentyScan`` row and runs every stage, as before."""
from penty_api.checks import ALWAYS


def _meta(scan_id):
    from penty_api.models import PentyScan
    return PentyScan.objects.filter(scan_id=scan_id).values('stages', 'profile_name', 'force').first()


def skip_reason(scan_id, stage):
    """``None`` when ``stage`` runs for the scan, else why it is skipped."""
    if stage in ALWAYS:
        return None
    meta = _meta(scan_id)
    if meta is None or stage in (meta['stages'] or []):
        return None
    return f'not part of the scan profile "{meta["profile_name"] or "Penty"}"'


def allowed(scan_id, stage):
    return skip_reason(scan_id, stage) is None


def forced(scan_id):
    """Whether the scan's profile asks every scanner to run even on hosts another scan covered within its window."""
    meta = _meta(scan_id)
    return bool(meta and meta['force'])
