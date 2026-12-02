from cvengine.celery import app


@app.task(name='penty_host_scan', bind=True, queue='discovery_queue')
def penty_host_scan(self, scan_id):
    """Run a Penty host scan (``services.start_scan`` made the queued ScanHistory and its ``PentyScan``): the named hosts through the stages,
    without a bbot run. The stages its profile leaves out are skipped by ``stage_gate``."""
    from django.utils import timezone

    from cveFeed.discovery import FAILED, QUEUED, run_host_pipeline
    from penty_api.models import PentyScan
    from startScan.models import ScanActivity, ScanHistory
    meta = PentyScan.objects.filter(scan_id=scan_id).select_related('scan').first()
    if meta is None or meta.scan.scan_status != QUEUED:  # stopped while it waited, or already taken
        return {'scan_id': scan_id, 'status': 'dropped'}
    ScanActivity.objects.filter(scan_of_id=scan_id, name='penty_queued').delete()
    ScanHistory.objects.filter(pk=scan_id).update(celery_ids=[self.request.id])
    try:
        result = run_host_pipeline(meta.scan.domain_id, list(meta.hosts or []), celery_id=self.request.id, by_person=True,
                                   initiated_by_id=meta.created_by_id, scan_id=scan_id)
        if isinstance(result, dict) and result.get('status') in ('empty', 'inconclusive') and not result.get('scan_id'):
            # nothing was left to scan before the pipeline took the scan over (every host excluded, archived or out of scope)
            ScanHistory.objects.filter(pk=scan_id, scan_status=QUEUED).update(
                scan_status=FAILED, stop_scan_date=timezone.now(),
                error_message=(result.get('error') or 'none of the hosts can be scanned (excluded, archived or outside the target)')[:290])
        return result
    except Exception as exc:  # noqa: BLE001 - the scan must end in a visible state
        ScanHistory.objects.filter(pk=scan_id, scan_status__in=(QUEUED, 1)).update(
            scan_status=FAILED, stop_scan_date=timezone.now(), error_message=str(exc)[:290])
        raise
