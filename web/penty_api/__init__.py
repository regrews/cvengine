"""Penty integration: scan profiles and a scan, host and finding API shaped for Penty (``/api/v1/penty/``).

cvENGINE runs one fixed pipeline. Penty, the pentest management system that drives this fork, needs named scan profiles (Recon only,
Port scan, Nuclei only, Full ...) and scans it can start on chosen hosts and track by its own reference. This app adds them on top of the
pipeline without changing what an unprofiled scan does: a scan carries a profile only when Penty started it (``PentyScan``), and the
pipeline asks ``stage_gate`` whether each stage runs."""
