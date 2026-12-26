# Nessus Professional

Nessus Professional is an optional, on-demand vulnerability scanner integration. A member who can edit a project opens an
inventoried host, **Manage > Nessus scan**, and presses **Scan with Nessus**. cvENGINE creates a temporary scan in Nessus for that
host's vetted numeric address, launches it, polls it, downloads the `.nessus` report when it finishes, imports the results as
findings and CVE evidence, and deletes the temporary scan in Nessus.

## Configuration

An **App Admin** opens **Administration > Nessus** and sets:

| Field | Meaning |
| --- | --- |
| `Nessus URL` | Base URL of the Nessus web interface, for example `https://nessus.example:8834`. From a Docker install on the same machine use `https://host.docker.internal:8834` when Nessus is published on the host. |
| `Username`, `Password` | A Nessus account allowed to create, launch, export and delete scans. The password is stored encrypted and never returned by any read. |
| `X-API-Token` | The value `nessus6.js` sends in the `X-API-Token` header. The default is `22a45aba-b71e-45d9-a7e2-147cb7036dc9`; Nessus regenerates it when it restarts or updates; on a `412` (or a cut-off answer) cvENGINE reads the current value from `nessus6.js` once, retries, and saves it here (fork). Set it by hand only if that read fails. |
| `Template UUID` | Nessus scan template used for cvENGINE scans when no policy is chosen. Default: Basic Network Scan (`731a8e52-3ea6-a291-ec0a-d2ff0619c19d7bd788d6be818b65`). |
| `Policy` | Optional saved Nessus policy (for example an Advanced Scan built in Nessus > Policies) to scan with instead of the template. The list is loaded by **Test connection**. cvENGINE sends the policy id with the policy's own template uuid; the targets are always the vetted host addresses cvENGINE gives, never any stored in the policy, and credentials kept in the policy stay in Nessus. If the policy is deleted in Nessus, the next scan fails with a clear error and the test shows a warning. |
| `Folder id` | Nessus folder the temporary scan is created in. Default: 3 (My Scans). |
| `Time budget (hours)` | A scan still running after this is stopped and the results found so far are imported as a partial scan. Default: 4. |
| `Scan name template` | Name of the temporary Nessus scan. `{project}` and `{slug}` are replaced. |

Saving these settings is not enough: tick **Enable on-demand Nessus scans**. Use **Test connection** to verify the login and
that the configured template (and the chosen policy, if any) exists in Nessus.

The integration states the situation plainly on the page: on Nessus Professional 7 and later the licence flag `scan_api` is
`false`, and calling the scan endpoints with an API key returns `412 API is not available`. The web interface still uses the same
REST resources with a session token from `POST /session` in `X-Cookie` plus the `X-API-Token` header above. cvENGINE follows the
interface's own session flow, so no browser automation is involved.

## What a scan does

1. The host must belong to the project, not be excluded or archived, have a stored numeric address a scanner may touch, and not be
   on shared infrastructure (CDN, SaaS front, documentation range, this cvSERVER's own address or a tailnet address). The same gates
   as the other scanners apply, including bug bounty scope.
2. One `NessusRun` row is queued. Only one Nessus scan runs at a time (a database constraint), which respects Nessus Professional's
   concurrency limit; further requests wait in `queued`.
3. The `nessus_tick` task (queue `nessus_queue`, run every minute by beat and immediately after a request) creates the scan in Nessus
   with the stored IP address, launches it, and polls its status.
4. When Nessus reports `completed`, cvENGINE exports the report as `.nessus` XML, refuses any DOCTYPE/ENTITY declaration, parses the
   `ReportItem` entries, and imports them.
5. The temporary scan is deleted from Nessus after it reaches a terminal state (best effort).

Stopping a scan from the host page or **Administration > Nessus** asks Nessus to stop it and marks the run stopped. Pausing all
scanning in cvENGINE stops a running Nessus scan at the next tick and starts no queued one.

## Results

| Stored item | Detail |
| --- | --- |
| `ProbeObservation` | One row per host, port and Nessus plugin id (`probe="nessus"`, `kind="nessus"`, product `nessus:<plugin_id>:<port>/<protocol>`). |
| `Vulnerability` | Source `nessus`, template id `nessus:<plugin_id>`, type `nessus`, severity 0 to 4 mapped to cvENGINE levels, CVSS score and vector, CVE ids, references, solution as remediation, plugin output as extracted result. Info-only plugins (severity 0 with no CVE) are skipped as noise. |
| `CVEMatch` | For every CVE the catalog knows (not rejected, not local only), with the plugin id, name, family, type, port, severity and output as evidence, under source `nessus`. |
| Hard evidence | A plugin of type `remote` or `combined` whose description does not say it relied on a self-reported version and that has plugin output is tagged `nessus-confirmed` and sets `template_result="vulnerable"`. A plugin that only reads a version or configuration is tagged `nessus-unconfirmed` and does not confirm the match. |
| Resolved | Only a complete scan of the host closes what it no longer reports: the `Vulnerability` is closed and the `CVEMatch` is marked `no_match`. A partial scan (time budget reached) or a failed scan closes nothing. |

Imported findings appear on the existing **Findings**, **CVE matches** and **Host** pages with source `nessus`. The host's
**Manage** tab shows the newest run state and links to the host's findings and CVE matches once it completes. **Administration >
Nessus** lists the recent runs with status, counts and errors and has a Stop button.

## API

The host-level routes use the normal project REST API and session/API-token permissions:

- `POST /api/v1/projects/<slug>/nessus-scans` with `{"host_id": <host id>}` queues a scan (202).
- `GET /api/v1/projects/<slug>/nessus-scans?host_id=<host id>` returns whether the integration is enabled/configured and the latest run.
- `POST /api/v1/projects/<slug>/nessus-scans/<run id>/stop` stops a queued or running scan.

Administration (superuser session only):

- `GET /cve/api/settings/nessus`, `PUT /cve/api/settings/nessus`
- `POST /cve/api/settings/nessus/test`
- `POST /cve/api/settings/nessus/runs/<run id>/stop`

## Not verified against every Nessus version

The client flow and the `.nessus` XML shape were verified against Nessus Professional 10.12.1 (build 20018): session login,
`X-API-Token` unlocking `/scans`, scan create/delete, export with the integer file id and download. The template UUIDs, folder ids
and UI token constant can change in a future Nessus release; if the connection test fails, capture the login request in the
browser's network panel and update **X-API-Token** and **Template UUID** in Administration > Nessus.

## Penty API (fork)

Penty starts Nessus scans through `/api/v1/penty/` with its service token (`web/penty_api/services.py`, `cveFeed.nessus_scan.request_direct`).
These scans are **direct**: the target as it is (a domain, an address, a CIDR or a range), or the named entries inside it, goes to Nessus,
which resolves and discovers by itself, so no inventory or Recon is needed. Each entry still passes: the caller's project access, being
inside the target, the organization's exclusions and this server (`excluded_names`, address-aware), a bug bounty scope, and **public
addresses only** (a name is resolved at request time and judged by every address; loopback, link-local, metadata, private, CGNAT, Docker and
documentation networks are refused). A shared CDN or platform address is a warning, not a refusal. At most 4096 addresses and 200 entries
per scan.

| Verb | Path | Purpose |
|---|---|---|
| GET | `penty/nessus` | `{enabled, configured, reachable, unreachable_since, policy, max_hours, running_run_id, queued_count}` |
| POST | `penty/nessus-scans` | `{target_id, hosts?, external_ref?}` → 201 new / 200 same `external_ref`; body has `rejected` and `warnings`. 400 an entry outside the target, 409 Nessus off, 422 nothing passes (with `rejected`) |
| GET | `penty/nessus-scans?external_ref=` | find a run after a lost answer |
| GET | `penty/nessus-scans/{id}` | run with `queue_position`, `partial`, `report_available`, `report_size`, `unreachable_since`, `direct`, `targets` |
| POST | `penty/nessus-scans/{id}/stop` | stop a queued or running run (409 when finished) |
| GET | `penty/nessus-scans/{id}/report` | the raw `.nessus` exactly as Nessus exported it (`X-Penty-Partial: 0/1`), 404 when none is kept |

- The raw report is stored gzip on `NessusRun.report_gz` before the import and dropped after 14 days (`drop_old_reports`, run by the tick).
- A Nessus that cannot be reached at all (connection refused or timed out, not a TLS or login failure) does not fail or strand a run: it waits
  (`unreachable_since`) for up to `max_hours`.
- cvENGINE still imports the findings of report hosts its inventory knows; Penty imports everything from the raw report.
