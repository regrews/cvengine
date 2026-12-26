# Penty fork: following upstream releases, with an administrator's approval

The Penty fork (`regrews/cvengine`, branch `feat/penty-api`) adds the Penty API and Nessus-through-cvENGINE to upstream cvENGINE
(`hevnsnt/CVEngine`). Upstream moves the Sentinel pin, and with it the nuclei templates, in its releases (`v*` tags), so following upstream
releases is also how new templates reach a Penty server. Nothing reaches the server without an administrator's approval.

## The flow

1. **Every day at 01:07 UTC** `.github/workflows/penty-upstream-sync.yml` looks for the newest upstream release tag. If `feat/penty-api` has it,
   nothing happens.
2. Otherwise it merges the tag on `penty/upstream-sync`:
   - **conflict** → the issue *Upstream sync blocked: vX.Y.Z* is opened (or commented on) and the run stops (see *Resolving a conflict*);
   - **clean** → `scripts/check_migrations.py`, then the same checks and Django test suite as upstream's `build-pr.yml`, in four shards.
3. **All green** → `feat/penty-api` is fast-forwarded to the merge (never force-pushed; if the branch moved meanwhile, the next run retries) and an
   open *Upstream sync blocked* issue is closed.
4. **The server** runs cvENGINE's own updater in manual mode, tracking `regrews/cvengine` / `feat/penty-api`: twice a day it sees the new commit,
   shows the banner and Settings > Updates, and Penty shows it to its administrators (`GET /api/v1/penty/updates`).
5. **An administrator approves** in Settings > Updates. The host's `scripts/apply-update.sh` then backs up the database, shows the maintenance page,
   fast-forwards, rebuilds, migrates and restarts, and returns to the previous commit when the build or the migration fails
   (`scripts/apply-update.sh`, docs/UPDATES.md). Penty commits pushed to `feat/penty-api` reach the server the same way.

Upstream releases came every 1–6 days in December 2026; nuclei-templates releases every 7–26 days (Penty `DAILY_TEMPLATE_WATCH_PLAN.md` §7).

## Server settings (once)

| Setting | Value | Where |
|---|---|---|
| git `origin` of `/opt/cvengine` | `https://github.com/regrews/cvengine.git` | `git remote set-url origin ...` (keep `upstream` for reference) |
| Updater repository / branch | `regrews/cvengine` / `feat/penty-api` | Settings > Updates (`UpdateSettings`) |
| Updater mode | manual (no auto-approve) | Settings > Updates |
| Branches an approval may name | `CVENGINE_UPDATE_BRANCHES=feat/penty-api` | `.env` on the host (the web container cannot change it) |
| Host updater | `scripts/install-updater.sh` (cron, every minute) | already installed |

## Resolving a conflict

```bash
git fetch upstream --tags
git checkout feat/penty-api && git pull
git merge --no-ff vX.Y.Z          # resolve; keep the fork's Nessus/Penty code next to upstream's
python3 scripts/check_migrations.py
```

- **Migration numbers:** if upstream used a number the fork already applied on its servers, do not rename the fork's file (Django recorded its
  name). Add an empty merge migration that depends on both leaves (as `cveFeed/0217_merge_penty_fork.py`) and list the pair in
  `ALLOWED_DUPLICATES` of `scripts/check_migrations.py` with the reason.
- Run the fork's tests (`tests.test_penty_api`, `tests.test_nessus`) and push `feat/penty-api`; the server then asks for approval as usual.
- Known test noise on a server image (not in CI): `test_the_queue_is_wired_into_the_worker_and_status` (no `celery-entrypoint.sh` in the image)
  and tests that import `jsonschema` (installed in CI only).
