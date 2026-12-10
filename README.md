# WaaS Self-Service Portal

A self-service portal over the Barracuda WAFaaS API: browse and configure
applications, pull and analyse traffic logs, profile a customer's site before
onboarding it, and report on what an account is actually paying for.

Since the cutover on **2026-11-20** this repo *is* the portal. It serves every
portal hostname — `ssportal.waaslab.com`, `v2.ssportal.waaslab.com`,
`portal.waaslab.com` and the nginx catch-all — and v1 is stopped, disabled and
archived. The `v2` in the directory name and the `v2.` hostname prefix are
historical; retiring the prefix needs a WaaS edge change upstream of this host.

- **This repo:** `/home/admin/waas-ss-portal-v2`, systemd unit
  `waas-portal-v2.service`.
- **v1 (decommissioned):** `/home/admin/waas-ss-portal`, kept only as a rollback
  window and **scheduled for deletion on or after 2026-12-20**. Archived at
  `/home/admin/archives/waas-ss-portal-v1-2026-11-20/`; the code also lives at
  `github.com/mercutioviz/waas-ss-portal` at `304026a`. Don't edit it.

Current release: **v2.1.0** (2026-12-10). See [`CHANGELOG.md`](CHANGELOG.md) for
what landed in each release, [`docs/CUTOVER.md`](docs/CUTOVER.md) for the
cutover record and how to roll it back, and [`CLAUDE.md`](CLAUDE.md) for
architecture, run instructions, and the pitfalls worth knowing before changing
anything.

**It writes against the real upstream WaaS API.** Creating an application,
editing a rule or applying a template affects live customer accounts.

## Running it

```bash
cd /home/admin/waas-ss-portal-v2
source venv/bin/activate
python3 run.py                      # dev mode on 0.0.0.0:5000
```

In production:

```bash
sudo systemctl status waas-portal-v2
sudo journalctl -u waas-portal-v2 -f     # application output lives in the journal
```

## Tests

```bash
source venv/bin/activate
python -m pytest -q          # 48 files, ~1600 tests, about two minutes
```
