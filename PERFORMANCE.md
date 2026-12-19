# Performance

Measured with `backend/scripts/perf_run.py`: an assessment of synthetic devices (renamed copies of the test configs,
mixing Cisco IOS / IOS XE / NX-OS / ASA, FortiGate, SRX and PAN-OS), then one full run: checks, exposure model,
compliance for four frameworks, and the four standard PDF reports.

| Devices | Upload and parse | Full run (incl. 4 PDFs) | Open findings | Assessment list | Dashboard | Peak memory |
|---|---|---|---|---|---|---|
| 60 | 1.1 s (18 ms / device) | 295 s | 962 | 1.1 s | 4.8 s | ~1 GB |

**Conditions:** a development Mac that was heavily loaded by other work throughout (load average ~40), with the
database in Docker. A dedicated server will be considerably faster; treat these as upper bounds.

**Where the time goes:** most of a run is PDF rendering of the technical report, which grows with the number of
findings (every finding is a detailed section). The checks, exposure model and compliance take a small part.

**What this means for sizing:**
- Runs and exports happen in the worker service, so a long run never slows the web app for other users.
- For several hundred devices, give the server 4+ cores and 8 GB RAM, and run two workers
  (`docker compose up -d --scale worker=2`) if several teams run assessments at once.
- Run it yourself on your hardware: `cd backend && uv run python scripts/perf_run.py 200`
