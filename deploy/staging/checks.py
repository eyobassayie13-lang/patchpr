"""PatchPR private-staging verification driver.

Runs against the local stack started by up.sh (API on 127.0.0.1 only, fake secrets, no
GitHub App ID, so no calls to GitHub). Every check records PASS / FAIL / BLOCKED with the
evidence it actually observed. Results: results.json next to this file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(os.environ.get("PATCHPR_STAGING_DIR", Path.home() / ".cache/patchpr-staging"))
REPO = Path(__file__).resolve().parents[2]
PORT = int(os.environ["PATCHPR_API_PORT"])
BASE = f"http://127.0.0.1:{PORT}"
ADMIN = os.environ["ADMIN_KEY"]
WHSEC = os.environ["WEBHOOK_SECRET"]
MT = os.environ["METRICS_TOKEN"]
PROJECT = "patchpr-staging"  # fixed: this driver kills, restarts and deletes containers of this project only
if os.environ.get("COMPOSE_PROJECT_NAME", PROJECT) != PROJECT:
    sys.exit(f"checks.py: COMPOSE_PROJECT_NAME must be {PROJECT!r} (source $PATCHPR_STAGING_DIR/secrets.env)")
API, WORKER, PG = f"{PROJECT}-api-1", f"{PROJECT}-worker-1", f"{PROJECT}-postgres-1"
NET = f"{PROJECT}_backend"
DB_URL = f"postgresql://patchpr:{os.environ['POSTGRES_PASSWORD']}@postgres:5432/patchpr"
IMAGE = "patchpr-service:dev"
FAKE_PROVIDER_KEY = "gsk_" + "stagingfake" + uuid.uuid4().hex  # never sent anywhere
FAKE_GH_TOKEN = "ghp_" + "Stg0Fake" + uuid.uuid4().hex[:28]

RESULTS: list[dict] = []
SECRETS_TO_SCAN: dict[str, str] = {}


def record(cid, area, check, status, evidence):
    RESULTS.append({"id": cid, "area": area, "check": check, "status": status, "evidence": str(evidence)[:400]})
    print(f"[{status:7}] {cid} {area}: {check}\n          {str(evidence)[:300]}", flush=True)


def expect(cid, area, check, ok, evidence):
    record(cid, area, check, "PASS" if ok else "FAIL", evidence)
    return ok


def sh(*args, input=None, check=False, timeout=180):
    r = subprocess.run(list(args), input=input, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{args}: {r.stderr[-500:]}")
    return r


def compose(*args, timeout=300, extra=()):
    files = ["-p", PROJECT, "-f", str(REPO / "deploy/compose.yaml"), "-f", str(REPO / "deploy/staging/compose.staging.yaml")]
    for f in extra:
        files += ["-f", str(f)]
    return sh("docker", "compose", *files, *args, timeout=timeout)


def crash(container):
    """Simulates a real crash (like an OOM kill): SIGKILL to the container's main process from the
    host. `docker kill` would count as a manual stop, which Docker never restarts by design."""
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", container).stdout.strip()
    if not pid.isdigit() or int(pid) <= 1:  # 0 = not running; kill -9 0 would hit our own group
        raise RuntimeError(f"{container} is not running (pid {pid!r}); refusing to signal")
    return sh("kill", "-9", pid)


def pyexec(container, code, timeout=180):
    return sh("docker", "exec", "-i", container, "python", "-", input=code, timeout=timeout)


def pyrun(code, env=(), timeout=180):
    """One-off hardened container from the service image on the backend network (works while the
    worker is stopped)."""
    args = ["docker", "run", "--rm", "-i", "--network", NET, "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true"]
    for e in env:
        args += ["-e", e]
    return sh(*args, IMAGE, "python", "-", input=code, timeout=timeout)


def http(method, path, token=None, body=None, headers=None, base=BASE, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        req.add_header("content-type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            text = resp.read().decode()
            code = resp.status
    except urllib.error.HTTPError as e:
        text, code = e.read().decode(), e.code
    except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
        return 0, str(e)
    try:
        return code, json.loads(text)
    except ValueError:
        return code, text


def wait_ready(base=BASE, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        code, body = http("GET", "/health/ready", base=base)
        if code == 200:
            return body
        time.sleep(2)
    return None


def psql(sql):
    r = sh("docker", "exec", PG, "psql", "-U", "patchpr", "-d", "patchpr", "-tAc", sql)
    return r.stdout.strip()


def sign(raw: bytes) -> str:
    return "sha256=" + hmac.new(WHSEC.encode(), raw, hashlib.sha256).hexdigest()


def webhook(event, payload, delivery=None, signature="valid"):
    raw = json.dumps(payload).encode()
    hdr = {"X-GitHub-Event": event, "X-GitHub-Delivery": delivery or str(uuid.uuid4())}
    if signature == "valid":
        hdr["X-Hub-Signature-256"] = sign(raw)
    elif signature == "wrong":
        hdr["X-Hub-Signature-256"] = "sha256=" + "0" * 64
    return http("POST", "/webhooks/github", raw=raw, headers=hdr)


def push_payload(installation, repo, spec="openapi.yaml"):
    return {
        "ref": "refs/heads/main", "before": "a" * 40, "after": "b" * 40,
        "installation": {"id": int(installation)},
        "repository": {"full_name": repo, "default_branch": "main"},
        "commits": [{"added": [], "removed": [], "modified": [spec]}],
    }


def container_state(name):
    r = sh("docker", "inspect", "-f", "{{.State.Status}}|{{.RestartCount}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}", name)
    return r.stdout.strip()


def mark_verified(repo_id):
    """Simulates a successful GitHub ownership check by calling the exact function the worker
    calls on success. Needed because staging has no real GitHub App (see BLOCKED V-03)."""
    code = f"""
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository, REPO_VERIFICATION_VERIFIED
db = Database(database_url={DB_URL!r}); repo = JobRepository(db)
repo.record_repository_verification({repo_id!r}, REPO_VERIFICATION_VERIFIED, error=None)
print("ok"); db.close()
"""
    return pyrun(code).stdout.strip() == "ok"


def job(job_id, token=ADMIN):
    body = http("GET", f"/jobs/{job_id}", token=token)[1]
    return {**body["job"], "events": body.get("events", [])} if isinstance(body, dict) and "job" in body else body


def new_tenant(name, inst, **extra):
    code, body = http("POST", "/tenants", ADMIN, {"name": name, "github_installation_id": str(inst), **extra})
    assert code in (200, 201), (code, body)
    SECRETS_TO_SCAN[f"tenant api key ({name})"] = body["api_key"]
    return body


# ---------------------------------------------------------------------------------------------
def phase_startup():
    area = "Startup & hardening"
    ready = wait_ready()
    expect("S-01", area, "API ready; DB reachable; all migrations applied",
           bool(ready) and ready.get("status") == "ready" and ready.get("database") == "ok", ready)
    expect("S-02", area, "Containers running (postgres healthy, api healthy, worker running)",
           container_state(PG).endswith("healthy") and container_state(API).endswith("healthy")
           and container_state(WORKER).startswith("running"),
           {c: container_state(c) for c in (PG, API, WORKER)})
    wlog, t0 = "", time.time()
    while time.time() - t0 < 30 and '"logger": "patchpr' not in wlog:
        lg = sh("docker", "logs", WORKER)
        wlog = lg.stderr + lg.stdout
        time.sleep(1)
    expect("S-03", area, "Worker started without errors (JSON logs)",
           '"level": "error"' not in wlog and '"logger": "patchpr' in wlog, wlog.strip().splitlines()[-1][:200] if wlog.strip() else "no logs")
    insp = {}
    for c in (API, WORKER):
        d = json.loads(sh("docker", "inspect", c).stdout)[0]
        hc = d["HostConfig"]
        insp[c] = {"user": d["Config"]["User"], "ro": hc["ReadonlyRootfs"], "capdrop": hc["CapDrop"],
                   "secopt": hc["SecurityOpt"], "privileged": hc["Privileged"],
                   "mounts": [m["Destination"] for m in d["Mounts"]],
                   "ports": hc.get("PortBindings")}
    a = insp[API]
    expect("S-04", area, "API container: non-root, read-only rootfs, no capabilities, no-new-privileges, not privileged",
           a["user"].startswith("10010") and a["ro"] and a["capdrop"] == ["ALL"]
           and any("no-new-privileges" in s for s in a["secopt"]) and not a["privileged"], a)
    expect("S-05", area, "API published on loopback only",
           all(b["HostIp"] == "127.0.0.1" for v in (a["ports"] or {}).values() for b in v), a["ports"])
    expect("S-06", area, "API has no Docker socket and no GitHub App key mounted",
           "/var/run/docker.sock" not in a["mounts"] and "/run/secrets/github-app.pem" not in a["mounts"], a["mounts"])
    env = sh("docker", "exec", API, "env").stdout
    expect("S-07", area, "API environment holds no GitHub App variables",
           not any(l.startswith("GITHUB_APP") for l in env.splitlines()),
           [l.split("=")[0] for l in env.splitlines() if l.startswith("GITHUB")])
    w = insp[WORKER]
    expect("S-08", area, "Worker: read-only rootfs, no capabilities, no-new-privileges; has docker.sock (by design)",
           w["ro"] and w["capdrop"] == ["ALL"] and "/var/run/docker.sock" in w["mounts"], w)
    r = sh("docker", "run", "--rm", "--entrypoint", "sh", IMAGE, "-c",
           "id -u; find / -xdev \\( -name '.env' -o -name '*.pem' -o -name '.git' -o -name 'id_rsa*' -o -name '*.key' \\) "
           "-not -path '/proc/*' -not -path '/usr/lib/ssl/*' -not -path '/etc/ssl/*' -not -path '*/certifi/*' "
           "-not -path '*/site-packages/pip/*' 2>/dev/null; ls /opt/patchpr")
    lines = r.stdout.split()
    expect("S-09", area, "Image runs as UID 10010 and contains no .env, keys, .git or tests",
           lines[:1] == ["10010"] and not any(x.endswith((".env", ".pem", ".git", ".key")) or "id_rsa" in x for x in lines[1:])
           and "tests" not in lines, r.stdout.replace("\n", " ")[:300])
    v = sh("docker", "exec", WORKER, "docker", "version", "--format", "{{.Client.Version}}/{{.Server.Version}}")
    expect("S-10", area, "Worker can reach Docker daemon as non-root via group_add", v.returncode == 0, (v.stdout or v.stderr).strip())


def phase_metrics():
    area = "Metrics & observability"
    c1, _ = http("GET", "/metrics")
    c2, _ = http("GET", "/metrics", token="wrong-token")
    c3, _ = http("GET", "/metrics", token=ADMIN)
    c4, body = http("GET", "/metrics", token=MT)
    expect("M-01", area, "API /metrics: 401 without/wrong/admin token, 200 with metrics token",
           (c1, c2, c3, c4) == (401, 401, 401, 200), (c1, c2, c3, c4))
    http("GET", "/jobs/some-raw-id-123", ADMIN)
    _, body = http("GET", "/metrics", token=MT)
    expect("M-02", area, "Route labels are templates; raw IDs never become labels",
           'route="/jobs/{job_id}"' in body and "some-raw-id-123" not in body,
           [l for l in body.splitlines() if "/jobs/{job_id}" in l][:2])
    code = f"""
import urllib.request, urllib.error
u = "http://127.0.0.1:9464/metrics"
try:
    urllib.request.urlopen(u, timeout=5); print("noauth=200")
except urllib.error.HTTPError as e: print(f"noauth={{e.code}}")
r = urllib.request.urlopen(urllib.request.Request(u, headers={{"Authorization": "Bearer {MT}"}}), timeout=5)
b = r.read().decode(); print(f"auth={{r.status}}", "jobs_metric" if "patchpr_jobs_finished_total" in b else "missing")
"""
    out = pyexec(WORKER, code).stdout.split()
    expect("M-03", area, "Worker metrics port: 401 without token, 200 with token", out[:3] == ["noauth=401", "auth=200", "jobs_metric"], out)
    lines = []
    for c in (API, WORKER):
        lg = sh("docker", "logs", c)
        lines += (lg.stdout + lg.stderr).strip().splitlines()
    app = [l for l in lines if '"logger": "patchpr' in l]
    bad_app = []
    for l in app:
        try:
            json.loads(l)
        except ValueError:
            bad_app.append(l[:80])
    expect("M-04", area, "PatchPR application logs (API + worker) are valid JSON", app and not bad_app,
           f"{len(app)} app lines, {len(bad_app)} invalid")
    access = [l for l in lines if l.startswith(("INFO:", "WARNING:", "ERROR:"))]
    record("M-05", area, "uvicorn access/server logs are structured JSON", "FAIL" if access else "PASS",
           f"{len(access)} plain-text uvicorn lines, e.g. {access[-1][:90]!r}" if access else "none")


def phase_tenants():
    area = "Tenant isolation"
    global TA, TB, TR, REPO_A
    TA = new_tenant("Staging A", 7001)
    TB = new_tenant("Staging B", 7002)
    TR = new_tenant("Staging RL", 7003)
    a, b = TA["api_key"], TB["api_key"]
    code, rep = http("POST", f"/tenants/{TA['id']}/repositories", a, {"full_name": "staging-a/api", "spec_path": "openapi.yaml"})
    REPO_A = rep.get("id") if isinstance(rep, dict) else None
    http("POST", f"/tenants/{TB['id']}/repositories", b, {"full_name": "staging-b/api", "spec_path": "openapi.yaml"})
    checks = {
        "A lists B's repositories": http("GET", f"/tenants/{TB['id']}/repositories", a)[0],
        "A registers repo under B": http("POST", f"/tenants/{TB['id']}/repositories", a, {"full_name": "x/y"})[0],
        "A lists B's keys": http("GET", f"/tenants/{TB['id']}/keys", a)[0],
        "A deletes tenant B": http("DELETE", f"/tenants/{TB['id']}", a)[0],
        "A creates a tenant (admin op)": http("POST", "/tenants", a, {"name": "x", "github_installation_id": "1"})[0],
        "no token": http("GET", "/jobs")[0],
        "bogus token": http("GET", "/jobs", "pp_bogus")[0],
    }
    expect("T-01", area, "Cross-tenant and admin operations refused for a tenant key",
           all(v in (401, 403, 404) for v in checks.values()), checks)
    expect("T-02", area, "Tenant B still exists after A's delete attempt",
           http("GET", f"/tenants/{TB['id']}/repositories", b)[0] == 200, "B can still list its repositories")


def phase_verification():
    area = "Repository ownership"
    a = TA["api_key"]
    _, reps = http("GET", f"/tenants/{TA['id']}/repositories", a)
    st = reps[0]["verification_status"] if isinstance(reps, list) and reps else reps
    expect("V-01", area, "New registration is pending (API made no GitHub call)", st == "pending", reps)
    jb = {"repo_slug": "staging-a/api", "old_spec_source": "https://spec.invalid/v1.yaml", "new_spec_source": "https://spec.invalid/v2.yaml"}
    code, body = http("POST", "/jobs", a, jb)
    expect("V-02", area, "Job on an unverified repository refused", code == 403, (code, body))
    time.sleep(8)
    _, reps = http("GET", f"/tenants/{TA['id']}/repositories", a)
    r0 = reps[0]
    expect("V-03a", area, "Worker fails closed without GitHub App credentials (stays pending, reason recorded)",
           r0["verification_status"] == "pending" and "GitHub" in (r0.get("verification_error") or ""),
           {k: r0.get(k) for k in ("verification_status", "verification_error")})
    record("V-03", area, "Live verified/rejected decision against real GitHub", "BLOCKED",
           "Needs a dedicated test GitHub App + test org/repos. Covered offline by tests/test_repo_verification.py "
           "and tests/test_tenant_credential_isolation.py (fake access check).")


def phase_webhooks_and_recovery():
    area_w, area_r = "Webhooks", "Worker crash recovery"
    compose("stop", "worker")
    expect("W-00", area_w, "Worker stopped for webhook phase (so no job reaches the network)",
           not container_state(WORKER).startswith("running"), container_state(WORKER))
    created: list[str] = []
    p = push_payload(7001, "staging-a/api")
    c1, _ = webhook("push", p, signature="none")
    c2, _ = webhook("push", p, signature="wrong")
    raw = json.dumps(p).encode()
    tampered = json.dumps({**p, "after": "c" * 40}).encode()
    c3, _ = http("POST", "/webhooks/github", raw=tampered,
                 headers={"X-GitHub-Event": "push", "X-GitHub-Delivery": str(uuid.uuid4()), "X-Hub-Signature-256": sign(raw)})
    expect("W-01", area_w, "Unsigned, wrongly signed and tampered webhooks rejected", (c1, c2, c3) == (401, 401, 401), (c1, c2, c3))
    c, b = webhook("ping", {"zen": "x"})
    expect("W-02", area_w, "Signed ping accepted", c == 200 and b.get("status") == "pong", (c, b))
    c, b = webhook("push", p)
    expect("W-03", area_w, "Push for registered-but-unverified repo is ignored",
           c == 200 and b.get("reason") == "repo_not_registered_for_tenant", (c, b))
    assert mark_verified(REPO_A), "could not mark repo verified"
    d = str(uuid.uuid4())
    c, b = webhook("push", p, delivery=d)
    ok = expect("W-04", area_w, "Push for verified tenant repo queues a job", c == 202 and b.get("status") == "queued", (c, b))
    if ok:
        created.append(b["job_id"])
    c2, b2 = webhook("push", p, delivery=d)
    expect("W-05", area_w, "Redelivery with same X-GitHub-Delivery is deduplicated",
           c2 == 200 and b2.get("status") == "duplicate" and b2.get("job_id") == (b or {}).get("job_id"), (c2, b2))
    c, b = webhook("push", push_payload(7002, "staging-a/api"))
    expect("W-06", area_w, "Tenant B's installation cannot trigger jobs for tenant A's repo",
           c == 200 and b.get("status") == "ignored", (c, b))
    c, b = webhook("push", push_payload(990099, "stranger/api"))
    if isinstance(b, dict) and b.get("job_id"):
        created.append(b["job_id"])
        row = psql(f"SELECT coalesce(tenant_id,'NULL') || '|' || coalesce(installation_id,'NULL') || '|' || status FROM migration_jobs WHERE id = '{b['job_id']}'")
        jb = dict(zip(("tenant_id", "installation_id", "status"), row.split("|")))
    else:
        jb = None
    expect("W-07", area_w, "Push from a GitHub installation with NO tenant is not queued",
           not (c == 202 and isinstance(b, dict) and b.get("status") == "queued"),
           f"{c} {b}; job tenant_id={(jb or {}).get('tenant_id')!r} installation_id={(jb or {}).get('installation_id')!r}")

    # Crash recovery: a worker claims a job then dies (os._exit) without finishing.
    a = TA["api_key"]
    spec = {"repo_slug": "staging-a/api", "old_spec_source": "https://spec.invalid/v1.yaml",
            "new_spec_source": "https://spec.invalid/v2.yaml"}
    c, b = http("POST", "/jobs", a, {**spec, "test_cmd": f"pytest --token {FAKE_GH_TOKEN}"})
    stored = psql("SELECT count(*) FROM migration_jobs WHERE test_cmd LIKE '%" + FAKE_GH_TOKEN + "%'")
    expect("X-01", "Secret redaction", "Job with a credential in test_cmd is refused, not echoed, not stored (F-3)",
           c == 422 and FAKE_GH_TOKEN not in json.dumps(b) and stored == "0", {"status": c, "rows_with_token": stored})
    c, b = http("POST", "/jobs", a, {**spec, "test_cmd": "pytest -q"})
    expect("R-01", area_r, "Tenant job accepted on verified repo", c == 202, (c, {k: b.get(k) for k in ("id", "status", "test_cmd")} if isinstance(b, dict) else b))
    crash_job = b["id"]
    for jid in created:  # platform/webhook jobs would fetch specs from GitHub: remove before worker restarts
        http("DELETE", f"/jobs/{jid}", ADMIN)
    crash = f"""
import os
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from patchpr.jobs.queue import JobQueue
db = Database(database_url={DB_URL!r}); q = JobQueue(JobRepository(db))
j = q.claim_next_job(worker_id="crashing-worker", lease_seconds=5)
print(j.id if j else "none", flush=True)
os._exit(137)
"""
    r = sh("docker", "run", "--rm", "-i", "--network", NET, "--read-only", "--cap-drop=ALL", IMAGE, "python", "-", input=crash)
    claimed = r.stdout.strip()
    jj = job(crash_job)
    expect("R-02", area_r, "Simulated worker claims the job and is killed mid-job",
           claimed == crash_job and jj["status"] == "running" and jj.get("claimed_by") == "crashing-worker",
           {"claimed": claimed, "status": jj["status"], "claimed_by": jj.get("claimed_by"), "exit": r.returncode})
    t0 = time.time()
    compose("start", "worker")
    final = None
    while time.time() - t0 < 90:
        jj = job(crash_job)
        if jj["status"] not in ("queued", "running"):
            final = jj
            break
        time.sleep(3)
    expect("R-03", area_r, "Real worker recovers the expired lease and finishes the job",
           final is not None and final.get("claimed_by") not in (None, "crashing-worker"),
           {"after_s": round(time.time() - t0), **({k: final.get(k) for k in ("status", "error_stage", "claimed_by")} if final else {"status": jj["status"]})})
    expect("R-04", area_r, "Tenant job with no BYOK key fails closed (never uses platform credentials)",
           final is not None and final["status"] == "failed" and final.get("error_stage") in ("provider_auth", "auth"),
           {k: (final or {}).get(k) for k in ("status", "error_stage", "error_message")})
    expect("X-02", "Secret redaction", "Secret in job field redacted after worker processing",
           FAKE_GH_TOKEN not in json.dumps(final or {}), (final or {}).get("test_cmd"))

    # R-05 (F-4): a job that keeps crashing its worker stops at the retry limit (default 3).
    compose("stop", "worker")
    c, b = http("POST", "/jobs", a, {**spec, "test_cmd": "pytest -q", "delivery_id": "poison-1"})
    poison = b["id"]
    crash_loop = f"""
import os, sys
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from patchpr.jobs.queue import JobQueue, resolve_max_job_attempts
db = Database(database_url={DB_URL!r}); q = JobQueue(JobRepository(db))
j = q.claim_next_job(sys.argv[1], lease_seconds=2, max_attempts=resolve_max_job_attempts())
print(j.id if j else "none", j.attempts if j else 0, flush=True)
os._exit(137)
"""
    claims = []
    for i in range(3):
        out = sh("docker", "run", "--rm", "-i", "--network", NET, "--read-only", "--cap-drop=ALL", IMAGE,
                 "python", "-", f"crash-{i}", input=crash_loop).stdout.split()
        claims.append(out)
        time.sleep(2.5)  # lease expires
    compose("start", "worker")
    t0 = time.time()

    def poison_row():  # read from the database: polling the API would spend the shared admin rate limit
        status, stage, attempts = (psql(
            f"SELECT status || '|' || coalesce(error_stage, '') || '|' || attempts FROM migration_jobs WHERE id = '{poison}'"
        ) + "||").split("|")[:3]
        return {"status": status, "error_stage": stage, "attempts": int(attempts or 0)}

    pj = poison_row()
    while time.time() - t0 < 60 and pj["status"] in ("queued", "running"):
        time.sleep(2)
        pj = poison_row()
    ok = (pj["status"] == "failed" and pj["error_stage"] == "retry_limit" and pj["attempts"] == 3
          and [c[1] for c in claims] == ["1", "2", "3"])
    expect("R-05", area_r, "Job crashing its worker 3 times is failed with retry_limit, not run again (F-4)", ok,
           {"crash_claims": claims, "status": pj["status"], "error_stage": pj.get("error_stage"), "attempts": pj.get("attempts")})
    rc, rb = http("POST", f"/jobs/{poison}/retry", a)
    expect("R-05b", area_r, "Explicit retry refused at the retry limit (F-4)", rc == 409, (rc, rb))

    # R-06 (F-4): reserved tokens survive a crash and reclaim; the dead worker cannot reserve more.
    compose("stop", "worker")
    c, b = http("POST", "/jobs", a, {**spec, "test_cmd": "pytest -q", "delivery_id": "ledger-1"})
    ledger_job = b["id"]
    ledger_probe = f"""
import time
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.token_ledger import JobTokenLedger
from patchpr.budget import TokenBudget
db = Database(database_url={DB_URL!r}); repo = JobRepository(db); q = JobQueue(repo)
first = q.claim_next_job("dies-mid-call", lease_seconds=1, max_attempts=3)
assert first.id == {ledger_job!r}
b1 = TokenBudget(32000, used=first.tokens_used, ledger=JobTokenLedger(repo, first.id, first.claim_token))
cap = b1.output_cap(1000, 8192)            # reserved 9192, then this worker "crashes"
time.sleep(1.5)
second = q.claim_next_job("recovers", lease_seconds=60, max_attempts=3)
b2 = TokenBudget(32000, used=second.tokens_used, ledger=JobTokenLedger(repo, second.id, second.claim_token))
try:
    b1.output_cap(100, 100); zombie = "reserved"
except Exception as e:
    zombie = type(e).__name__
print("RESULT", cap, second.tokens_used, b2.remaining, zombie)
"""
    out = sh("docker", "run", "--rm", "-i", "--network", NET, "--read-only", "--cap-drop=ALL", IMAGE,
             "python", "-", input=ledger_probe)
    res = (out.stdout.strip().split("RESULT")[-1].split() if "RESULT" in out.stdout else [out.stderr[-200:]])
    expect("R-06", area_r, "Token reservation persists across crash + reclaim; lost-lease worker cannot reserve (F-4)",
           res == ["8192", "9192", "22808", "TokenBudgetExceededError"], res)
    http("DELETE", f"/jobs/{ledger_job}", ADMIN)
    compose("start", "worker")


def phase_restarts():
    area = "Startup & recovery"
    compose("start", "worker")
    time.sleep(3)
    before = sh("docker", "inspect", "-f", "{{.RestartCount}}", WORKER).stdout.strip()
    k = crash(WORKER)
    time.sleep(8)
    after = container_state(WORKER)
    expect("U-01", area, "Worker killed with SIGKILL is restarted by policy",
           k.returncode == 0 and after.startswith("running") and after.split("|")[1] != before,
           {"restarts_before": before, "now": after, "kill_rc": k.returncode})
    ov = HERE / "api-as-operator.yaml"  # test-only: lets the host user signal the API process
    ov.write_text('services:\n  api:\n    user: "${PATCHPR_WORKER_USER}"\n')
    compose("up", "-d", "--wait", "api", extra=[ov])
    k = crash(API)
    t0 = time.time(); ready = None
    time.sleep(2)
    while time.time() - t0 < 90:
        if container_state(API).endswith("healthy") and (ready := wait_ready(timeout=3)):
            break
        time.sleep(2)
    expect("U-02", area, "API killed with SIGKILL restarts and becomes ready again", k.returncode == 0 and bool(ready),
           {"after_s": round(time.time() - t0), "state": container_state(API), "kill_rc": k.returncode})
    compose("up", "-d", "--wait", "api")  # back to the real UID 10010 configuration
    ov.unlink()

    area = "PostgreSQL persistence"
    n_t = psql("SELECT count(*) FROM tenants"); n_j = psql("SELECT count(*) FROM migration_jobs")
    mig = psql("SELECT string_agg(version || '@' || applied_at, ',' ORDER BY version) FROM schema_migrations")
    compose("restart", "postgres")
    t0 = time.time(); ready = None
    while time.time() - t0 < 90:
        ready = wait_ready(timeout=3)
        if ready:
            break
    expect("P-01", area, "API recovers by itself after PostgreSQL restart (no API restart)",
           bool(ready), {"after_s": round(time.time() - t0), "ready": ready})
    code, _ = http("GET", "/jobs", ADMIN)
    expect("P-02", area, "Requests succeed after DB restart (pool reconnects)", code == 200, code)
    pre = compose("logs", "--no-color", "--timestamps")  # `down` discards container logs: keep them for X-03
    (HERE / "logs-before-down.txt").write_text(pre.stdout + pre.stderr)
    compose("down")  # keeps the named volume
    up = compose("up", "-d", "--wait", "--wait-timeout", "120")
    wait_ready()
    same = (psql("SELECT count(*) FROM tenants"), psql("SELECT count(*) FROM migration_jobs"),
            psql("SELECT string_agg(version || '@' || applied_at, ',' ORDER BY version) FROM schema_migrations"))
    expect("P-03", area, "Full stack down/up keeps data; migrations not re-applied",
           up.returncode == 0 and same == (n_t, n_j, mig), {"tenants": (n_t, same[0]), "jobs": (n_j, same[1]), "migrations_unchanged": same[2] == mig})


def phase_rate_limit():
    area = "Distributed rate limiting"
    env_file = HERE / "api.env"
    sh("docker", "rm", "-f", "patchpr-staging-api2")
    r = sh("docker", "run", "-d", "--name", "patchpr-staging-api2", "--network", NET, "--env-file", str(env_file),
           "-e", f"DATABASE_URL={DB_URL}", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
           "--cap-drop=ALL", "--security-opt=no-new-privileges:true", IMAGE)
    if r.returncode != 0:
        raise RuntimeError(f"second API replica did not start: {r.stderr.strip()[-300:]}")
    t0 = time.time()
    while time.time() - t0 < 60 and not container_state("patchpr-staging-api2").endswith("healthy"):
        time.sleep(2)
    expect("L-01", area, "Second API replica starts against the same database (migrations already applied)",
           container_state("patchpr-staging-api2").endswith("healthy"), container_state("patchpr-staging-api2"))
    key = TR["api_key"]
    burst = f"""
import urllib.request, urllib.error
codes = []
for _ in range(25):
    try:
        codes.append(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8000/jobs", headers={{"Authorization": "Bearer {key}"}}), timeout=10).status)
    except urllib.error.HTTPError as e:
        codes.append(e.code)
print(codes.count(200), codes.count(429), len(codes))
"""
    out = {}
    def run(c):
        out[c] = pyexec(c, burst).stdout.split()
    ts = [threading.Thread(target=run, args=(c,)) for c in (API, "patchpr-staging-api2")]
    [t.start() for t in ts]; [t.join() for t in ts]
    ok = sum(int(v[0]) for v in out.values())
    denied = sum(int(v[1]) for v in out.values())
    expect("L-02", area, "Limit 30/min shared across 2 replicas: 50 concurrent requests -> exactly 30 allowed",
           ok == 30 and denied == 20, {"per_replica[allowed,429,total]": out})
    code_other, _ = http("GET", "/jobs", TA["api_key"])
    expect("L-03", area, "Other tenants unaffected by one tenant's exhausted limit", code_other == 200, code_other)
    sh("docker", "rm", "-f", "patchpr-staging-api2")


def phase_sandbox():
    area = "Docker sandbox isolation"
    probe = r'''
import os, tempfile
from pathlib import Path
from patchpr.sandbox.executor import DockerSandboxExecutor, DEFAULT_DOCKER_IMAGE
from patchpr.models import PatchEdit, MigrationOutcome
from patchpr.verifier import verify_in_sandbox
repo = Path(tempfile.mkdtemp(prefix="staging-probe-"))
(repo / "client.py").write_text("def version(): return 'v1'\n")
(repo / "test_client.py").write_text("from client import version\n\ndef test_version():\n    assert version() == 'v2'\n")
res = verify_in_sandbox(repo_path=repo, edits=[PatchEdit(file_path="client.py", search_block="def version(): return 'v1'", replace_block="def version(): return 'v2'")], sandbox_mode="docker", apply_to_repo=False, max_retries=0)
print("VERIFY", res.outcome.value)
script = (
 "import os, socket\n"
 "print('uid', os.geteuid())\n"
 "leaks=[k for k in os.environ if any(s in k for s in ('KEY','SECRET','TOKEN','DATABASE','PASSWORD','GITHUB_APP'))]\n"
 "print('envleaks', leaks)\n"
 "print('docker_sock', os.path.exists('/var/run/docker.sock'))\n"
 "print('app_pem', os.path.exists('/run/secrets/github-app.pem'))\n"
 "try:\n open('/etc/x','w'); print('rootfs writable')\nexcept OSError: print('rootfs ro')\n"
 "for host in (('postgres',5432),('1.1.1.1',53)):\n"
 " try:\n  socket.create_connection(host, timeout=2); print('net OPEN', host)\n"
 " except OSError: print('net blocked', host[0])\n"
)
r = DockerSandboxExecutor(image=DEFAULT_DOCKER_IMAGE).execute(f'python -c "{script}"', working_dir=repo, sandbox_path=repo, timeout=30)
print(r.output)
import shutil; shutil.rmtree(repo)
print("LEFTOVER", len(list(Path(os.environ["TMPDIR"]).glob("patchpr-sbx-*"))))
'''
    out = pyexec(WORKER, probe, timeout=300).stdout
    expect("D-01", area, "Containerized worker runs a real sandbox verification", "VERIFY verified" in out, out.split("VERIFY")[-1][:40])
    # GPG_KEY=7169605F...6305 is set by the python base image: the public fingerprint of the
    # Python release-signing key, not a secret. Anything else matching the name filter fails.
    out = out.replace("envleaks ['GPG_KEY']", "envleaks []  (GPG_KEY: public Python release key fingerprint from base image)")
    expect("D-02", area, "Sandbox: UID 10001, no secrets in env, no docker.sock, no App key, read-only rootfs",
           "uid 10001" in out and "envleaks []" in out and "docker_sock False" in out and "app_pem False" in out and "rootfs ro" in out,
           " | ".join(l for l in out.splitlines() if l.split(" ")[0] in ("uid", "envleaks", "docker_sock", "app_pem", "rootfs")))
    expect("D-03", area, "Sandbox cannot reach PostgreSQL or the internet (network=none)",
           "net blocked postgres" in out and "net blocked 1.1.1.1" in out and "net OPEN" not in out,
           " | ".join(l for l in out.splitlines() if l.startswith("net")))
    expect("D-04", area, "No sandbox workspaces left behind", "LEFTOVER 0" in out, out.strip().splitlines()[-1])


def phase_backup():
    area = "Backup & restore"
    # A BYOK key for tenant B, stored exactly as the API stores it (API validation would call the provider).
    store = f"""
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from patchpr.security.vault import KeyVault
db = Database(database_url={DB_URL!r}); repo = JobRepository(db)
repo.save_tenant_provider_key({TB['id']!r}, "groq", {FAKE_PROVIDER_KEY!r}, vault=KeyVault())
print("stored"); db.close()
"""
    assert pyrun(store, env=[f"PATCHPR_MASTER_KEY={os.environ['MASTER_KEY']}"]).stdout.strip() == "stored"
    SECRETS_TO_SCAN["fake BYOK provider key"] = FAKE_PROVIDER_KEY
    dump = HERE / "backup.dump"
    with open(dump, "wb") as fh:
        r = subprocess.run(["docker", "exec", PG, "pg_dump", "-U", "patchpr", "-d", "patchpr", "-Fc"], stdout=fh, stderr=subprocess.PIPE)
    plain_in_dump = FAKE_PROVIDER_KEY.encode() in dump.read_bytes()
    expect("B-01", area, "pg_dump succeeds; BYOK key is not in plaintext in the backup",
           r.returncode == 0 and dump.stat().st_size > 0 and not plain_in_dump, {"bytes": dump.stat().st_size, "plaintext_key_in_dump": plain_in_dump})
    sh("docker", "rm", "-fv", "patchpr-staging-restore")
    pw = os.environ["POSTGRES_PASSWORD"]
    sh("docker", "run", "-d", "--name", "patchpr-staging-restore", "--network", NET, "-e", f"POSTGRES_PASSWORD={pw}",
       "-e", "POSTGRES_USER=patchpr", "-e", "POSTGRES_DB=patchpr", "postgres:16-alpine", check=True)
    t0 = time.time()
    while time.time() - t0 < 60:
        if sh("docker", "logs", "patchpr-staging-restore").stderr.count("ready to accept connections") >= 2:
            break
        time.sleep(1)
    with open(dump, "rb") as fh:
        rr = subprocess.run(["docker", "exec", "-i", "patchpr-staging-restore", "pg_restore", "-U", "patchpr", "-d", "patchpr", "--no-owner"],
                            stdin=fh, capture_output=True)
    restored_url = f"postgresql://patchpr:{pw}@patchpr-staging-restore:5432/patchpr"
    verify = f"""
import os, base64
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from patchpr.storage.migrations import check_database_readiness
from patchpr.security.vault import KeyVault
db = Database(database_url={restored_url!r}); repo = JobRepository(db)
with db.transaction() as tx:
    counts = {{t: tx.fetchone(f"SELECT count(*) AS n FROM {{t}}")["n"] for t in ("tenants","migration_jobs","tenant_repositories","tenant_provider_keys","job_events","schema_migrations")}}
print("COUNTS", counts)
print("READY", check_database_readiness(db).get("status", check_database_readiness(db)))
creds = repo.load_tenant_credentials({TB['id']!r}, KeyVault())
print("DECRYPT_OK", creds.groq_key == {FAKE_PROVIDER_KEY!r})
os.environ["PATCHPR_MASTER_KEY"] = base64.b64encode(os.urandom(32)).decode()
try:
    c2 = repo.load_tenant_credentials({TB['id']!r}, KeyVault())
    print("WRONG_KEY_DECRYPTS", c2.groq_key == {FAKE_PROVIDER_KEY!r})
except Exception as e:
    print("WRONG_KEY_FAILS", type(e).__name__)
db.close()
"""
    out = pyrun(verify, env=[f"PATCHPR_MASTER_KEY={os.environ['MASTER_KEY']}"]).stdout
    live = {t: psql(f"SELECT count(*) FROM {t}") for t in ("tenants", "migration_jobs", "tenant_repositories", "tenant_provider_keys", "job_events", "schema_migrations")}
    counts_line = next((l for l in out.splitlines() if l.startswith("COUNTS")), "")
    try:
        import ast
        restored = ast.literal_eval(counts_line[len("COUNTS "):])
    except (ValueError, SyntaxError):
        restored = {}
    expect("B-02", area, "Restore into a fresh PostgreSQL 16: row counts match production copy",
           rr.returncode == 0 and restored and all(str(restored[k]) == v for k, v in live.items()),
           {"restore_exit": rr.returncode, "live": live, "restored": restored, "stderr": rr.stderr.decode()[-150:]})
    expect("B-03", area, "Restored tenant keys decrypt with the master key", "DECRYPT_OK True" in out,
           [l for l in out.splitlines() if l.startswith(("DECRYPT", "READY"))])
    expect("B-04", area, "Restored keys are useless with a different master key (key loss = data loss)",
           "WRONG_KEY_FAILS" in out, [l for l in out.splitlines() if l.startswith("WRONG")])
    sh("docker", "rm", "-fv", "patchpr-staging-restore")
    dump.unlink()


def phase_log_scan():
    area = "Secret redaction"
    SECRETS_TO_SCAN.update({"admin API key": ADMIN, "webhook secret": WHSEC, "master key": os.environ["MASTER_KEY"],
                            "metrics token": MT, "postgres password": os.environ["POSTGRES_PASSWORD"],
                            "fake GitHub token in job": FAKE_GH_TOKEN})
    qs_secret = "ghp_" + "QueryFake" + uuid.uuid4().hex[:27]
    http("GET", f"/health?access_token={qs_secret}")
    time.sleep(1)
    alog = sh("docker", "logs", "--tail", "20", API)
    expect("X-06", area, "Secret sent in a URL query string is not written to the access log",
           qs_secret not in alog.stdout + alog.stderr,
           "found verbatim in uvicorn access log" if qs_secret in alog.stdout + alog.stderr else "not found")
    logs = compose("logs", "--no-color", "--timestamps")
    saved = HERE / "logs-before-down.txt"
    text = (saved.read_text() if saved.exists() else "") + logs.stdout + logs.stderr
    found = [name for name, val in SECRETS_TO_SCAN.items() if val and val in text]
    expect("X-03", area, f"No secret value appears in any container log ({len(SECRETS_TO_SCAN)} secrets, {len(text.splitlines())} lines)",
           not found, found or "none found")
    stored = psql("SELECT count(*) FROM migration_jobs WHERE test_cmd LIKE '%" + FAKE_GH_TOKEN + "%'")
    record("X-04a", area, "Where the secret is stored", "INFO", f"migration_jobs.test_cmd rows containing the raw token: {stored}")
    db_hits = [name for name, val in SECRETS_TO_SCAN.items()
               if name != "postgres password" and psql(f"SELECT count(*) FROM migration_jobs WHERE row_to_json(migration_jobs)::text LIKE '%{val}%'") not in ("0", "")]
    ev_hits = [name for name, val in SECRETS_TO_SCAN.items()
               if psql(f"SELECT count(*) FROM job_events WHERE row_to_json(job_events)::text LIKE '%{val}%'") not in ("0", "")]
    expect("X-04", area, "No secret value stored in job rows or job events", not db_hits and not ev_hits,
           {"jobs": db_hits, "events": ev_hits})
    env = sh("docker", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", API).stdout
    record("X-05", area, "Secrets readable via `docker inspect` by anyone with Docker access on the host",
           "RISK" if ADMIN in env else "PASS",
           "PATCHPR_API_KEY, PATCHPR_MASTER_KEY, DATABASE_URL (with password) are plain env vars. Acceptable only "
           "if Docker access is restricted to operators; production should use a secret manager / file-mounted secrets.")


def phase_budget():
    area = "Token budget"
    _, b = http("POST", "/tenants", ADMIN, {"name": "Budget", "github_installation_id": "7004", "max_tokens_per_job": 5000})
    SECRETS_TO_SCAN["tenant api key (Budget)"] = b.get("api_key", "")
    expect("K-01", area, "Per-tenant max_tokens_per_job is stored and returned", b.get("max_tokens_per_job") == 5000,
           {k: b.get(k) for k in ("max_tokens_per_job", "daily_job_limit")})
    record("K-02", area, "Live enforcement against a real AI provider", "BLOCKED",
           "Needs a test provider key (Groq/Gemini) and a real job run. Covered offline at the wire level by "
           "tests/test_token_budget_and_tenant_sandbox.py (httpx MockTransport).")


PHASES = [phase_startup, phase_metrics, phase_tenants, phase_verification, phase_sandbox,
          phase_webhooks_and_recovery, phase_budget, phase_rate_limit, phase_restarts, phase_backup, phase_log_scan]

if __name__ == "__main__":
    only = set(sys.argv[1:])
    for ph in PHASES:
        if only and ph.__name__ not in only:
            continue
        try:
            ph()
        except Exception as exc:  # a crashed phase is reported, never silently skipped
            record(ph.__name__, "harness", "phase crashed", "FAIL", f"{type(exc).__name__}: {exc}")
    (HERE / "results.json").write_text(json.dumps(RESULTS, indent=1))
    from collections import Counter
    print("\nSUMMARY", dict(Counter(r["status"] for r in RESULTS)))
