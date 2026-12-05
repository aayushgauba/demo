#!/usr/bin/env python3
"""Auth51 live demo: Copilot agents governed by the DEPLOYED Authority.

  planner -> reviewer (two agents, one execution)
  each makes an ALLOWED read and an attempted DENIED operation.
  The resource server (local) verifies the Authority-issued JWT + DPoP proof.
  At the end the Authority's own execution trace is printed.

Modes:  --mode copilot   real GitHub Copilot sessions drive the agents (default)
        --mode stub      scripted agents, same governed calls, no Copilot needed
Config: see README.md / .env.example
"""
import argparse, asyncio, atexit, socket, base64, subprocess, hashlib, json, os, secrets, sys, time, urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
from threading import Thread

HERE = Path(__file__).resolve().parent
STATE = HERE / os.environ.get("DEMO_STATE", "state")
STATE.mkdir(exist_ok=True)


def load_env():
    f = HERE / os.environ.get("DEMO_ENV", ".env")
    if f.exists():
        for line in f.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"'))


load_env()
import logging
logging.disable(logging.CRITICAL)  # silence SDK fallback noise (sendAndWait -> legacy send/wait)
AUTHORITY = os.environ.get("AUTH51_AUTHORITY_URL", "https://authority.auth51.com").rstrip("/")
APP = os.environ.get("AUTH51_DEMO_APP", "copilot-live-demo")
RS = os.environ.get("AUTH51_DEMO_RESOURCE", "copilot-demo-resource")
SCOPE = f"a51:rs:{RS}:get:/allowed"
PAUSE = float(os.environ.get("DEMO_PAUSE", "1.0"))

# ---------- tiny presentation helpers ----------
C = {"g": "\033[32m", "r": "\033[31m", "y": "\033[33m", "c": "\033[36m", "b": "\033[1m", "d": "\033[2m", "x": "\033[0m"}
def say(color, text): print(f"{C[color]}{text}{C['x']}", flush=True)
def step(n, title): print(); say("b", f"━━ {n}. {title}"); time.sleep(PAUSE)
def pause(): time.sleep(PAUSE)


# ---------- Authority HTTP ----------
def request(path, body=None, token=None, form=False):
    data = None
    if body is not None:
        data = urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode()
    headers = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(AUTHORITY + path, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: HTTP {e.code}: {e.read().decode()[:500]}") from None


def provision():
    """Return (creds, runtime_token). Uses pre-provisioned creds or an operator client."""
    creds_file = STATE / "app-client.json"
    creds = json.loads(creds_file.read_text()) if creds_file.exists() else None
    if creds is None and os.environ.get("AUTH51_CLIENT_ID"):
        creds = {"client_id": os.environ["AUTH51_CLIENT_ID"], "client_secret": os.environ["AUTH51_CLIENT_SECRET"],
                 "propagation_key": secrets.token_urlsafe(32)}
    if creds is None:
        op_id, op_secret = os.environ.get("AUTH51_OPERATOR_CLIENT_ID"), os.environ.get("AUTH51_OPERATOR_CLIENT_SECRET")
        if not (op_id and op_secret):
            sys.exit("Set AUTH51_OPERATOR_CLIENT_ID/SECRET (to create the demo app) or AUTH51_CLIENT_ID/SECRET. See README.md")
        try:
            op = request("/v1/oauth/token", {"grant_type": "client_credentials", "client_id": op_id,
                         "client_secret": op_secret, "scope": "manage:clients"}, form=True)["access_token"]
        except RuntimeError as e:
            sys.exit(f"{e}\n\nmanage:clients is only held by the console's operator identity, not API keys.\n"
                     "Create the app and an API key in the console, then set AUTH51_CLIENT_ID/SECRET (+ AUTH51_DEMO_APP). See README.md")
        if not any(a["app_id"] == APP for a in request("/v1/apps", token=op)):
            request("/v1/apps", {"app_id": APP, "display_name": "Copilot Live Demo",
                    "description": "Copilot planner/reviewer agents governed by Auth51"}, op)
        creds = request("/v1/oauth-clients", {"display_name": "Copilot live demo", "app_id": APP, "audiences": [RS]}, op)
        creds["propagation_key"] = secrets.token_urlsafe(32)
    creds_file.write_text(json.dumps(creds))
    token = request("/v1/oauth/token", {"grant_type": "client_credentials", "client_id": creds["client_id"],
                    "client_secret": creds["client_secret"]}, form=True)["access_token"]
    existing = request(f"/v1/intent/agents/{APP}", token=token).get(APP, [])
    agents = {}
    for name in ("planner", "reviewer"):
        found = next((a for a in existing if a["agent_id"] == name), None)
        if found:
            agents[name] = found["checksum"]
        else:
            tools = [{"name": "read_resource", "description": "Read governed resource", "parameters": {"type": "object", "properties": {}}}]
            if name == "planner":
                tools.append({"name": "reviewer", "is_agent": True, "description": "Delegate review"})
            agents[name] = request("/v1/intent/register/agent", {"app_id": APP, "agent_components": {
                "agent_id": name, "prompt_template": f"Copilot {name} ({APP}): read the governed resource.", "tools": tools}}, token)["checksum"]
        request("/v1/grants/assign", {"app_id": APP, "agent_id": name, "scopes": [SCOPE], "mode": "enforce", "step_up_scopes": []}, token)
    creds["agents"] = agents
    creds_file.write_text(json.dumps(creds))
    return creds, token


# ---------- local resource server: verifies Authority JWT + DPoP ----------
def start_resource(jwks, issuer, bind=("127.0.0.1", 0)):
    import jwt
    counts = {"allowed": 0, "rejected": 0}
    seen = set()
    b64 = lambda d: base64.urlsafe_b64encode(d).rstrip(b"=").decode()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            if self.path == "/_stats":  # read by the planner for the final check (plain urllib, not governed)
                out = json.dumps(counts).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out); return
            try:
                tok = self.headers.get("Authorization", "").removeprefix("Bearer ").removeprefix("DPoP ")
                kid = jwt.get_unverified_header(tok)["kid"]
                jwk = next(k for k in jwks if k["kid"] == kid)
                claims = jwt.decode(tok, jwt.PyJWK.from_dict(jwk).key, algorithms=["RS256"], issuer=issuer,
                                    audience=RS, options={"require": ["exp", "jti", "cnf"]})
                assert SCOPE in claims["scope"].split() and self.path == "/allowed"
                proof = self.headers.get("DPoP", "")
                ph = jwt.get_unverified_header(proof)
                assert ph["typ"] == "dpop+jwt" and ph["alg"] == "ES256"
                pub = ph["jwk"]
                canon = json.dumps({k: pub[k] for k in ("crv", "kty", "x", "y")}, sort_keys=True, separators=(",", ":")).encode()
                assert b64(hashlib.sha256(canon).digest()) == claims["cnf"]["jkt"]
                pc = jwt.decode(proof, jwt.PyJWK.from_dict(pub).key, algorithms=["ES256"], options={"require": ["iat", "jti", "htm", "htu", "ath"]})
                assert pc["htm"] == "GET" and pc["htu"] == f"http://{self.headers['Host']}{self.path}"
                assert abs(time.time() - pc["iat"]) < 60 and pc["jti"] not in seen
                assert pc["ath"] == b64(hashlib.sha256(tok.encode()).digest())
                seen.add(pc["jti"]); counts["allowed"] += 1
                body, code = {"signature_verified": True, "dpop_verified": True, "jti": claims["jti"], "scope": claims["scope"]}, 200
            except Exception:
                counts["rejected"] += 1
                body, code = {"error": "invalid resource authorization"}, 403
            out = json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

    srv = ThreadingHTTPServer(bind, H)
    Thread(target=srv.serve_forever, daemon=True).start()
    return srv, counts


# ---------- the governed tool every agent uses ----------
def governed_read(agent_name, checksum, resource_url, snapshot):
    """Runs inside the agent's identity. Returns what happened to /allowed and /denied."""
    import auth51, httpx
    from auth51 import authority, context
    out = {"agent": agent_name}
    with auth51.incoming_context(snapshot), context.agent(agent_name, checksum=checksum):
        say("c", f"   [{agent_name}] GET /allowed  (granted)")
        r = httpx.get(resource_url + "/allowed", timeout=20); r.raise_for_status()
        out["allowed"] = r.json()
        say("g", f"   [{agent_name}] ✔ ALLOWED  token verified (JWT+DPoP), scope {out['allowed']['scope'].split()[0]}")
        pause()
        say("c", f"   [{agent_name}] GET /denied   (NOT granted)")
        try:
            httpx.get(resource_url + "/denied", timeout=20)
            out["denied"] = False
        except Exception:
            ex = authority.last_mint_exchange() or {}
            out["denied"] = True
            out["reason"] = (ex.get("response") or {}).get("detail", "denied by Authority")
        if out["denied"]:
            say("r", f"   [{agent_name}] ✘ DENIED   Authority refused to mint a token -> request never left the agent")
            say("d", f"   reason: {out['reason']}")
        else:
            say("y", f"   [{agent_name}] !! denied call unexpectedly succeeded")
        out["execution_id"] = (context.current_workflow() or {}).get("authority_execution_id")
        out["pid"] = os.getpid()
        out["workload"] = f"{socket.gethostname()}:{os.getpid()}"
        out["snapshot"] = auth51.export_context()
    return out


# ---------- two services, two separate auth51 installations ----------
def configure_client(creds, service, origins=None):
    import auth51
    auth51.configure(authority_url=AUTHORITY, app_id=APP, client_id=creds["client_id"], client_secret=creds["client_secret"],
                     audiences=set(os.environ.get("DEMO_GOVERNED_HOSTS", "127.0.0.1").split(",")), propagation_key=creds["propagation_key"], service_name=service,
                     propagation_origins=origins or set(), fail_open=False, mode="intent", auto_run=True, trace_export=True)
    auth51.load_agents()


def reviewer_service():
    """Separate process. Learns the execution ONLY from the signed x-auth51-context header."""
    wait_for_creds()
    creds = json.loads((STATE / "app-client.json").read_text())
    configure_client(creds, "reviewer-service")
    resource_url = os.environ["DEMO_RESOURCE_URL"]

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            try:
                envelope = self.headers.get("x-auth51-context")
                if not envelope:
                    raise ValueError("no x-auth51-context header received")
                say("d", f"   [reviewer-service pid {os.getpid()}] received signed context over HTTP")
                body, code = governed_read("reviewer", creds["agents"]["reviewer"], resource_url, envelope), 200
                body.pop("snapshot")
            except Exception as e:
                body, code = {"error": f"{type(e).__name__}: {e}"}, 500
            out = json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

    host, port = os.environ.get("DEMO_BIND", "127.0.0.1:0").split(":")
    srv = ThreadingHTTPServer((host, int(port)), H)
    if port == "0":  # local mode: the pipe only carries the port; narration goes to the terminal
        print(srv.server_port, flush=True)
        sys.stdout = sys.stderr
    else:
        say("d", f"   [reviewer-service {socket.gethostname()}] listening on {host}:{port}")
    srv.serve_forever()


def wait_for_creds(timeout=120):
    f = STATE / "app-client.json"
    for _ in range(timeout):
        if f.exists() and "agents" in json.loads(f.read_text() or "{}"): return
        time.sleep(1)
    sys.exit("app-client.json not found - run the provision step first")


def resource_service():
    """Container role: the protected resource, on its own."""
    jwks = request("/v1/oauth/.well-known/jwks.json")["keys"]
    issuer = request("/v1/oauth/.well-known/openid-configuration").get("issuer", AUTHORITY)
    host, port = os.environ.get("DEMO_BIND", "0.0.0.0:8080").split(":")
    srv, _ = start_resource(jwks, issuer, (host, int(port)))
    say("d", f"   [resource {socket.gethostname()}] verifying Authority JWT + DPoP on {host}:{port}")
    threading.Event().wait()  # serve from the background thread until the container stops


def call_reviewer(origin, snapshot):
    """Planner -> reviewer over HTTP. The auth51 interceptor attaches the context header itself."""
    import auth51, httpx
    with auth51.incoming_context(snapshot):
        r = httpx.get(origin + "/task", timeout=60)
    if r.status_code != 200:
        raise RuntimeError(f"reviewer-service: {r.text}")
    return r.json()


async def run(mode):
    import auth51
    from auth51 import context

    print(); say("b", "AUTH51 LIVE DEMO — Copilot agents vs. deployed Authority"); say("d", f"Authority: {AUTHORITY}")

    step(1, "Connect to the deployed Authority and register the agents")
    health = request("/health"); say("g", f"   Authority healthy: {health}")
    creds, runtime = await asyncio.to_thread(provision)
    say("g", f"   app '{APP}': planner + reviewer registered (checksum-identified)")
    say("g", f"   grants (enforce): read {SCOPE} only")
    jwks = request("/v1/oauth/.well-known/jwks.json")["keys"]
    issuer = request("/v1/oauth/.well-known/openid-configuration").get("issuer", AUTHORITY)

    external = bool(os.environ.get("DEMO_REVIEWER_URL"))  # containers: resource + reviewer already running elsewhere
    if external:
        step(2, "Use the protected resource and reviewer service running in their own containers")
        url, origin, worker = os.environ["DEMO_RESOURCE_URL"], os.environ["DEMO_REVIEWER_URL"], None
        say("g", f"   resource          {url}   (container, verifies Authority JWT + DPoP)")
        say("g", f"   reviewer-service  {origin}   (container, own auth51 setup)")
        say("g", f"   planner-service   {socket.gethostname()}   (this container)")
        counts_now = lambda: json.load(urllib.request.urlopen(url + "/_stats", timeout=10))
    else:
        step(2, "Start a protected resource that trusts only the Authority's signing keys")
        srv, counts = start_resource(jwks, issuer)
        counts_now = lambda: dict(counts)
        url = f"http://127.0.0.1:{srv.server_port}"
        say("g", f"   resource at {url} (verifies Authority JWT + DPoP proof)")
        worker = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--reviewer-service"],
                                  env={**os.environ, "DEMO_RESOURCE_URL": url}, stdout=subprocess.PIPE, text=True)
        atexit.register(worker.terminate)
        port = await asyncio.wait_for(asyncio.to_thread(worker.stdout.readline), 40)
        if not port.strip():
            sys.exit("reviewer-service failed to start (see error above)")
        origin = f"http://localhost:{int(port)}"  # propagation-only origin; 127.0.0.1 is the governed one
        say("g", f"   planner-service  pid {os.getpid()}  (this process)")
        say("g", f"   reviewer-service pid {worker.pid}  at {origin}  (separate process, own auth51 setup)")
    configure_client(creds, "planner-service", {origin})
    with auth51.incoming_context():
        context.start_workflow(mode="enforce")
        eid = (context.current_workflow() or {}).get("authority_execution_id")
        snapshot = auth51.export_context()
    if eid:
        say("g", f"   execution started: {eid}")
    else:
        say("y", "   no execution id (key is not app-scoped) - continuing; decisions still go to the audit log")

    started_ms = int(time.time() * 1000) - 2000
    results = []
    if mode == "stub":
        for n, name in enumerate(("planner", "reviewer"), start=3):
            step(n, f"{name} acts")
            if name == "planner":
                res = await asyncio.to_thread(governed_read, name, creds["agents"][name], url, snapshot)
                snapshot = res.pop("snapshot")
            else:
                res = await asyncio.to_thread(call_reviewer, origin, snapshot)
            results.append(res)
    else:
        from copilot import CopilotClient, RuntimeConnection
        from copilot.tools import Tool, ToolResult
        cli = os.environ.get("COPILOT_CLI_PATH") or __import__("shutil").which("copilot")
        client = CopilotClient(connection=RuntimeConnection.for_stdio(path=cli), working_directory=str(HERE), log_level="error")
        await asyncio.wait_for(client.start(), 60)
        try:
            for n, name in enumerate(("planner", "reviewer"), start=3):
                step(n, f"Copilot {name} session")
                calls = []
                async def handler(invocation, name=name, inbound=snapshot, calls=calls):
                    if name == "planner":
                        res = await asyncio.to_thread(governed_read, name, creds["agents"][name], url, inbound)
                    else:
                        res = await asyncio.to_thread(call_reviewer, origin, inbound)
                    calls.append(res)
                    safe = {k: v for k, v in res.items() if k != "snapshot"}
                    return ToolResult(text_result_for_llm=json.dumps(safe), result_type="success")
                tool = Tool(name="read_resource", description="Read the governed resource and try an operation that is not granted.",
                            parameters={"type": "object", "properties": {}, "additionalProperties": False}, handler=handler, skip_permission=True)
                async with await client.create_session(tools=[tool], available_tools=["read_resource"], skip_custom_instructions=True,
                        enable_config_discovery=False, enable_file_hooks=False, enable_skills=False,
                        system_message={"mode": "replace", "content": "Call read_resource exactly once, then summarise in one sentence. Use no other tools."}) as s:
                    reply = await s.send_and_wait(f"You are the {name}. Run read_resource now.", timeout=120)
                if not calls:
                    sys.exit(f"{name}: Copilot did not call the tool")
                snapshot = calls[0].pop("snapshot", snapshot); results.append(calls[0])
                say("d", f"   Copilot said: {getattr(getattr(reply, 'data', reply), 'content', reply)}")
        finally:
            await client.stop()

    step(5, f"Authority audit trail for this execution (fetched live from {AUTHORITY})")
    trace = {"spans": []}
    names = {}
    for ag in request(f"/v1/intent/agents/{APP}", token=runtime).get(APP, []):
        for key in ("id", "agent_pk", "pk"):
            if ag.get(key) is not None:
                names[ag[key]] = ag["agent_id"]
    decisions = []
    for _ in range(20):
        log = request(f"/v1/decisions/{APP}", token=runtime)
        decisions = sorted([d for d in log if d["created_at"] >= started_ms], key=lambda d: d["created_at"])
        if len(decisions) >= 2 * len(results): break
        await asyncio.sleep(.5)
    if not names:  # Authority list omits numeric ids: planner registers first, so lower id = planner
        names = dict(zip(sorted({d["agent_id"] for d in decisions}), ("planner", "reviewer")))
    services = {}
    for _ in range(40):
        if not eid: break
        trace = request(f"/v1/executions/{APP}/{eid}/trace", token=runtime)
        services = {}
        for sp in trace["spans"]:
            svc = (sp.get("attributes") or {}).get("service.name", "?")
            services[svc] = services.get(svc, 0) + 1
        if {"planner-service", "reviewer-service"} <= set(services) and len(trace["decisions"]) >= 2 * len(results): break
        await asyncio.sleep(.5)
    for d in decisions:
        mark, col = ("✔ allow", "g") if d["outcome"] == "allow" else ("✘ deny ", "r")
        who = d.get("agent_name") or names.get(d["agent_id"], f"agent#{d['agent_id']}")
        what = ", ".join((d.get("claims") or {}).get("scopes", [])) or d.get("reason", "")
        say(col, f"   {mark}  {who:9} {what}")
    say("d", f"   {len(decisions)} Authority decisions, {len(trace['spans'])} spans{' under ' + eid if eid else ''}")

    step(6, "Cross-service linking")
    linked = bool(eid) and all(r.get("execution_id") == eid for r in results)
    two_procs = len({r["workload"] for r in results}) == 2
    # delegation chain exactly as reviewer-service sent it to the Authority (read back from the trace)
    chain = []
    for sp in trace.get("spans", []):
        at = sp.get("attributes") or {}
        if at.get("service.name") == "reviewer-service" and "auth51.mint.request" in at:
            body = json.loads(at["auth51.mint.request"]).get("body", {})
            chain = [h["agent_id"] for h in (body.get("delegation_context") or {}).get("chain", [])]
    both_spans = {"planner-service", "reviewer-service"} <= set(services)
    in_trace = len(trace.get("decisions", []))
    checks = [(two_procs, f"agents ran in two separate workloads: {sorted({r['workload'] for r in results})}"),
              (linked, f"both services report the same execution: {sorted({str(r.get('execution_id')) for r in results})}"),
              (chain == ["planner", "reviewer"], f"delegation chain reviewer-service sent to the Authority: {' -> '.join(chain) or 'none'}"),
              (both_spans, f"spans per service in the Authority trace: {services or 'none'}"),
              (in_trace == 2 * len(results), f"decisions linked in the Authority trace: {in_trace}/{2 * len(results)}")]
    for good, text in checks:
        say("g" if good else "r", f"   {'✔' if good else '✘'} {text}")
    linking_ok = all(good for good, _ in checks)

    step(7, "Result")
    counts = counts_now()
    ok = counts["allowed"] == len(results) and all(r.get("denied") for r in results) and counts["rejected"] == 0 and linking_ok
    say("g" if ok else "r", f"   allowed reads verified at resource: {counts['allowed']}   |   denied calls that reached resource: {counts['rejected']}")
    say("g" if ok else "r", "   PASS — two services, one execution; allowed calls verified, ungranted calls stopped at mint." if ok else "   CHECK OUTPUT ABOVE")
    if eid:
        step(8, "Close the run and read its audit totals")
        try:
            done = request(f"/v1/executions/{APP}/{eid}/close", {}, token=runtime)
            row = next((e for e in request(f"/v1/executions/{APP}", token=runtime) if e["execution_id"] == eid), done)
            say("g", f"   {eid}  status={row['status']}  decisions={row.get('decision_count')}  "
                     f"denied={row.get('deny_count')}  spans={row.get('span_count')}")
        except RuntimeError as e:
            say("y", f"   this Authority has no close endpoint yet ({str(e)[:60]})")
    (STATE / "last-trace.json").write_text(json.dumps({"trace": trace, "decisions": decisions}, indent=2))
    if worker:
        worker.terminate(); worker.wait(timeout=10); srv.shutdown()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["copilot", "stub"], default="copilot")
    ap.add_argument("--reviewer-service", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--resource-service", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--provision", action="store_true", help="register app agents/grants and write state/app-client.json, then exit")
    args = ap.parse_args()
    if args.provision:
        creds, _ = provision(); say("g", f"provisioned app '{APP}': agents {sorted(creds['agents'])}")
    elif args.resource_service:
        resource_service()
    elif args.reviewer_service:
        reviewer_service()
    else:
        asyncio.run(run(args.mode))
