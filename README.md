# Auth51 live demo: Copilot agents vs the deployed Authority

Two agents (planner -> reviewer) share one Authority-issued execution. Each makes an
allowed read (token verified at a local resource: JWT + DPoP) and an ungranted call
(refused by the Authority at mint). The run ends by printing the Authority's own audit trace.

## Setup (once)
    # 1. In the console (app.auth51.com): create an app + an API key whose audience is copilot-demo-resource
    # 2. cp .env.example .env and fill in AUTH51_DEMO_APP, AUTH51_CLIENT_ID, AUTH51_CLIENT_SECRET
    copilot                  # sign in to GitHub Copilot once (only for --mode copilot)

## Run
    .venv/bin/python demo.py --mode stub      # scripted agents, no Copilot, safe rehearsal
    .venv/bin/python demo.py --mode copilot   # real Copilot sessions drive the agents

First run registers planner/reviewer and
assigns enforce-mode grants (cached in state/). Later runs reuse them. `DEMO_PAUSE=2` slows
the output for recording.

## Two services, one execution
`demo.py` runs the planner in `planner-service` and the reviewer in `reviewer-service` (a separate
process with its own auth51 configuration). The reviewer only learns the execution from the signed
`x-auth51-context` HTTP header. Needs an **app-scoped** API key, otherwise no execution is opened.
The previous one-process version is `demo_single_process.py`.

## Separate containers
    ./run-containers.sh        # builds one image, starts resource + reviewer, runs the planner, prints the checks
Four containers (`init` one-shot, `resource`, `reviewer`, `planner`) share only a state volume
(`state-containers/`) and talk to the **deployed** Authority over the internet. The reviewer learns the
execution only from the signed `x-auth51-context` header. Needs Docker and an app-scoped key in `.env`.
Currently the planner runs scripted (stub) agents; real Copilot inside the container needs the Copilot CLI and a
GitHub token in the image (not set up). `demo_two_process_local.py` is the previous local two-process version.
