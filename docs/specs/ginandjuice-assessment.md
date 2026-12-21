# Gin & Juice Shop assessment setup (CyberRadix v2, local models only)

Target: `https://ginandjuice.shop/` — PortSwigger's deliberately vulnerable scanner
evaluation site. Use only in an authorized environment.

## 1. Local-only model prerequisites

Both host CLIs must point at the local TensorFold OpenAI-compatible server
(`http://gx10-ec31.local:8888/v1`, model `DeepSeek-V4.1-Flash-1214`):

- **Codex profile** at `~/.codex/local-tf.config.toml`:

  ```toml
  model = "DeepSeek-V4.1-Flash-1214"
  model_provider = "local-tf"
  model_reasoning_effort = "none"
  model_verbosity = "low"
  model_context_window = 1048576
  web_search = "disabled"

  [model_providers.local-tf]
  name = "local-tf"
  base_url = "http://gx10-ec31.local:8888/v1"
  wire_api = "responses"
  experimental_bearer_token = "test"
  ```

  Select it from Cairn with worker env `CODEX_PROFILE=local-tf` (supported by the
  local Codex driver). Codex 0.179+ requires `wire_api = "responses"` and the local
  server only accepts function tools, so `web_search = "disabled"` is required.

- **Pi host config** (`~/.pi/agent/models.json`) exposes provider `local-tf` with
  base URL `http://gx10-ec31.local:8888/v1` and model
  `DeepSeek-V4.1-Flash-1214`; local mode uses it natively without API keys.

No external paid API is used. `dispatch.local.v2.ginandjuice.yaml` runs a mixed
pool of `local-codex` (priority 0, concurrency 2) and `local-pi` (priority 1,
concurrency 2), with `CODEX_PROFILE=local-tf` and `PI_REASONING_LEVEL=none`.

## 2. Origin and goal setup

Start the server:

```bash
uv run --project cairn cairn serve --host 127.0.0.1 --port 8000
```

Create the project (origin + goal):

```bash
curl -sS -X POST http://127.0.0.1:8000/projects \
  -H 'content-type: application/json' -d '{
    "title": "Gin & Juice Shop security assessment",
    "origin": "https://ginandjuice.shop/",
    "goal": "Perform an authorized security assessment of the Gin & Juice Shop at https://ginandjuice.shop/: enumerate its attack surface, identify and confirm its vulnerabilities, and demonstrate administrator access.",
    "bootstrap_enabled": false
  }'
```

`bootstrap_enabled` is not used by `dispatch_mode: "v2"`; setting it to `false`
keeps behavior explicit if the config is later switched to `hybrid`/`v1`.

Keep the planner scoped to the target and set a practical convergence threshold:

```bash
curl -sS -X PUT http://127.0.0.1:8000/projects/<PROJECT_ID>/state/policy \
  -H 'content-type: application/json' -d '{
    "scope": ["*ginandjuice.shop*"],
    "coverage_threshold": 0.8
  }'
```

Then run the dispatcher:

```bash
uv run --project cairn cairn dispatch --config dispatch.local.v2.ginandjuice.yaml
```

## 3. Why this configuration

- `dispatch_mode: "v2"` drives closed-loop coverage, observer updates, discovery
  gating, exploit chaining and completion reports.
- `coverage_threshold: 0.8` converges when the scoped coverage map is sufficiently
  explored rather than requiring 100% exhaustive probing (`1.0`).
- Planner improvements make the 50-probe budget effective: technique/target
  diminishing returns prevent priority starvation, anonymous baselines are
  concluded before identity-scoped variants, anonymous discovery is boosted,
  and exploit verification follow-ups are never diluted.
- Inconclusive probe answers (`result: error`) mark cells error but no longer count
  toward `stagnation_rounds`, so legitimate local-model limitations do not stall an
  otherwise healthy engagement.
- `scope` keeps newly discovered entities outside `ginandjuice.shop` out of the
  probe plan.
