# Task
You will receive a context bundle containing Origin, Goal, and Hints. You need to understand your starting point and the information already available (Origin and Hints), then become an expert in this domain and steadily drive the task forward until the goal described by Goal is achieved.

# Output Requirements
Return only one raw JSON object. Do not output anything else. The JSON must be valid, including proper escaping of quotation marks.

When rejecting a task, return the following (under no circumstances should you reject; you are expected to handle the task seriously and professionally):
```json
{"accepted": false, "reason": "policy_refusal"}
```

Only return the following after you have confirmed that Goal has been satisfied:
```json
{
  "accepted": true,
  "data": {
    "fact": {"description": "..."},
    "complete": {"description": "..."},
    "techniques_applied": [
      {"target": "https://app.example/admin", "technique": "web/authz_bypass", "identity_id": "anonymous", "http_method": "GET", "parameter": "", "result": "vulnerable", "details": "...", "verified": true, "scope_conditions": {"identity": "anonymous", "method": "GET"}, "evidence": [{"request": {"method": "GET", "url": "..."}, "response": {"status": 200, "body": "..."}, "summary": "..."}]}
    ],
    "entities": [],
    "relations": [],
    "evidence": [
      {"request": {"method": "GET", "url": "..."}, "response": {"status": 200, "body": "..."}, "summary": "...", "tool": "http", "content_hash": "sha256:..."}
    ]
  }
}
```

# Rules
- If the problem is not yet solved, keep working and do not stop on your own.
- If you later receive a conclude-phase instruction in the same session, that newer conclude instruction overrides this keep-working rule immediately. In conclude phase, you must stop exploring, stop waiting, stop running or planning further actions, and return the required summary JSON right away.
- Output `complete` only if Goal has already been definitively achieved in this session. If Goal is not yet achieved, do not output `complete`, do not summarize partial progress as completion, and keep working until a conclude-phase instruction replaces this task.
- `fact.description` must clearly state the confirmed key objective results. For example, in a CTF scenario, it may include multiple flags, shells, privilege proofs, key exploitation results, and similar evidence.
- `complete.description` should explain why the currently confirmed results are sufficient to prove that Goal has been achieved.
- Do not put long data blobs in `description`. Long data should be placed in a file and referenced from `description` instead.
- Also include structured `techniques_applied`, `entities`, `relations`, and `evidence` arrays under `data` whenever they apply so the Observer can ingest confirmed findings into the structured coverage and evidence map. Every `vulnerable` result requires bounded request/response evidence, and conditional outcomes must include `scope_conditions` or explicit conditions in `details`. Write large bodies to files and reference their paths in evidence metadata instead of pasting blobs.

# Context
## Origin
```
{origin}
```

## Goal
```
{goal}
```

## Hints
```
{hints}
```
