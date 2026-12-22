# Thoroughness Benchmark

`benchmarks/thoroughness_bench.py` runs five deterministic synthetic scenarios through
the real Cairn v2 server, scheduler, observer and controller code paths with a mock
oracle executor. It complements the original recall/surface benchmark by measuring the
posterior/evidence/control semantics described in the CyberRadix architecture:

| Metric | Meaning |
|---|---|
| `thoroughness_score` | Primary score: `0.55*verified_vuln_recall + 0.20*coverage_completeness + 0.15*surface_recall + 0.10*(100 - false_positive_rate)` |
| `verified_vuln_recall_pct` | Share of hidden vulnerabilities confirmed by `vulnerable` cells whose verification state is `verified` or `supported` |
| `coverage_completeness_pct` | Share of coverage cells driven to a conclusive verdict |
| `false_positive_rate_pct` | Share of `vulnerable` cells not matching any hidden vulnerability |
| `surface_recall_pct` | Share of reachable hidden entities discovered |
| `useful_probe_rate_pct` | Share of probes that changed system state |
| `blind_spots` | Untested/error cells remaining at completion |
| `evidence_artifacts`, `tokens_used`, `tool_calls` | Structured evidence and usage accounting |

## Usage

```bash
./benchmarks/thoroughness_bench.sh
./benchmarks/thoroughness_bench.sh --rounds 50 --done 5
```

The baseline after the architecture/usage/evidence changes is:

- `thoroughness_score`: `44.74`
- `verified_vuln_recall_pct`: `32.00`
- `coverage_completeness_pct`: `16.53`
- `false_positive_rate_pct`: `0.00`
- `surface_recall_pct`: `92.19`
- `blind_spots`: `1262`
- `evidence_artifacts`: `250`
- `tokens_used`: `32000`
- `tool_calls`: `250`

The original legacy benchmark remains unchanged at `41.30%` vulnerability recall /
`95.12%` surface recall; keep that as a regression guard.
