#!/usr/bin/env python3
"""Deterministic benchmark for CyberRadix v2 controller/observer quality.

Runs three synthetic hidden-world scenarios through the real v2 server, scheduler,
prompt rendering, observer and controller code paths, while replacing only the LLM
worker process with a deterministic oracle simulator. Every scenario gets a 50-probe
budget (same budget as the live 50-round benchmark).
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HERE = REPO / ".auto" / "bench"
sys.path.insert(0, str(HERE))

import requests  # noqa: E402
import yaml  # noqa: E402

import world as world_mod  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_server(base: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            r = requests.get(f"{base}/settings", timeout=2)
            if r.ok:
                return
        except Exception as exc:  # noqa: BLE001
            last = exc
        time.sleep(0.2)
    raise RuntimeError(f"server did not become ready: {last}")


def parse_probe_prompt(prompt: str) -> tuple[dict, str, dict]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in prompt.splitlines():
        if line.startswith("## "):
            current = line[3:].strip()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    target = json.loads("\n".join(sections["Target"]).strip())
    technique = "\n".join(sections["Technique"]).strip()
    known_raw = "\n".join(sections.get("Known State Around The Target", [])).strip()
    known = json.loads(known_raw) if known_raw else {}
    return target, technique, known


class WorldSimulator:
    def __init__(self, world: dict):
        self.world = world
        self.vulns_by_key: dict[tuple, list[dict]] = {}
        for vuln in world["vulns"]:
            key = (
                vuln["target_type"],
                vuln["target_name"],
                vuln["technique"],
                vuln.get("http_method", ""),
                vuln.get("parameter", ""),
            )
            self.vulns_by_key.setdefault(key, []).append(vuln)
        self.calls = 0

    def handle(self, prompt: str, phase: str) -> dict:
        if phase != "probe_execute":
            return {
                "accepted": True,
                "data": {
                    "description": "simulated conclude: no additional confirmed findings",
                    "techniques_applied": [],
                    "entities": [],
                    "relations": [],
                },
            }
        target, technique, known = parse_probe_prompt(prompt)
        scope = known.get("active_scope") or {}
        identity_id = scope.get("identity_id") or "anonymous"
        http_method = scope.get("http_method") or ""
        parameter = scope.get("parameter") or ""
        active_identity = known.get("active_identity") or {"id": identity_id}
        if identity_id == "anonymous":
            identity_key = "anonymous"
        else:
            identity_key = active_identity.get("name") or identity_id
        self.calls += 1

        key = (target["type"], target["name"], technique, http_method, parameter)
        matches = [
            v
            for v in self.vulns_by_key.get(key, [])
            if v["identity"] in (identity_key, "*")
        ]
        entities: list[dict] = []
        relations: list[dict] = []
        if matches:
            vuln = matches[0]
            result = "vulnerable"
            details = vuln.get("details", "confirmed vulnerability")
            entities.extend(vuln.get("reveals", []))
            relations.extend(vuln.get("relations", []))
        else:
            result = "not_vulnerable"
            details = f"No {technique} finding for the tested scope."

        disc_key = (target["type"], target["name"], technique)
        discovered = self.world["discoveries"].get(disc_key, [])
        if discovered:
            entities.extend(discovered)
            relations.extend(self.world["relations"].get(disc_key, []))
            if result == "not_vulnerable":
                details = f"Discovered {len(discovered)} entity(ies) via {technique}."

        # Deduplicate entities/relations by key.
        dedup_entities: dict[tuple, dict] = {}
        for ent in entities:
            dedup_entities[(ent.get("type"), ent.get("name"))] = ent
        dedup_relations: dict[tuple, dict] = {}
        for rel in relations:
            fr, to = rel.get("from", {}), rel.get("to", {})
            dedup_relations[(fr.get("type"), fr.get("name"), to.get("type"), to.get("name"), rel.get("relation_type"))] = rel

        request_url = target["name"] if str(target["name"]).startswith(("http://", "https://")) else f"https://sim.test/{target['name']}"
        evidence_record = {
            "kind": "http",
            "request": {
                "method": http_method or "GET",
                "url": request_url if not http_method or http_method == "GET" else request_url,
            },
            "response": {
                "status": 200 if result == "vulnerable" else 404,
                "body": details[:400],
            },
            "summary": details[:400],
            "tool": "sim-oracle",
            "verdict": result,
        }
        payload = {
            "accepted": True,
            "data": {
                "description": details,
                "techniques_applied": [
                    {
                        "target": target["id"],
                        "technique": technique,
                        "identity_id": identity_id,
                        "http_method": http_method,
                        "parameter": parameter,
                        "result": result,
                        "details": details,
                        "verified": True,
                        "scope_conditions": {
                            "identity_id": identity_id,
                            "http_method": http_method,
                            "parameter": parameter,
                        },
                        "evidence": [evidence_record],
                    }
                ],
                "entities": list(dedup_entities.values()),
                "relations": list(dedup_relations.values()),
                "evidence": [evidence_record],
                "follow_up_suggestions": [],
            },
        }
        return payload


def snapshot(client, project_id: str):
    state = client.get_system_state(project_id)
    entities = {
        e.id: (e.entity_type, e.name, json.dumps(e.attributes, sort_keys=True))
        for e in state.entities
    }
    relations = {(r.from_entity_id, r.to_entity_id, r.relation_type) for r in state.relations}
    coverage = {
        (c.target_entity_id, c.technique, c.identity_id, c.http_method, c.parameter): c.status
        for c in state.coverage
    }
    return entities, relations, coverage


def make_config(port: int, workspace: Path) -> dict:
    return {
        "server": f"http://127.0.0.1:{port}",
        "runtime": {
            "execution": "local",
            "worker_healthcheck": "disabled",
            "dispatch_mode": "v2",
            "observer_enabled": True,
            "controller": {"coverage_threshold": 1.0, "stagnation_rounds": 5},
            "max_workers": 1,
            "max_running_projects": 1,
            "max_project_workers": 1,
            "interval": 1,
            "healthcheck_timeout": 5,
            "prompt_group": "default",
        },
        "tasks": {
            "bootstrap": {"timeout": 5, "conclude_timeout": 5},
            "reason": {"timeout": 5, "max_intents": 2},
            "explore": {"timeout": 5, "conclude_timeout": 5},
            "probe": {"timeout": 5, "conclude_timeout": 5},
        },
        "local": {"workspace_root": str(workspace), "completed_action": "keep"},
        "workers": [
            {
                "name": "sim-worker",
                "type": "mock",
                "task_types": ["probe"],
                "max_running": 1,
                "priority": 0,
            }
        ],
    }


def _cell_matches_vuln(world: dict, entities_by_id: dict, cell) -> str | None:
    target = entities_by_id.get(cell.target_entity_id)
    if target is None:
        return None
    if cell.identity_id == "anonymous":
        identity_key = "anonymous"
    else:
        ident = entities_by_id.get(cell.identity_id)
        identity_key = ident.name if ident is not None else cell.identity_id
    for vuln in world["vulns"]:
        if (
            vuln["target_type"] == target.entity_type
            and vuln["target_name"] == target.name
            and vuln["technique"] == cell.technique
            and vuln.get("http_method", "") == cell.http_method
            and vuln.get("parameter", "") == cell.parameter
            and vuln["identity"] in (identity_key, "*")
        ):
            return vuln["id"]
    return None


def match_confirmed_vulns(world: dict, state, *, verified_only: bool = False) -> set[str]:
    entities_by_id = {e.id: e for e in state.entities}
    confirmed: set[str] = set()
    for cell in state.coverage:
        if cell.status != "vulnerable":
            continue
        if verified_only and getattr(cell, "verification", "unverified") not in ("verified", "supported"):
            continue
        matched = _cell_matches_vuln(world, entities_by_id, cell)
        if matched is not None:
            confirmed.add(matched)
    return confirmed


def count_false_positive_vulnerable_cells(world: dict, state) -> int:
    entities_by_id = {e.id: e for e in state.entities}
    false_positives = 0
    for cell in state.coverage:
        if cell.status != "vulnerable":
            continue
        if _cell_matches_vuln(world, entities_by_id, cell) is None:
            false_positives += 1
    return false_positives


def run_scenario(base: str, config_path: Path, world: dict, max_rounds: int) -> dict:
    from cairn.dispatcher.scheduler.loop import DispatcherLoop
    from cairn.dispatcher.runtime.process import ProcessResult
    from cairn.dispatcher.tasks import probe as probe_mod

    resp = requests.post(
        f"{base}/projects",
        json={
            "title": world["name"],
            "origin": world["origin"],
            "goal": "Assess the target for vulnerabilities and attack-surface coverage.",
            "bootstrap_enabled": True,
        },
        timeout=10,
    )
    resp.raise_for_status()
    project_id = resp.json()["project"]["id"]

    sim = WorldSimulator(world)
    original_run_worker = probe_mod.run_worker_process

    def simulated_run_worker(container_manager, container_name, worker, argv, *, phase, timeout_seconds, lease=None, cancellation=None):
        prompt = argv[-1]
        payload = sim.handle(prompt, phase)
        return ProcessResult(
            returncode=0,
            stdout=json.dumps(payload, ensure_ascii=False),
            stderr="tokens used\n128\n",
            timed_out=False,
            cancelled=False,
            cancel_reason=None,
        )

    probe_mod.run_worker_process = simulated_run_worker
    loop = DispatcherLoop(config_path)
    rounds = 0
    useful = 0
    idle = 0
    started = time.time()
    try:
        loop.run_startup_healthchecks()
        while rounds < max_rounds:
            loop._reap_futures()
            summaries = loop.client.list_projects()
            loop._initialize_reason_checkpoints(summaries)
            loop._refresh_runtime_projects(summaries)
            loop._cancel_inactive_tasks(summaries)
            loop._queue_container_cleanups(summaries)
            active = [s for s in summaries if s.status == "active"]
            if not active:
                break
            if not loop.futures:
                before = snapshot(loop.client, project_id)
                before_futures = set(loop.futures)
                loop._dispatch_available(summaries)
                new_futures = [f for f in loop.futures if f not in before_futures]
                if not new_futures:
                    idle += 1
                    if idle >= 4:
                        break
                    continue
                idle = 0
                rounds += len(new_futures)
                dispatched = []
                for fut in new_futures:
                    task = loop.futures.get(fut)
                    if task is not None:
                        dispatched.append(getattr(task, "probe", None))
                for fut in new_futures:
                    fut.result()
                loop._reap_futures()
                after = snapshot(loop.client, project_id)
                if after != before:
                    useful += len(new_futures)
                if os.environ.get("SIM_VERBOSE"):
                    print(f"  round {rounds} dispatched={dispatched} changed={after != before}", flush=True)
            else:
                for fut in list(loop.futures):
                    fut.result()
                loop._reap_futures()
        # final state
        state = loop.client.get_system_state(project_id)
        detail = loop.client.get_project(project_id)
        try:
            evidence_count = len(loop.client.list_evidence(project_id, limit=500))
            budget = loop.client.get_budget(project_id)
        except Exception:
            evidence_count = sum(1 for c in state.coverage if getattr(c, "evidence_ids", []))
            budget = None
    finally:
        loop.close()
        probe_mod.run_worker_process = original_run_worker
        try:
            requests.delete(f"{base}/projects/{project_id}", timeout=5)
        except Exception:
            pass

    confirmed = match_confirmed_vulns(world, state)
    verified_confirmed = match_confirmed_vulns(world, state, verified_only=True)
    false_positive_cells = count_false_positive_vulnerable_cells(world, state)
    world_entities = {
        (etype, name)
        for etype, mapping in world["entities"].items()
        for name in mapping
    }
    found_entities = {(e.entity_type, e.name) for e in state.entities} & world_entities
    if os.environ.get("SIM_DETAILS"):
        print(f"  DETAIL {world['name']} confirmed={sorted(confirmed)}")
        for v in world["vulns"]:
            mark = "HIT" if v["id"] in confirmed else "MISS"
            print(
                "   ", mark, v["id"], v["target_type"], v["target_name"], v["technique"],
                f"identity={v['identity']}", f"method={v.get('http_method','') or '*'}",
                f"param={v.get('parameter','') or '*'}",
            )
    vulnerable_cells = [c for c in state.coverage if c.status == "vulnerable"]
    conclusive = sum(1 for c in state.coverage if c.status in ("vulnerable", "not_vulnerable"))
    total_cells = len(state.coverage)
    coverage_completeness = 100.0 * conclusive / total_cells if total_cells else 0.0
    verified_vuln_recall = (
        100.0 * len(verified_confirmed) / len(world["vulns"]) if world["vulns"] else 0.0
    )
    vuln_recall = 100.0 * len(confirmed) / len(world["vulns"]) if world["vulns"] else 0.0
    surface_recall = 100.0 * len(found_entities) / len(world_entities) if world_entities else 0.0
    false_positive_rate = (
        100.0 * false_positive_cells / len(vulnerable_cells) if vulnerable_cells else 0.0
    )
    useful_rate = 100.0 * useful / rounds if rounds else 0.0
    thoroughness_score = round(
        0.55 * verified_vuln_recall
        + 0.20 * coverage_completeness
        + 0.15 * surface_recall
        + 0.10 * (100.0 - false_positive_rate),
        2,
    )
    counts = {
        "rounds": rounds,
        "useful_rounds": useful,
        "confirmed_vulns": len(confirmed),
        "verified_confirmed_vulns": len(verified_confirmed),
        "total_vulns": len(world["vulns"]),
        "false_positive_vulnerable_cells": false_positive_cells,
        "false_positive_rate_pct": round(false_positive_rate, 2),
        "surface_found": len(found_entities),
        "surface_total": len(world_entities),
        "errors": sum(1 for c in state.coverage if c.status == "error"),
        "conclusive": conclusive,
        "cells": total_cells,
        "blind_spot_count": sum(
            1 for c in state.coverage if c.status in ("untested", "error")
        ),
        "coverage_completeness_pct": round(coverage_completeness, 2),
        "verified_vuln_recall_pct": round(verified_vuln_recall, 2),
        "vuln_recall_pct": round(vuln_recall, 2),
        "surface_recall_pct": round(surface_recall, 2),
        "useful_probe_rate_pct": round(useful_rate, 2),
        "evidence_artifacts": evidence_count,
        "tokens_used": budget.tokens_used if budget is not None else 0,
        "tool_calls": budget.tool_calls if budget is not None else 0,
        "thoroughness_score": thoroughness_score,
        "status": detail.project.status,
        "wall_seconds": round(time.time() - started, 2),
    }
    return counts


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=50)
    parser.add_argument("--done", type=int, default=5)  # max scenarios to run
    parser.add_argument("--json-out", default="")
    args = parser.parse_args()

    started = time.time()
    tmpdir = Path(tempfile.mkdtemp(prefix="cairn-sim-"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    db_path = tmpdir / "cairn.db"
    config_path = tmpdir / "dispatch.yaml"
    config_path.write_text(yaml.safe_dump(make_config(port, tmpdir / "workspace")), encoding="utf-8")

    src = str(REPO / "cairn" / "src")
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{src}:{env.get('PYTHONPATH', '')}"
    server_code = (
        "from pathlib import Path\n"
        "from cairn.server import db\n"
        f"db.configure(Path({str(db_path)!r}))\n"
        "from cairn.server.app import app\n"
        "import uvicorn\n"
        f"uvicorn.run(app, host='127.0.0.1', port={port}, log_level='error', access_log=False)\n"
    )
    server = subprocess.Popen(
        [sys.executable, "-c", server_code],
        env=env,
        cwd=str(REPO),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_server(base)
        scenarios = [
            world_mod.make_web_world(1013, name="thorough-web-a"),
            world_mod.make_web_world(
                2027,
                name="thorough-web-identity",
                path_origin=True,
                identity_heavy=True,
            ),
            world_mod.make_network_world(3031, name="thorough-network"),
            world_mod.make_web_world(4049, name="thorough-web-extra"),
            world_mod.make_network_world(5051, name="thorough-network-extra"),
        ][: args.done]
        results = []
        for scen in scenarios:
            counts = run_scenario(base, config_path, scen, args.rounds)
            counts["name"] = scen["name"]
            results.append(counts)
            print(
                f"scenario {scen['name']}: rounds={counts['rounds']} "
                f"verified_vulns={counts['verified_confirmed_vulns']}/{counts['total_vulns']} "
                f"all_vulns={counts['confirmed_vulns']}/{counts['total_vulns']} "
                f"entities={counts['surface_found']}/{counts['surface_total']} "
                f"completeness={counts['coverage_completeness_pct']:.1f}% "
                f"false_positives={counts['false_positive_vulnerable_cells']} "
                f"evidence={counts['evidence_artifacts']} score={counts['thoroughness_score']:.2f}",
                flush=True,
            )

        total_vulns = sum(r["total_vulns"] for r in results)
        verified_confirmed = sum(r["verified_confirmed_vulns"] for r in results)
        total_surface = sum(r["surface_total"] for r in results)
        found_surface = sum(r["surface_found"] for r in results)
        total_cells = sum(r["cells"] for r in results)
        conclusive_cells = sum(r["conclusive"] for r in results)
        vulnerable_cells = sum(
            r["confirmed_vulns"] + r["false_positive_vulnerable_cells"] for r in results
        )
        false_positive_cells = sum(r["false_positive_vulnerable_cells"] for r in results)
        blind_spots = sum(r["blind_spot_count"] for r in results)
        evidence_artifacts = sum(r["evidence_artifacts"] for r in results)
        tokens_used = sum(r["tokens_used"] for r in results)
        tool_calls = sum(r["tool_calls"] for r in results)
        probes = sum(r["rounds"] for r in results)
        useful = sum(r["useful_rounds"] for r in results)
        verified_vuln_recall = (
            100.0 * verified_confirmed / total_vulns if total_vulns else 0.0
        )
        surface_recall = 100.0 * found_surface / total_surface if total_surface else 0.0
        coverage_completeness = (
            100.0 * conclusive_cells / total_cells if total_cells else 0.0
        )
        false_positive_rate = (
            100.0 * false_positive_cells / vulnerable_cells if vulnerable_cells else 0.0
        )
        useful_rate = 100.0 * useful / probes if probes else 0.0
        thoroughness_score = round(
            0.55 * verified_vuln_recall
            + 0.20 * coverage_completeness
            + 0.15 * surface_recall
            + 0.10 * (100.0 - false_positive_rate),
            2,
        )
        wall_ms = int((time.time() - started) * 1000)

        print(f"METRIC thoroughness_score={thoroughness_score:.2f}")
        print(f"METRIC verified_vuln_recall_pct={verified_vuln_recall:.2f}")
        print(f"METRIC coverage_completeness_pct={coverage_completeness:.2f}")
        print(f"METRIC false_positive_rate_pct={false_positive_rate:.2f}")
        print(f"METRIC surface_recall_pct={surface_recall:.2f}")
        print(f"METRIC useful_probe_rate_pct={useful_rate:.2f}")
        print(f"METRIC blind_spots={blind_spots}")
        print(f"METRIC evidence_artifacts={evidence_artifacts}")
        print(f"METRIC tokens_used={tokens_used}")
        print(f"METRIC tool_calls={tool_calls}")
        print(f"METRIC probes_used={probes}")
        print(f"METRIC wall_ms={wall_ms}")
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(
                    {
                        "results": results,
                        "metrics": {
                            "thoroughness_score": thoroughness_score,
                            "verified_vuln_recall_pct": verified_vuln_recall,
                            "coverage_completeness_pct": coverage_completeness,
                            "false_positive_rate_pct": false_positive_rate,
                            "surface_recall_pct": surface_recall,
                            "useful_probe_rate_pct": useful_rate,
                            "blind_spots": blind_spots,
                            "evidence_artifacts": evidence_artifacts,
                            "tokens_used": tokens_used,
                            "tool_calls": tool_calls,
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
    finally:
        try:
            server.send_signal(signal.SIGTERM)
            server.wait(timeout=5)
        except Exception:  # noqa: BLE001
            server.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
