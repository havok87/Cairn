from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from cairn.dispatcher.config import DispatchConfig, validate_prompt_resources
from cairn.dispatcher.contracts import validate_probe_payload
from cairn.dispatcher.controller.convergence import assess, completion_report, policy_coverage_summary
from cairn.dispatcher.controller.planner import (
    origin_endpoint_attributes,
    origin_entities,
    origin_relations,
    plan_probes,
)
from cairn.dispatcher.controller.techniques import (
    applicable_techniques,
    coverage_seed,
    endpoint_surface_seed,
)
from cairn.dispatcher.observer.extractor import is_static_asset
from cairn.dispatcher.prompting import load_prompt, normalize_hints, probe_prompt_replacements, render_prompt
from cairn.server.state_models import (
    BudgetSummary,
    CoverageCell,
    CoverageFrontier,
    CoverageSummary,
    DimensionCoverage,
    EngagementPolicy,
    Entity,
    EntityRelation,
    SystemState,
)

NOW = "2026-01-01T00:00:00Z"


def _entity(entity_id: str, entity_type: str, name: str) -> Entity:
    return Entity(id=entity_id, entity_type=entity_type, name=name, created_at=NOW, updated_at=NOW)


def _cell(entity_id: str, technique: str, priority: float = 0.5, status: str = "untested") -> CoverageCell:
    return CoverageCell(
        target_entity_id=entity_id, technique=technique, status=status, priority=priority, updated_at=NOW
    )


def _summary(**counts: int) -> CoverageSummary:
    base = dict.fromkeys(("untested", "queued", "testing", "vulnerable", "not_vulnerable", "error"), 0)
    base.update(counts)
    return CoverageSummary(total=sum(base.values()), **base)


ENTITIES = [_entity("e001", "endpoint", "https://app.test/login"), _entity("e002", "host", "10.0.0.5")]


# --- planner ---


def test_policy_rejects_non_finite_weights() -> None:
    with pytest.raises(ValidationError):
        EngagementPolicy(weights={"web": float("inf")})
    with pytest.raises(ValidationError):
        EngagementPolicy(weights={"web": "nan"})


def test_plan_sorts_large_target_ids_numerically() -> None:
    entities = [
        _entity("e1000", "endpoint", "https://app.test/a"),
        _entity("e999", "endpoint", "https://app.test/b"),
    ]
    gaps = [
        _scoped_cell("e1000", "web/sqli", priority=0.5),
        _scoped_cell("e999", "web/sqli", priority=0.5),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 2)
    assert [c.target.id for c in commands] == ["e999", "e1000"]


def test_plan_orders_by_priority_and_respects_limit() -> None:
    gaps = [_cell("e001", "web/xss", 0.4), _cell("e001", "web/sqli", 0.6), _cell("e002", "recon/port_scan", 0.9)]
    commands = plan_probes(gaps, ENTITIES, EngagementPolicy(), [], set(), limit=2)
    assert [c.key for c in commands] == [
        ("e002", "recon/port_scan", "anonymous", "", ""),
        ("e001", "web/sqli", "anonymous", "", ""),
    ]
    assert commands[0].intent_description == "[probe recon/port_scan] host 10.0.0.5"
    assert "TCP ports" in commands[0].guidance


def test_plan_skips_in_flight_unknown_entities_and_zero_limit() -> None:
    gaps = [_cell("e001", "web/sqli"), _cell("e999", "web/sqli")]
    assert (
        plan_probes(gaps, ENTITIES, EngagementPolicy(), [], {("e001", "web/sqli", "anonymous", "", "")}, limit=5)
        == []
    )
    assert plan_probes(gaps, ENTITIES, EngagementPolicy(), [], set(), limit=0) == []


def test_policy_scope_categories_blocks_and_weights() -> None:
    gaps = [_cell("e001", "web/sqli", 0.5), _cell("e001", "web/xss", 0.5), _cell("e002", "recon/port_scan", 0.5)]
    scoped = EngagementPolicy(scope=["https://APP.test/*"])
    assert {c.target.id for c in plan_probes(gaps, ENTITIES, scoped, [], set(), 9)} == {"e001"}

    recon_only = EngagementPolicy(allowed_categories=["recon"])
    assert [c.technique for c in plan_probes(gaps, ENTITIES, recon_only, [], set(), 9)] == ["recon/port_scan"]

    blocked = EngagementPolicy(blocked_techniques=["web/xss"])
    assert "web/xss" not in {c.technique for c in plan_probes(gaps, ENTITIES, blocked, [], set(), 9)}

    weighted = EngagementPolicy(weights={"web": 2.0, "web/xss": 0.0})
    commands = plan_probes(gaps, ENTITIES, weighted, [], set(), 9)
    assert [c.technique for c in commands] == ["web/sqli", "recon/port_scan"]
    assert commands[0].priority == pytest.approx(1.0)


def test_hint_mentioning_entity_or_category_boosts_priority() -> None:
    gaps = [_cell("e001", "web/sqli", 0.5), _cell("e002", "recon/port_scan", 0.6)]
    commands = plan_probes(gaps, ENTITIES, EngagementPolicy(), ["Focus on the LOGIN page https://app.test/login"], set(), 9)
    assert commands[0].target.id == "e001"
    commands = plan_probes(gaps, ENTITIES, EngagementPolicy(), ["try web attacks"], set(), 9)
    assert commands[0].priority == pytest.approx(0.75)
    # Substring inside another word ("website") must not match category "web"
    commands = plan_probes(gaps, ENTITIES, EngagementPolicy(), ["inspect the website"], set(), 9)
    assert commands[0].target.id == "e002"
    assert commands[1].priority == pytest.approx(0.5)


def test_hint_does_not_boost_technique_inside_longer_word() -> None:
    gaps = [_cell("e001", "web/sqli", 0.5), _cell("e002", "recon/port_scan", 0.6)]
    commands = plan_probes(
        gaps, ENTITIES, EngagementPolicy(), ["inspect the sqlite database"], set(), 9
    )
    assert commands[0].target.id == "e002"
    commands = plan_probes(
        gaps, ENTITIES, EngagementPolicy(), ["try sqli on login"], set(), 9
    )
    assert commands[0].target.id == "e001"


def test_hint_matches_standalone_endpoint_path_aliases() -> None:
    gaps = [_cell("e001", "web/sqli", 0.5), _cell("e002", "recon/port_scan", 0.6)]
    commands = plan_probes(
        gaps, ENTITIES, EngagementPolicy(), ["inspect /login carefully"], set(), 9
    )
    assert commands[0].target.id == "e001"
    commands = plan_probes(
        gaps, ENTITIES, EngagementPolicy(), ["inspect /logins carefully"], set(), 9
    )
    assert commands[0].target.id == "e002"


def test_plan_deprioritizes_unverified_identity_scopes() -> None:
    entities = [
        _entity("e001", "endpoint", "https://app.test/api/users"),
        Entity(
            id="e004",
            entity_type="credential",
            name="guessed:creds",
            attributes={"verified": False},
            created_at=NOW,
            updated_at=NOW,
        ),
        Entity(
            id="e005",
            entity_type="credential",
            name="confirmed:creds",
            attributes={"verified": True},
            created_at=NOW,
            updated_at=NOW,
        ),
    ]
    gaps = [
        _scoped_cell("e001", "web/sqli", identity_id="e004", priority=0.6),
        _scoped_cell("e001", "web/sqli", identity_id="e005", priority=0.6),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 2)
    assert commands[0].identity_id == "e005"


def test_static_asset_detection_uses_declared_content_type() -> None:
    assert is_static_asset("https://app.test/asset", {"content_type": "image/png; charset=binary"})
    assert is_static_asset("https://app.test/asset", {"content-type": "text/css"})
    assert is_static_asset("https://app.test/asset", {"mime_type": "application/javascript"})
    assert is_static_asset(
        "https://app.test/asset", {"headers": {"Content-Type": "font/woff2"}}
    )
    assert is_static_asset("https://app.test/static/app.js#v2")
    assert is_static_asset("https://app.test/static/module", {"content_type": "application/wasm"})
    assert is_static_asset("https://app.test/static/module.wasm")
    assert is_static_asset("https://app.test/asset", {"content_type": "application/zip"})
    assert is_static_asset(
        "https://app.test/asset", {"content_type": "application/manifest+json"}
    )
    assert is_static_asset("https://app.test/downloads/archive.tar.gz")
    assert is_static_asset("https://app.test/media/clip.webm")
    assert is_static_asset(
        "https://app.test/asset",
        {"response": {"headers": {"content-type": "text/css"}}},
    )
    assert is_static_asset(
        "https://app.test/asset",
        {"response": {"headers": {" Content-Type ": "image/svg+xml"}}},
    )
    assert is_static_asset(
        "https://app.test/asset",
        {"headers": ["Content-Type: text/css; charset=utf-8", "X-Test: 1"]},
    )
    assert not is_static_asset("https://app.test/api/users", {"content_type": "application/json"})
    assert not is_static_asset("https://app.test/api/users", {"content_type": "text/html"})
    assert not is_static_asset("https://app.test:8443")
    assert not is_static_asset("https://app.test/")
    assert is_static_asset("https://app.test/app.js?v=1")
    assert is_static_asset("https://app.test:8443/app.css")
    assert is_static_asset("https://app.test/fonts/brand.otf")
    assert is_static_asset("https://app.test/images/banner.bmp")
    assert is_static_asset(
        "https://app.test/asset",
        {"Response": {"ContentType": " image/png "}},
    )
    assert is_static_asset(
        "https://app.test/asset",
        {"headers": ["ContentType: image/png"]},
    )
    assert is_static_asset("https://app.test/media/photo.heic")
    assert is_static_asset("https://app.test/media/stream.m3u8", {"content_type": "application/vnd.apple.mpegurl"})
    assert is_static_asset("https://app.test/media/audio.aac")


def test_plan_keeps_content_discovery_priority_on_static_assets() -> None:
    entities = [
        _entity("e001", "endpoint", "https://app.test/static/app.js"),
        _entity("e002", "endpoint", "https://app.test/api/users"),
    ]
    gaps = [
        _scoped_cell("e001", "web/content_discovery", priority=0.6),
        _scoped_cell("e002", "web/xss", priority=0.6),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 2)
    assert commands[0].target.id == "e001"
    assert commands[0].technique == "web/content_discovery"


def test_plan_deprioritizes_static_asset_targets() -> None:
    entities = [
        _entity("e001", "endpoint", "https://app.test/static/app.js"),
        _entity("e002", "endpoint", "https://app.test/api/users"),
    ]
    gaps = [
        _scoped_cell("e001", "web/sqli", priority=0.6),
        _scoped_cell("e002", "web/sqli", priority=0.6),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 2)
    assert commands[0].target.id == "e002"


def test_plan_skips_service_content_discovery_when_endpoint_covers_host_port() -> None:
    entities = [
        _entity("e001", "service", "10.0.0.5:80/tcp"),
        _entity("e002", "endpoint", "http://10.0.0.5/"),
        _entity("e003", "service", "10.0.0.6:443/tcp"),
    ]
    gaps = [
        _scoped_cell("e001", "web/content_discovery", priority=0.7),
        _scoped_cell("e002", "web/sqli", priority=0.6),
        _scoped_cell("e003", "web/content_discovery", priority=0.7),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 9)
    assert [(c.target.id, c.technique) for c in commands] == [
        ("e003", "web/content_discovery"),
        ("e002", "web/sqli"),
    ]


def test_plan_skips_service_content_discovery_for_normalized_ipv6_and_idna_hosts() -> None:
    entities = [
        _entity("e001", "service", "[2001:db8::1]:443/tcp"),
        _entity("e002", "endpoint", "https://[2001:db8::1]/"),
        _entity("e003", "service", "xn--bcher-kva.example:8443/tcp"),
        _entity("e004", "endpoint", "https://BÜCHER.example:8443/"),
    ]
    gaps = [
        _scoped_cell("e001", "web/content_discovery", priority=0.7),
        _scoped_cell("e002", "web/sqli", priority=0.6),
        _scoped_cell("e003", "web/content_discovery", priority=0.7),
        _scoped_cell("e004", "web/sqli", priority=0.6),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 9)
    assert [(c.target.id, c.technique) for c in commands] == [
        ("e002", "web/sqli"),
        ("e004", "web/sqli"),
    ]


def test_plan_deprioritizes_content_discovery_on_exploit_revealed_endpoints() -> None:
    entities = [
        Entity(
            id="e001",
            entity_type="endpoint",
            name="https://app.test/admin",
            attributes={"discovery_source": "exploit"},
            created_at=NOW,
            updated_at=NOW,
        ),
        _entity("e002", "endpoint", "https://app.test/api/users"),
    ]
    gaps = [
        _scoped_cell("e001", "web/content_discovery", priority=0.6),
        _scoped_cell("e002", "web/content_discovery", priority=0.6),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 2)
    assert commands[0].target.id == "e002"


def test_plan_deprioritizes_content_discovery_on_finding_revealed_endpoints() -> None:
    entities = [
        Entity(
            id="e001",
            entity_type="endpoint",
            name="https://app.test/console",
            attributes={"discovery_source": "finding"},
            created_at=NOW,
            updated_at=NOW,
        ),
        _entity("e002", "endpoint", "https://app.test/api/users"),
    ]
    gaps = [
        _scoped_cell("e001", "web/content_discovery", priority=0.6),
        _scoped_cell("e002", "web/content_discovery", priority=0.6),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 2)
    assert commands[0].target.id == "e002"


def test_unknown_technique_gets_generic_guidance() -> None:
    [command] = plan_probes([_cell("e001", "custom/thing")], ENTITIES, EngagementPolicy(), [], set(), 1)
    assert command.guidance == "Apply custom/thing to the target."


def _scoped_cell(
    entity_id: str,
    technique: str,
    *,
    identity_id: str = "anonymous",
    http_method: str = "",
    parameter: str = "",
    priority: float = 0.5,
    status: str = "untested",
) -> CoverageCell:
    return CoverageCell(
        target_entity_id=entity_id,
        technique=technique,
        identity_id=identity_id,
        http_method=http_method,
        parameter=parameter,
        status=status,
        priority=priority,
        updated_at=NOW,
    )


def test_plan_defers_identity_scoped_cells_until_anonymous_baseline_is_concluded() -> None:
    anon = _scoped_cell("e001", "web/sqli", http_method="GET", parameter="id", priority=0.6)
    ident = _scoped_cell(
        "e001", "web/sqli", identity_id="e004", http_method="GET", parameter="id", priority=0.6
    )
    commands = plan_probes([anon, ident], ENTITIES, EngagementPolicy(), [], set(), 2, coverage=[anon, ident])
    assert [c.identity_id for c in commands] == ["anonymous", "e004"]
    assert commands[0].priority > commands[1].priority


def test_hint_boosts_endpoints_in_mentioned_module() -> None:
    entities = [
        Entity(
            id="e001",
            entity_type="endpoint",
            name="https://app.test/a",
            attributes={"module": "orders"},
            created_at=NOW,
            updated_at=NOW,
        ),
        Entity(
            id="e002",
            entity_type="endpoint",
            name="https://app.test/b",
            attributes={"module": "admin"},
            created_at=NOW,
            updated_at=NOW,
        ),
    ]
    gaps = [
        _cell("e001", "web/sqli", 0.5),
        _cell("e002", "web/sqli", 0.5),
    ]
    commands = plan_probes(
        gaps, entities, EngagementPolicy(), ["focus on the orders module"], set(), 9
    )
    assert commands[0].target.id == "e001"
    assert commands[0].priority == pytest.approx(0.75)


def test_hint_boosts_matching_http_method_and_parameter_scopes() -> None:
    get_id = _scoped_cell(
        "e001", "web/sqli", http_method="GET", parameter="id", priority=0.5
    )
    post_name = _scoped_cell(
        "e001", "web/sqli", http_method="POST", parameter="name", priority=0.5
    )
    commands = plan_probes(
        [get_id, post_name],
        ENTITIES,
        EngagementPolicy(),
        ["test the POST name field"],
        set(),
        2,
    )
    assert commands[0].parameter == "name"
    assert commands[0].priority == pytest.approx(0.75)
    commands = plan_probes(
        [get_id, post_name],
        ENTITIES,
        EngagementPolicy(),
        ["test the id query parameter"],
        set(),
        2,
    )
    assert commands[0].parameter == "id"


def test_plan_spreads_probes_across_techniques_and_targets() -> None:
    gaps = [_scoped_cell("e001", "web/sqli", priority=0.6), _scoped_cell("e002", "recon/port_scan", priority=0.6)]
    coverage = [
        _scoped_cell("e001", "web/sqli", status="not_vulnerable"),
        _scoped_cell("e001", "web/sqli", status="not_vulnerable"),
        _scoped_cell("e001", "web/sqli", status="not_vulnerable"),
        _scoped_cell("e001", "web/sqli", status="not_vulnerable"),
        *gaps,
    ]
    commands = plan_probes(gaps, ENTITIES, EngagementPolicy(), [], set(), 2, coverage=coverage)
    assert commands[0].target.id == "e002"


def test_plan_treats_inflight_anonymous_cell_as_pending_baseline() -> None:
    anon_testing = _scoped_cell("e001", "web/sqli", status="testing", priority=0.6)
    ident = _scoped_cell("e001", "web/sqli", identity_id="e004", priority=0.6)
    commands = plan_probes(
        [ident], ENTITIES, EngagementPolicy(), [], set(), 1, coverage=[anon_testing, ident]
    )
    assert commands[0].priority == pytest.approx(0.6 * 0.5 * 0.25)


def test_plan_limits_anonymous_baseline_deferral_to_same_scope() -> None:
    anon_get = _scoped_cell(
        "e001", "web/sqli", http_method="GET", parameter="id", priority=0.6
    )
    ident_post = _scoped_cell(
        "e001", "web/sqli", identity_id="e004", http_method="POST", parameter="id", priority=0.6
    )
    commands = plan_probes(
        [ident_post], ENTITIES, EngagementPolicy(), [], set(), 1, coverage=[anon_get, ident_post]
    )
    assert commands[0].priority == pytest.approx(0.6 * 0.5)


def test_plan_ignores_out_of_policy_coverage_in_fairness_counts() -> None:
    entities = [
        _entity("e001", "endpoint", "https://app.test/api/users"),
        _entity("e002", "endpoint", "https://other.test/api/users"),
    ]
    policy = EngagementPolicy(scope=["https://app.test/*"])
    gaps = [
        _scoped_cell("e001", "web/sqli", priority=0.5),
        _scoped_cell("e001", "web/xss", priority=0.5),
    ]
    coverage = [
        _scoped_cell("e002", "web/sqli", status="not_vulnerable"),
        _scoped_cell("e002", "web/sqli", status="not_vulnerable"),
        _scoped_cell("e002", "web/sqli", status="not_vulnerable"),
        *gaps,
    ]
    commands = plan_probes(gaps, entities, policy, [], set(), 2, coverage=coverage)
    assert commands[0].technique == "web/sqli"


def test_plan_keeps_exploit_follow_up_above_diluted_coverage() -> None:
    gaps = [
        _scoped_cell("e001", "exploit/verify_and_extract", priority=0.95),
        _scoped_cell("e002", "recon/port_scan", priority=0.6),
    ]
    coverage = [
        _scoped_cell("e001", "web/sqli", status="not_vulnerable"),
        _scoped_cell("e001", "web/sqli", status="not_vulnerable"),
        _scoped_cell("e001", "web/sqli", status="not_vulnerable"),
        _scoped_cell("e001", "web/sqli", status="not_vulnerable"),
        *gaps,
    ]
    commands = plan_probes(gaps, ENTITIES, EngagementPolicy(), [], set(), 2, coverage=coverage)
    assert commands[0].technique == "exploit/verify_and_extract"


def test_plan_defers_service_exploit_while_discovery_is_unfinished() -> None:
    entities = [
        _entity("e001", "service", "10.0.0.5:80/tcp"),
        _entity("e002", "endpoint", "http://10.0.0.5/"),
        _entity("e003", "host", "10.0.0.5"),
    ]
    gaps = [
        _scoped_cell("e001", "exploit/verify_and_extract", priority=0.95),
        _scoped_cell("e002", "web/sqli", priority=0.6),
    ]
    pending_coverage = [
        _scoped_cell("e003", "recon/port_scan", status="untested"),
        *gaps,
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 5, coverage=pending_coverage)
    assert commands[0].target.id == "e002"

    done_coverage = [
        _scoped_cell("e003", "recon/port_scan", status="not_vulnerable"),
        *gaps,
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 5, coverage=done_coverage)
    assert commands[0].target.id == "e001"
    assert commands[0].technique == "exploit/verify_and_extract"

    static_entities = entities + [
        Entity(
            id="e004",
            entity_type="endpoint",
            name="https://app.test/app.js",
            attributes={},
            created_at=NOW,
            updated_at=NOW,
        )
    ]
    static_pending_coverage = [
        _scoped_cell("e004", "web/content_discovery", status="untested"),
        *gaps,
    ]
    commands = plan_probes(
        gaps, static_entities, EngagementPolicy(), [], set(), 5, coverage=static_pending_coverage
    )
    assert commands[0].target.id == "e001"
    assert commands[0].technique == "exploit/verify_and_extract"

    revealed_entities = entities + [
        Entity(
            id="e005",
            entity_type="endpoint",
            name="https://app.test/admin",
            attributes={"discovery_source": "exploit"},
            created_at=NOW,
            updated_at=NOW,
        )
    ]
    revealed_pending_coverage = [
        _scoped_cell("e005", "web/content_discovery", status="untested"),
        *gaps,
    ]
    commands = plan_probes(
        gaps, revealed_entities, EngagementPolicy(), [], set(), 5, coverage=revealed_pending_coverage
    )
    assert commands[0].target.id == "e001"
    assert commands[0].technique == "exploit/verify_and_extract"


def test_normalize_endpoint_url_lowercases_scheme_and_host_preserves_path() -> None:
    from cairn.dispatcher.observer.extractor import normalize_endpoint_url

    assert normalize_endpoint_url(" HTTPS://App.Example.COM/API/Login?next=/x#frag ") == (
        "https://app.example.com/API/Login"
    )
    assert normalize_endpoint_url("http://app.example.com:80/API/Login") == (
        "http://app.example.com/API/Login"
    )
    assert normalize_endpoint_url("https://app.example.com:8443/API/Login") == (
        "https://app.example.com:8443/API/Login"
    )
    assert normalize_endpoint_url("https://app.example.com./API/Login") == (
        "https://app.example.com/API/Login"
    )
    assert normalize_endpoint_url("https://App.Example.COM.:443/Path") == (
        "https://app.example.com/Path"
    )
    assert normalize_endpoint_url("https://App.Example.COM.:8443/Path") == (
        "https://app.example.com:8443/Path"
    )
    assert normalize_endpoint_url("https://[2001:DB8::1]:443/Path") == (
        "https://[2001:db8::1]/Path"
    )
    assert normalize_endpoint_url("https://[2001:0DB8::0001]:443/Path") == (
        "https://[2001:db8::1]/Path"
    )
    assert normalize_endpoint_url("https://App.test/a/../b//c/?x=1") == (
        "https://app.test/b/c/"
    )
    assert normalize_endpoint_url("https://app.test/%7euser/%2fitem") == (
        "https://app.test/%7Euser/%2Fitem"
    )
    assert normalize_endpoint_url("https://BÜCHER.Example/Path") == (
        "https://xn--bcher-kva.example/Path"
    )
    assert normalize_endpoint_url("https://User:Pass@App.Example.COM:443/Path") == (
        "https://User:Pass@app.example.com/Path"
    )
    assert normalize_endpoint_url("`<https://app.example.com/Path>`") == (
        "https://app.example.com/Path"
    )
    assert normalize_endpoint_url("\u201chttps://app.example.com/Path\u201d") == (
        "https://app.example.com/Path"
    )
    assert normalize_endpoint_url("**https://app.example.com/Path**") == (
        "https://app.example.com/Path"
    )
    assert normalize_endpoint_url("https://*.example.com/Path") == (
        "https://*.example.com/Path"
    )


def test_origin_entities_strip_markdown_backticks_around_urls() -> None:
    assert origin_entities("Check `https://app.test/login?next=/home` now") == [
        ("endpoint", "https://app.test/login")
    ]


def test_origin_entities_parse_ipv6_cidr_networks() -> None:
    assert origin_entities("Assess 2001:db8::1/32 and 2001:db9::/48") == [
        ("network", "2001:db8::/32"),
        ("network", "2001:db9::/48"),
    ]


def test_origin_entities_ignore_filename_like_host_port_tokens() -> None:
    assert origin_entities("Do not treat config.yaml:8080 or notes.md:443 as services") == []


def test_origin_entities_parse_bare_ipv6_hosts() -> None:
    assert origin_entities("Assess 2001:0DB8::0002 and 12:30:45") == [
        ("host", "2001:db8::2")
    ]


def test_origin_entities_and_relations_parse_unicode_host_port_services() -> None:
    origin = "Check BÜCHER.Example:08443"
    assert origin_entities(origin) == [
        ("service", "xn--bcher-kva.example:8443/tcp"),
        ("domain", "xn--bcher-kva.example"),
    ]
    assert origin_relations(origin) == [
        (
            ("service", "xn--bcher-kva.example:8443/tcp"),
            ("domain", "xn--bcher-kva.example"),
            "runs_on",
        )
    ]


def test_origin_entities_parse_trailing_dot_host_port_services() -> None:
    origin = "Check app.test.:08443 and 10.0.0.5.:80"
    assert origin_entities(origin) == [
        ("service", "app.test:8443/tcp"),
        ("service", "10.0.0.5:80/tcp"),
        ("host", "10.0.0.5"),
        ("domain", "app.test"),
    ]
    assert origin_relations(origin) == [
        (
            ("service", "app.test:8443/tcp"),
            ("domain", "app.test"),
            "runs_on",
        ),
        (
            ("service", "10.0.0.5:80/tcp"),
            ("host", "10.0.0.5"),
            "runs_on",
        ),
    ]


def test_origin_entities_parse_unicode_domains_with_idna() -> None:
    assert origin_entities("Check BÜCHER.Example and config.yaml") == [
        ("domain", "xn--bcher-kva.example")
    ]


def test_origin_entities_reject_invalid_bracketed_ipv6_tokens() -> None:
    assert origin_entities("Check [dead:beef]:80 and [bad:1]") == []


def test_origin_entities() -> None:
    origin = (
        "Assess 10.0.0.0/24, https://app.example.com/login?next=/home#top. and 192.168.1.10; "
        "also Example.org (ignore index.php and config.yaml)"
    )
    assert origin_entities(origin) == [
        ("network", "10.0.0.0/24"),
        ("endpoint", "https://app.example.com/login"),
        ("host", "192.168.1.10"),
        ("domain", "example.org"),
    ]
    assert origin_entities("start") == []


def test_probe_prompt_dedups_and_caps_hints() -> None:
    hints = [" hint 1 ", "hint 1", *[f"hint {i}" for i in range(2, 35)]]
    replacements = probe_prompt_replacements(
        ENTITIES[0], "web/sqli", "do it", SystemState(entities=ENTITIES, relations=[], coverage=[]), hints=hints
    )
    known = json.loads(replacements["known_state"])
    assert len(known["hints"]) == 25
    assert known["hints"][0] == "hint 1"
    assert len(set(known["hints"])) == 25


def test_origin_entities_seeds_service_from_explicit_port_url() -> None:
    assert origin_entities("Review https://app.test:8443/login") == [
        ("endpoint", "https://app.test:8443/login"),
        ("service", "app.test:8443/tcp"),
    ]


def test_origin_entities_preserve_explicit_default_port_services() -> None:
    origin = "Review https://app.test:443/login"
    assert origin_entities(origin) == [
        ("endpoint", "https://app.test/login"),
        ("service", "app.test:443/tcp"),
    ]
    assert origin_relations(origin) == [
        (
            ("endpoint", "https://app.test/login"),
            ("service", "app.test:443/tcp"),
            "served_by",
        )
    ]


def test_origin_entities_parses_host_port_services() -> None:
    assert origin_entities("Check 10.0.0.5:8080 and app.example.test:8443") == [
        ("service", "10.0.0.5:8080/tcp"),
        ("service", "app.example.test:8443/tcp"),
        ("host", "10.0.0.5"),
        ("domain", "app.example.test"),
    ]


def test_origin_relations_for_services_and_explicit_ports() -> None:
    assert origin_relations("https://app.test:8443/login") == [
        (("endpoint", "https://app.test:8443/login"), ("service", "app.test:8443/tcp"), "served_by")
    ]
    assert origin_relations("Check 10.0.0.5:8080 and app.example.test:8443") == [
        (("service", "10.0.0.5:8080/tcp"), ("host", "10.0.0.5"), "runs_on"),
        (("service", "app.example.test:8443/tcp"), ("domain", "app.example.test"), "runs_on"),
    ]


def test_origin_entities_brackets_ipv6_service_hosts() -> None:
    origin = "Check https://[2001:0DB8::0001]:8443/login"
    assert origin_entities(origin) == [
        ("endpoint", "https://[2001:db8::1]:8443/login"),
        ("service", "[2001:db8::1]:8443/tcp"),
    ]
    assert origin_relations(origin) == [
        (
            ("endpoint", "https://[2001:db8::1]:8443/login"),
            ("service", "[2001:db8::1]:8443/tcp"),
            "served_by",
        )
    ]


def test_origin_entities_and_relations_parse_bracketed_ipv6_services() -> None:
    origin = "Assess [2001:0DB8::0001]:8443 and [2001:0DB8::0002]"
    assert origin_entities(origin) == [
        ("service", "[2001:db8::1]:8443/tcp"),
        ("host", "2001:db8::1"),
        ("host", "2001:db8::2"),
    ]
    assert origin_relations(origin) == [
        (
            ("service", "[2001:db8::1]:8443/tcp"),
            ("host", "2001:db8::1"),
            "runs_on",
        )
    ]


def test_origin_entities_idna_service_names_for_unicode_url_hosts() -> None:
    origin = "Check https://BÜCHER.Example:8443/login"
    assert origin_entities(origin) == [
        ("endpoint", "https://xn--bcher-kva.example:8443/login"),
        ("service", "xn--bcher-kva.example:8443/tcp"),
    ]
    assert origin_relations(origin) == [
        (
            ("endpoint", "https://xn--bcher-kva.example:8443/login"),
            ("service", "xn--bcher-kva.example:8443/tcp"),
            "served_by",
        )
    ]


def test_origin_entities_preserve_balanced_parentheses_in_url_paths() -> None:
    origin = "See [docs](https://app.test/wiki/Foo_(bar))."
    assert origin_entities(origin) == [("endpoint", "https://app.test/wiki/Foo_(bar)")]


def test_origin_entities_parse_wrapped_explicit_port_urls() -> None:
    origin = "Review [https://app.test:443/login]"
    assert origin_entities(origin) == [
        ("endpoint", "https://app.test/login"),
        ("service", "app.test:443/tcp"),
    ]
    assert origin_relations(origin) == [
        (
            ("endpoint", "https://app.test/login"),
            ("service", "app.test:443/tcp"),
            "served_by",
        )
    ]


def test_origin_entities_seed_explicit_port_service_for_duplicate_endpoint_url() -> None:
    origin = "Review https://app.test/login and https://app.test:443/login"
    assert origin_entities(origin) == [
        ("endpoint", "https://app.test/login"),
        ("service", "app.test:443/tcp"),
    ]
    assert origin_relations(origin) == [
        (
            ("endpoint", "https://app.test/login"),
            ("service", "app.test:443/tcp"),
            "served_by",
        )
    ]


def test_origin_entities_strip_trailing_dot_from_url_service_hosts() -> None:
    origin = "Check https://App.Example.Test.:8443/login"
    assert origin_entities(origin) == [
        ("endpoint", "https://app.example.test:8443/login"),
        ("service", "app.example.test:8443/tcp"),
    ]
    assert origin_relations(origin) == [
        (
            ("endpoint", "https://app.example.test:8443/login"),
            ("service", "app.example.test:8443/tcp"),
            "served_by",
        )
    ]


def test_origin_parsing_skips_invalid_endpoint_urls() -> None:
    origin = (
        "Check https://app.test:0/x?q=1 and https:///bare and "
        "https://[bad:1]/x?z=1 and https://bad..test/x and "
        "https://bad!host.test/x and https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test/x and "
        "https://ok.test/y?k=v"
    )
    assert origin_entities(origin) == [("endpoint", "https://ok.test/y")]
    assert origin_relations(origin) == []
    assert origin_endpoint_attributes(origin) == {"https://ok.test/y": {"params": ["k"]}}


def test_origin_endpoint_attributes_extracts_url_params() -> None:
    origin = (
        "Assess https://app.test/login?user=1&next=/home and "
        "https://app.test/login?next=/x&role=admin; ignore https://app.test/plain"
    )
    assert origin_endpoint_attributes(origin) == {
        "https://app.test/login": {"params": ["next", "role", "user"]}
    }


def test_origin_deduplicates_trailing_slash_endpoint_variants() -> None:
    origin = "Assess https://app.test/catalog?page=1 and https://app.test/catalog/?sort=asc"
    assert origin_entities(origin) == [("endpoint", "https://app.test/catalog")]
    assert origin_endpoint_attributes(origin) == {
        "https://app.test/catalog": {"params": ["page", "sort"]}
    }


def test_coverage_seed_scales_by_confidence() -> None:
    cells = coverage_seed("e001", "host", 0.5)
    assert [c["technique"] for c in cells] == [t.id for t in applicable_techniques("host")]
    assert cells[0]["priority"] == pytest.approx(0.45)
    assert coverage_seed("e001", "toaster", 1.0) == []


# --- convergence ---


@pytest.mark.parametrize(
    ("summary", "plannable", "in_flight", "decision"),
    [
        (_summary(), 0, 0, "empty"),
        (_summary(), 0, 1, "wait"),
        (_summary(untested=4), 2, 0, "probe"),
        (_summary(untested=3, testing=1), 0, 1, "wait"),
        (_summary(untested=1, not_vulnerable=9), 1, 0, "converged"),
        (_summary(untested=1, not_vulnerable=9), 1, 1, "wait"),
        (_summary(untested=5, not_vulnerable=5), 0, 0, "converged"),
        (_summary(untested=5, error=5), 0, 0, "stalled"),
        (_summary(error=10), 0, 0, "stalled"),
    ],
)
def test_assess(summary: CoverageSummary, plannable: int, in_flight: int, decision: str) -> None:
    assert assess(summary, threshold=0.9, plannable=plannable, in_flight=in_flight).decision == decision


def test_explored_ratio_excludes_errors() -> None:
    assert _summary(vulnerable=1, not_vulnerable=1, error=8).explored_ratio == pytest.approx(0.2)


def test_assess_probes_urgent_follow_ups_even_above_threshold() -> None:
    summary = _summary(not_vulnerable=19, untested=1)
    assert assess(summary, threshold=0.9, plannable=1, in_flight=0, urgent_plannable=1).decision == "probe"


def test_assess_discovery_gate_blocks_early_convergence() -> None:
    summary = _summary(not_vulnerable=19, untested=1)
    assert assess(summary, threshold=0.9, plannable=1, in_flight=0, discovery_pending=1).decision == "probe"


def test_default_threshold_is_exhaustive() -> None:
    cfg = DispatchConfig.model_validate(_config_data("v2"))
    assert cfg.runtime.controller.coverage_threshold == 1.0


def test_completion_report_respects_policy_scope_and_blocks() -> None:
    in_scope_vuln = _cell("e001", "web/sqli", status="vulnerable").model_copy(
        update={"source_fact_id": "f_in"}
    )
    out_scope_vuln = _cell("e002", "recon/port_scan", status="vulnerable").model_copy(
        update={"source_fact_id": "f_out"}
    )
    state = SystemState(entities=ENTITIES, relations=[], coverage=[in_scope_vuln, out_scope_vuln])
    policy = EngagementPolicy(scope=["https://app.test/*"])
    description, sources = completion_report(
        state, _summary(vulnerable=1), "done", policy=policy
    )
    assert "web/sqli on endpoint https://app.test/login" in description
    assert "10.0.0.5" not in description
    assert sources == ["f_in"]


def test_completion_report_states_coverage_basis() -> None:
    state = SystemState(entities=ENTITIES, relations=[], coverage=[_cell("e002", "recon/port_scan", status="not_vulnerable")])
    discovered_desc, _ = completion_report(state, _summary(not_vulnerable=1), "done", coverage_basis="discovered")
    inventory_desc, _ = completion_report(state, _summary(not_vulnerable=1), "done", coverage_basis="inventory")
    assert "discovered-frontier only" in discovered_desc
    assert "inventory-backed" in inventory_desc


def test_policy_coverage_summary_ignores_out_of_policy_cells() -> None:
    state = SystemState(
        entities=ENTITIES,
        relations=[],
        coverage=[
            _cell("e001", "web/sqli", status="untested"),
            _cell("e001", "web/xss", status="not_vulnerable"),
            _cell("e002", "recon/port_scan", status="not_vulnerable"),
        ],
    )
    scoped = policy_coverage_summary(state, EngagementPolicy(allowed_categories=["recon"]))
    assert scoped.total == 1
    assert scoped.not_vulnerable == 1
    assert scoped.explored_ratio == pytest.approx(1.0)


def test_completion_report_cites_vulnerabilities() -> None:
    vulnerable = _cell("e001", "web/sqli", status="vulnerable").model_copy(
        update={"source_fact_id": "f003", "result_summary": "id param"}
    )
    clean = _cell("e002", "recon/port_scan", status="not_vulnerable").model_copy(update={"source_fact_id": "f001"})
    state = SystemState(entities=ENTITIES, relations=[], coverage=[vulnerable, clean])
    description, sources = completion_report(state, _summary(vulnerable=1, not_vulnerable=1), "done")
    assert "web/sqli on endpoint https://app.test/login: id param" in description
    assert sources == ["f003"]

    state = SystemState(entities=ENTITIES, relations=[], coverage=[clean])
    assert completion_report(state, _summary(not_vulnerable=1), "done")[1] == ["f001"]
    state = SystemState(entities=ENTITIES, relations=[], coverage=[])
    assert completion_report(state, _summary(), "done")[1] == ["origin"]


# --- probe contract and prompt ---


def test_normalize_hints_trims_dedupes_and_caps() -> None:
    hints = ["  focus login  ", "", "   ", "FOCUS LOGIN", "web/sqli", "second", "third"]
    assert normalize_hints(hints, limit=3) == ["focus login", "web/sqli", "second"]
    long_hint = normalize_hints(["z" * 2000])
    assert len(long_hint) == 1
    assert len(long_hint[0]) == 1000
    assert long_hint[0].endswith("\u2026")


def test_validate_probe_payload() -> None:
    assert validate_probe_payload({"accepted": False}) == ("rejected", None)
    assert validate_probe_payload({"accepted": True, "data": {"description": " x "}}) == ("fact", "x")
    assert validate_probe_payload({"description": "y", "techniques_applied": []}) == ("fact", "y")
    assert validate_probe_payload({"description": "y", "techniques": []}) == ("fact", "y")
    assert validate_probe_payload({"summary": "y", "relations": []}) == ("fact", "y")
    with pytest.raises(ValueError):
        validate_probe_payload({"description": "bare"})
    with pytest.raises(ValueError):
        validate_probe_payload({"accepted": True, "data": {"description": ""}})


def test_probe_prompt_prefers_structural_relation_over_discovered_from() -> None:
    target = _entity("e001", "endpoint", "https://app.test/api")
    neighbour = _entity("e002", "service", "app.test:443/tcp")
    state = SystemState(
        entities=[target, neighbour],
        relations=[
            EntityRelation(
                from_entity_id="e001",
                to_entity_id="e002",
                relation_type="discovered_from",
                created_at=NOW,
            ),
            EntityRelation(
                from_entity_id="e001",
                to_entity_id="e002",
                relation_type="served_by",
                created_at=NOW,
            ),
        ],
        coverage=[],
    )
    known = json.loads(probe_prompt_replacements(target, "web/xss", "do it", state)["known_state"])
    assert known["related_entities"][0]["relation"] == "served_by"


def test_probe_prompt_shows_neighbours_credentials_and_prior_results() -> None:
    target = ENTITIES[0]
    cred = _entity("e004", "credential", "alice@app.test")
    state = SystemState(
        entities=ENTITIES + [_entity("e003", "domain", "unrelated.test"), cred],
        relations=[EntityRelation(from_entity_id="e001", to_entity_id="e002", relation_type="served_by", created_at=NOW)],
        coverage=[
            _cell("e001", "web/xss", status="not_vulnerable"),
            _cell("e001", "web/sqli", status="not_vulnerable"),
            CoverageCell(
                target_entity_id="e001", technique="web/sqli", identity_id="e004", status="testing", updated_at=NOW
            ),
            _cell("e001", "web/ssrf"),
        ],
    )
    replacements = probe_prompt_replacements(
        target,
        "web/sqli",
        "do it",
        state,
        identity_id="e004",
        hints=["check the login form", " "],
        origin="https://app.test/",
        goal="demonstrate admin access",
        policy=EngagementPolicy(scope=["https://app.test/*"], blocked_techniques=["web/xss"]),
        summary=_summary(untested=2, vulnerable=1),
    )
    known = json.loads(replacements["known_state"])
    assert known["hints"] == ["check the login form"]
    assert known["origin"] == "https://app.test/"
    assert known["goal"] == "demonstrate admin access"
    assert known["policy"]["scope"] == ["https://app.test/*"]
    assert known["policy"]["blocked_techniques"] == ["web/xss"]
    assert known["coverage_summary"]["untested"] == 2
    assert known["coverage_summary"]["vulnerable"] == 1
    assert known["active_identity"]["id"] == "e004"
    assert [c["id"] for c in known["known_credentials"]] == ["e004"]
    assert [n["id"] for n in known["related_entities"]] == ["e002"]
    assert [(r["technique"], r["identity_id"]) for r in known["results_on_target"]] == [
        ("web/xss", "anonymous"),
        ("web/sqli", "anonymous"),
    ]

    for group in ("default", "mock"):
        rendered = render_prompt(load_prompt(group, "probe.md"), replacements)
        assert "{" + "technique}" not in rendered
    mock = json.loads(render_prompt(load_prompt("mock", "probe.md"), replacements))
    assert mock["target"]["id"] == "e001"


def test_render_prompt_does_not_expand_placeholders_inside_substituted_values() -> None:
    rendered = render_prompt(
        "target={target} guidance={guidance}",
        {"target": "uses {guidance} literally", "guidance": "real guidance"},
    )
    assert rendered == "target=uses {guidance} literally guidance=real guidance"


def test_probe_prompt_caps_target_results_but_keeps_findings() -> None:
    target = ENTITIES[0]
    coverage = [
        _cell("e001", f"web/t{i}", status="not_vulnerable") for i in range(30)
    ] + [_cell("e001", "web/sqli", status="vulnerable")]
    state = SystemState(entities=ENTITIES, relations=[], coverage=coverage)
    known = json.loads(
        probe_prompt_replacements(target, "web/xss", "do it", state)["known_state"]
    )
    results = known["results_on_target"]
    assert len(results) == 25
    assert any(r["technique"] == "web/sqli" and r["status"] == "vulnerable" for r in results)
    assert [r["technique"] for r in results if r["technique"] != "web/sqli"] == [
        f"web/t{i}" for i in range(6, 30)
    ]


def test_probe_prompt_truncates_long_result_summaries() -> None:
    target = ENTITIES[0]
    long_summary = "x" * 600
    state = SystemState(
        entities=ENTITIES,
        relations=[],
        coverage=[_cell("e001", "web/sqli", status="not_vulnerable").model_copy(update={"result_summary": long_summary})],
    )
    known = json.loads(probe_prompt_replacements(target, "web/xss", "do it", state)["known_state"])
    details = known["results_on_target"][0]["details"]
    assert len(details) == 400
    assert details.endswith("…")


def test_probe_prompt_caps_related_entities() -> None:
    target = ENTITIES[0]
    entities = [target] + [_entity(f"x{i:03d}", "endpoint", f"https://app.test/p{i}") for i in range(1, 70)]
    relations = [
        EntityRelation(
            from_entity_id=target.id,
            to_entity_id=f"x{i:03d}",
            relation_type="discovered_from",
            created_at=NOW,
        )
        for i in range(1, 70)
    ]
    state = SystemState(entities=entities, relations=relations, coverage=[])
    known = json.loads(probe_prompt_replacements(target, "web/xss", "do it", state)["known_state"])
    assert len(known["related_entities"]) == 50


def test_probe_prompt_caps_known_credentials_putting_unverified_last() -> None:
    target = ENTITIES[0]
    entities = [target] + [
        Entity(
            id=f"c{i:03d}",
            entity_type="credential",
            name=f"user{i}:pw",
            attributes={"verified": i == 0},
            created_at=NOW,
            updated_at=NOW,
        )
        for i in range(60)
    ]
    state = SystemState(entities=entities, relations=[], coverage=[])
    known = json.loads(probe_prompt_replacements(target, "web/xss", "do it", state)["known_state"])
    credentials = known["known_credentials"]
    assert len(credentials) == 50
    assert any(c["id"] == "c000" for c in credentials)
    assert all(c["id"] != "c059" for c in credentials)


def test_probe_prompt_prioritizes_structural_neighbours_when_capping() -> None:
    target = ENTITIES[0]
    entities = [target] + [
        _entity(f"x{i:03d}", "endpoint", f"https://app.test/p{i}") for i in range(1, 70)
    ]
    service = _entity("svc001", "service", "app.test:443/tcp")
    entities.append(service)
    relations = [
        EntityRelation(
            from_entity_id=target.id,
            to_entity_id=f"x{i:03d}",
            relation_type="discovered_from",
            created_at=NOW,
        )
        for i in range(1, 70)
    ]
    relations.append(
        EntityRelation(
            from_entity_id=target.id,
            to_entity_id=service.id,
            relation_type="served_by",
            created_at=NOW,
        )
    )
    state = SystemState(entities=entities, relations=relations, coverage=[])
    known = json.loads(probe_prompt_replacements(target, "web/xss", "do it", state)["known_state"])
    assert any(item["id"] == service.id for item in known["related_entities"])


# --- config ---


def _config_data(mode: str, *, probe_task: bool = True, probe_worker: bool = True) -> dict:
    data = {
        "server": "http://x",
        "runtime": {
            "interval": 1, "max_workers": 1, "max_running_projects": 1, "max_project_workers": 1,
            "healthcheck_timeout": 1, "prompt_group": "mock", "execution": "local", "dispatch_mode": mode,
        },
        "tasks": {
            "bootstrap": {"timeout": 1, "conclude_timeout": 1},
            "reason": {"timeout": 1},
            "explore": {"timeout": 1, "conclude_timeout": 1},
        },
        "workers": [
            {"name": "w", "type": "mock", "task_types": ["probe"] if probe_worker else ["explore"],
             "max_running": 1, "priority": 0}
        ],
    }
    if probe_task:
        data["tasks"]["probe"] = {"timeout": 1, "conclude_timeout": 1}
    return data


def test_v2_config_requires_probe_task_and_worker() -> None:
    assert DispatchConfig.model_validate(_config_data("v2")).runtime.observer_active
    assert not DispatchConfig.model_validate(_config_data("v1", probe_task=False)).runtime.observer_active
    with pytest.raises(ValueError, match="tasks.probe"):
        DispatchConfig.model_validate(_config_data("hybrid", probe_task=False))
    with pytest.raises(ValueError, match="task_types probe"):
        DispatchConfig.model_validate(_config_data("v2", probe_worker=False))


def test_probe_prompts_validate_for_shipped_groups() -> None:
    validate_prompt_resources("default", "v2")
    validate_prompt_resources("mock", "hybrid")


def test_observe_accepts_scope_specialized_result(live_server) -> None:
    from types import SimpleNamespace

    from cairn.dispatcher.controller.planner import ProbeCommand
    from cairn.dispatcher.tasks import probe as probe_task

    client, pid = live_server.client, live_server.project_id
    endpoint, _ = client.upsert_entity(
        pid, "endpoint", "https://app.test/api/users", {"methods": ["GET"], "params": ["id"]}
    )
    client.seed_coverage(
        pid,
        [
            {
                "target_entity_id": endpoint.id,
                "technique": "web/sqli",
                "identity_id": "anonymous",
                "http_method": "",
                "parameter": "",
                "priority": 0.6,
            }
        ],
    )
    command = ProbeCommand(endpoint, "web/sqli", "test", 0.6)
    fake_probe = SimpleNamespace(
        client=client,
        project_id=pid,
        worker=SimpleNamespace(name="w1"),
        intent_id=None,
        command=command,
        label="probe",
    )
    raw = json.dumps(
        {
            "accepted": True,
            "data": {
                "description": "tested",
                "techniques_applied": [
                    {
                        "target": endpoint.id,
                        "technique": "web/sqli",
                        "identity_id": "anonymous",
                        "http_method": "GET",
                        "parameter": "id",
                        "result": "not_vulnerable",
                        "details": "tested",
                    }
                ],
            },
        }
    )
    assert probe_task._observe(fake_probe, raw, None) == "success"
    state = client.get_system_state(pid)
    statuses = {
        (c.technique, c.identity_id, c.http_method, c.parameter): c.status
        for c in state.coverage
    }
    assert statuses[("web/sqli", "anonymous", "", "")] == "not_vulnerable"
    assert statuses[("web/sqli", "anonymous", "GET", "id")] == "not_vulnerable"


def test_scope_matches_canonical_trailing_slash_variant() -> None:
    entities = [
        _entity("e001", "endpoint", "https://app.test"),
        _entity("e002", "endpoint", "https://other.test/"),
    ]
    gaps = [
        _scoped_cell("e001", "web/sqli", priority=0.5),
        _scoped_cell("e002", "web/sqli", priority=0.5),
    ]
    commands = plan_probes(
        gaps, entities, EngagementPolicy(scope=["https://app.test/"]), [], set(), 9
    )
    assert [command.target.id for command in commands] == ["e001"]


def test_plan_does_not_skip_udp_service_discovery_for_tcp_endpoint() -> None:
    entities = [
        _entity("e001", "service", "10.0.0.5:53/udp"),
        _entity("e002", "endpoint", "http://10.0.0.5/"),
    ]
    gaps = [
        _scoped_cell("e001", "web/content_discovery", priority=0.7),
        _scoped_cell("e002", "web/sqli", priority=0.6),
    ]
    commands = plan_probes(gaps, entities, EngagementPolicy(), [], set(), 9)
    assert ("e001", "web/content_discovery") in {
        (command.target.id, command.technique) for command in commands
    }


def test_policy_scope_wildcard_normalizes_unicode_authority_and_root() -> None:
    entities = [
        _entity("e001", "endpoint", "https://xn--bcher-kva.example"),
        _entity("e002", "endpoint", "https://xn--bcher-kva.example/api"),
        _entity("e003", "endpoint", "https://other.test/api"),
    ]
    gaps = [
        _scoped_cell("e001", "web/sqli", priority=0.5),
        _scoped_cell("e002", "web/sqli", priority=0.5),
        _scoped_cell("e003", "web/sqli", priority=0.5),
    ]
    commands = plan_probes(
        gaps,
        entities,
        EngagementPolicy(scope=["https://BÜCHER.example/*"]),
        [],
        set(),
        9,
    )
    assert {command.target.id for command in commands} == {"e001", "e002"}


def test_probe_prompt_resolves_active_identity_by_username() -> None:
    credential = Entity(
        id="e002",
        entity_type="credential",
        name="alice:wonderland",
        attributes={"username": "alice"},
        created_at=NOW,
        updated_at=NOW,
    )
    state = SystemState(entities=[ENTITIES[0], credential], relations=[], coverage=[])
    known = json.loads(
        probe_prompt_replacements(
            ENTITIES[0], "web/xss", "do it", state, identity_id="alice"
        )["known_state"]
    )
    assert known["active_identity"]["name"] == "alice:wonderland"
    assert known["active_identity"]["id"] == credential.id


def test_policy_validation_normalizes_scope_wrappers_and_technique_keys() -> None:
    policy = EngagementPolicy(
        scope=[' "https://app.test/*" '],
        blocked_techniques=[" Web / XSS ", "---"],
        allowed_categories=[" WEB "],
        weights={"Web/XSS": 2.0, "---": 1.0},
    )
    assert policy.scope == ["https://app.test/*"]
    assert policy.blocked_techniques == ["web/xss"]
    assert policy.allowed_categories == ["web"]
    wrapped = EngagementPolicy(
        allowed_categories=["**WEB**", "``recon``"],
        scope=["`https://app.test/api`", "“*app.test*”", "<https://app.test/v2>"],
    )
    assert wrapped.allowed_categories == ["web", "recon"]
    assert wrapped.scope == [
        "https://app.test/api",
        "*app.test*",
        "https://app.test/v2",
    ]
    assert list(policy.weights) == ["web/xss"]


def test_endpoint_surface_seed_strips_wrappers_and_skips_blank_scopes() -> None:
    cells = endpoint_surface_seed(
        "e001", methods=["`get`", "**", "**POST**"], params=["`id`", "``"]
    )
    methods = {cell["http_method"] for cell in cells}
    params = {cell["parameter"] for cell in cells if cell["parameter"]}
    assert "`" not in methods
    assert "GET" in methods and "POST" in methods
    assert params == {"id"}


def test_hint_matches_trailing_slash_equivalent_endpoint_url() -> None:
    entities = [
        _entity("e001", "endpoint", "https://app.test/login/"),
        _entity("e002", "host", "10.0.0.5"),
    ]
    gaps = [_cell("e001", "web/sqli", 0.5), _cell("e002", "recon/port_scan", 0.6)]
    commands = plan_probes(
        gaps,
        entities,
        EngagementPolicy(),
        ["focus carefully on https://app.test/login"],
        set(),
        9,
    )
    assert commands[0].target.id == "e001"


def test_hint_matches_service_hostport_alias() -> None:
    entities = [
        _entity("e001", "service", "10.0.0.5:8080/tcp"),
        _entity("e002", "host", "10.0.0.6"),
    ]
    gaps = [
        _cell("e001", "recon/service_version", 0.5),
        _cell("e002", "recon/port_scan", 0.6),
    ]
    commands = plan_probes(
        gaps,
        entities,
        EngagementPolicy(),
        ["check 10.0.0.5:8080"],
        set(),
        9,
    )
    assert commands[0].target.id == "e001"


def test_observe_treats_duplicate_recorded_result_as_inconclusive(live_server) -> None:
    from types import SimpleNamespace

    from cairn.dispatcher.controller.planner import ProbeCommand
    from cairn.dispatcher.tasks import probe as probe_task

    client, pid = live_server.client, live_server.project_id
    endpoint, _ = client.upsert_entity(
        pid, "endpoint", "https://app.test/api/duplicate", {"methods": ["GET"]}
    )
    client.seed_coverage(
        pid,
        [
            {
                "target_entity_id": endpoint.id,
                "technique": "web/sqli",
                "identity_id": "anonymous",
                "http_method": "GET",
                "parameter": "",
                "priority": 0.6,
            }
        ],
    )
    client.update_coverage(
        pid,
        endpoint.id,
        "web/sqli",
        "not_vulnerable",
        identity_id="anonymous",
        http_method="GET",
    )
    command = ProbeCommand(
        endpoint, "web/sqli", "test", 0.6, http_method="GET"
    )
    fake_probe = SimpleNamespace(
        client=client,
        project_id=pid,
        worker=SimpleNamespace(name="w1"),
        intent_id=None,
        command=command,
        label="probe",
    )
    raw = json.dumps(
        {
            "accepted": True,
            "data": {
                "description": "tested again",
                "techniques_applied": [
                    {
                        "target": endpoint.id,
                        "technique": "web/sqli",
                        "identity_id": "anonymous",
                        "http_method": "GET",
                        "parameter": "",
                        "result": "not_vulnerable",
                        "details": "still not vulnerable",
                    }
                ],
            },
        }
    )
    assert probe_task._observe(fake_probe, raw, None) == "inconclusive"


def test_normalize_hints_strips_bom_and_whitespace() -> None:
    assert normalize_hints(["\ufefffocus login", " focus login "]) == ["focus login"]


def test_probe_prompt_bounds_large_target_and_related_attributes() -> None:
    target = Entity(
        id="e001",
        entity_type="endpoint",
        name="https://app.test/huge",
        attributes={"body": "x" * 5000, "methods": ["GET"]},
        created_at=NOW,
        updated_at=NOW,
    )
    neighbour = Entity(
        id="e002",
        entity_type="endpoint",
        name="https://app.test/next",
        attributes={"body": "y" * 5000},
        created_at=NOW,
        updated_at=NOW,
    )
    relation = EntityRelation(
        from_entity_id="e001",
        to_entity_id="e002",
        relation_type="discovered_from",
        created_at=NOW,
    )
    replacements = probe_prompt_replacements(
        target,
        "web/sqli",
        "test",
        SystemState(entities=[target, neighbour], relations=[relation], coverage=[]),
    )
    target_payload = json.loads(replacements["target"])
    assert len(target_payload["attributes"]["body"]) <= 2000
    assert target_payload["attributes"]["body"].endswith("\u2026")
    assert target_payload["attributes"]["methods"] == ["GET"]
    known = json.loads(replacements["known_state"])
    assert len(known["related_entities"][0]["attributes"]["body"]) <= 2000


def test_hint_matches_hyphenated_technique_alias() -> None:
    gaps = [_cell("e001", "web/authz_bypass", 0.5), _cell("e002", "recon/port_scan", 0.6)]
    commands = plan_probes(
        gaps,
        ENTITIES,
        EngagementPolicy(),
        ["focus on authz-bypass"],
        set(),
        9,
    )
    assert commands[0].technique == "web/authz_bypass"


def test_hint_matches_human_readable_technique_names_and_aliases() -> None:
    gaps = [
        _cell("e001", "web/sqli", 0.5),
        _cell("e002", "recon/port_scan", 0.6),
    ]
    commands = plan_probes(
        gaps, ENTITIES, EngagementPolicy(), ["focus on SQL injection"], set(), 9
    )
    assert commands[0].technique == "web/sqli"
    authz_gaps = [
        _cell("e001", "web/authz_bypass", 0.5),
        _cell("e002", "recon/port_scan", 0.6),
    ]
    commands = plan_probes(
        authz_gaps,
        ENTITIES,
        EngagementPolicy(),
        ["try authorization bypass"],
        set(),
        9,
    )
    assert commands[0].priority == pytest.approx(0.75)


def test_hint_matches_credential_username_alias() -> None:
    credential = Entity(
        id="e004",
        entity_type="credential",
        name="alice:secret",
        attributes={"username": "alice"},
        created_at=NOW,
        updated_at=NOW,
    )
    gaps = [
        _cell("e004", "auth/credential_reuse", 0.5),
        _cell("e002", "recon/port_scan", 0.6),
    ]
    commands = plan_probes(
        gaps,
        [credential, ENTITIES[1]],
        EngagementPolicy(),
        ["focus on alice"],
        set(),
        9,
    )
    assert commands[0].target.id == "e004"


def test_hint_matches_entity_id_with_word_boundaries() -> None:
    gaps = [_cell("e001", "web/sqli", 0.5), _cell("e002", "recon/port_scan", 0.6)]
    commands = plan_probes(
        gaps, ENTITIES, EngagementPolicy(), ["focus on e001"], set(), 9
    )
    assert commands[0].target.id == "e001"
    commands = plan_probes(
        gaps, ENTITIES, EngagementPolicy(), ["focus on e0010"], set(), 9
    )
    assert commands[0].target.id == "e002"


def test_hint_path_and_service_matching_tolerates_sentence_period() -> None:
    gaps = [_cell("e001", "web/sqli", 0.5), _cell("e002", "recon/port_scan", 0.6)]
    commands = plan_probes(
        gaps,
        ENTITIES,
        EngagementPolicy(),
        ["focus on /login."],
        set(),
        9,
    )
    assert commands[0].target.id == "e001"
    service = _entity("e001", "service", "10.0.0.5:8080/tcp")
    host = _entity("e002", "host", "10.0.0.6")
    commands = plan_probes(
        [
            _cell("e001", "recon/service_version", 0.5),
            _cell("e002", "recon/port_scan", 0.6),
        ],
        [service, host],
        EngagementPolicy(),
        ["check 10.0.0.5:8080."],
        set(),
        9,
    )
    assert commands[0].target.id == "e001"


def test_hint_full_url_matching_does_not_boost_longer_path_prefix() -> None:
    entities = [
        _entity("e001", "endpoint", "https://app.test/api"),
        _entity("e002", "endpoint", "https://app.test/api/users"),
    ]
    gaps = [
        _cell("e001", "web/sqli", 0.5),
        _cell("e002", "web/sqli", 0.5),
    ]
    commands = plan_probes(
        gaps,
        entities,
        EngagementPolicy(),
        ["focus on https://app.test/api/users"],
        set(),
        9,
    )
    assert commands[0].target.id == "e002"


def test_hint_technique_display_name_matching_respects_word_boundaries() -> None:
    gaps = [_cell("e001", "web/sqli", 0.5), _cell("e002", "recon/port_scan", 0.6)]
    commands = plan_probes(
        gaps,
        ENTITIES,
        EngagementPolicy(),
        ["check nosql injection"],
        set(),
        9,
    )
    assert commands[0].target.id == "e002"
    commands = plan_probes(
        gaps, ENTITIES, EngagementPolicy(), ["check SQL injection"], set(), 9
    )
    assert commands[0].target.id == "e001"


def test_plan_probes_voi_goal_mode_boosts_credentials_and_respects_budget() -> None:
    gaps = [
        _cell("e001", "web/xss", priority=0.5),
        _cell("e002", "auth/default_credentials", priority=0.5),
    ]
    commands = plan_probes(
        gaps,
        ENTITIES,
        EngagementPolicy(mode="goal"),
        [],
        set(),
        2,
        use_voi=True,
        mode="goal",
    )
    assert commands[0].technique == "auth/default_credentials"
    exhausted = BudgetSummary(exhausted=True, exhaustion_reason="probe budget exhausted")
    assert (
        plan_probes(
            gaps,
            ENTITIES,
            EngagementPolicy(mode="goal"),
            [],
            set(),
            2,
            use_voi=True,
            mode="goal",
            budget=exhausted,
        )
        == []
    )


def test_plan_probes_voi_frontier_boosts_uncovered_dimension() -> None:
    gaps = [
        _cell("e001", "web/sqli", priority=0.5),
        _cell("e001", "web/xss", priority=0.5),
    ]
    frontier = CoverageFrontier(
        total_cells=2,
        by_technique={
            "web/sqli": DimensionCoverage(
                total=1, conclusive=1, coverage_ratio=1.0
            ),
            "web/xss": DimensionCoverage(
                total=1, conclusive=0, untested=1, coverage_ratio=0.0
            ),
        },
    )
    commands = plan_probes(
        gaps,
        ENTITIES,
        EngagementPolicy(scheduler="voi"),
        [],
        set(),
        2,
        use_voi=True,
        mode="coverage",
        frontier=frontier,
    )
    assert commands[0].technique == "web/xss"


def test_plan_probes_marks_vulnerability_verification_commands() -> None:
    cell = CoverageCell(
        target_entity_id="e001",
        technique="web/sqli",
        status="vulnerable",
        verification="unverified",
        priority=0.5,
        updated_at=NOW,
    )
    commands = plan_probes(
        [cell], ENTITIES, EngagementPolicy(), [], set(), 1, coverage=[cell]
    )
    assert commands[0].verification is True
    assert "verify" in commands[0].intent_description
    assert "Verification pass" in commands[0].guidance


def test_assess_handles_budget_frontier_and_verification_pending() -> None:
    summary = _summary(untested=2)
    exhausted = BudgetSummary(exhausted=True, exhaustion_reason="probe budget exhausted")
    assert (
        assess(
            summary, threshold=0.9, plannable=2, in_flight=0, budget=exhausted
        ).decision
        == "budget_exhausted"
    )
    complete_frontier = CoverageFrontier(
        total_cells=2,
        conclusive_cells=2,
        untested_cells=0,
        explored_ratio=1.0,
        coverage_complete=True,
    )
    assert (
        assess(
            summary,
            threshold=1.0,
            plannable=0,
            in_flight=0,
            frontier=complete_frontier,
        ).decision
        == "converged"
    )
    pending = assess(
        summary,
        threshold=0.9,
        plannable=2,
        in_flight=0,
        verification_pending=1,
    )
    assert pending.decision == "probe"
    assert "verification" in pending.reason
    risk_frontier = CoverageFrontier(
        total_cells=2,
        conclusive_cells=1,
        untested_cells=1,
        explored_ratio=0.5,
        risk_weighted_remaining=0.01,
    )
    assert (
        assess(
            summary,
            threshold=0.9,
            plannable=1,
            in_flight=0,
            frontier=risk_frontier,
            risk_threshold=0.05,
        ).decision
        == "converged"
    )


def test_completion_report_includes_frontier_budget_and_verification_warning() -> None:
    state = SystemState(entities=ENTITIES, relations=[], coverage=[])
    frontier = CoverageFrontier(
        total_cells=2,
        conclusive_cells=1,
        untested_cells=1,
        unverified_vulnerable_cells=1,
        explored_ratio=0.5,
    )
    budget = BudgetSummary(
        exhausted=True,
        exhaustion_reason="probe budget exhausted",
        probes_used=5,
        max_probes=5,
    )
    description, _ = completion_report(
        state,
        _summary(untested=1),
        "budget limit",
        frontier=frontier,
        budget=budget,
    )
    assert "Coverage frontier" in description
    assert "Budget exhausted" in description
    assert "1 unverified vulnerable" in description


def test_probe_prompt_includes_frontier_budget_and_evidence_guidance() -> None:
    frontier = CoverageFrontier(
        total_cells=2,
        untested_cells=1,
        risk_weighted_remaining=0.5,
    )
    budget = BudgetSummary(
        mode="coverage", probes_used=1, max_probes=2, remaining_probes=1
    )
    replacements = probe_prompt_replacements(
        ENTITIES[0],
        "web/sqli",
        "do it",
        SystemState(entities=ENTITIES, relations=[], coverage=[]),
        frontier=frontier,
        budget=budget,
    )
    known = json.loads(replacements["known_state"])
    assert known["frontier"]["untested_cells"] == 1
    assert known["budget"]["remaining_probes"] == 1
    rendered = render_prompt(load_prompt("default", "probe.md"), replacements)
    assert "evidence" in rendered.lower()
    assert "scope_conditions" in rendered
