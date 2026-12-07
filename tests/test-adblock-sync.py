#!/usr/bin/env python3
"""Regression tests for the declarative Loon/Egern adblock compiler."""
import importlib.util
import hashlib
import json
import os
import stat
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYNC = ROOT / "deploy/mitm/sync_adblock.py"

spec = importlib.util.spec_from_file_location("sync_adblock", SYNC)
sync = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(sync)

MODULE = r'''
#!name=test
[Rewrite]
^https:\/\/api\.example\.com\/ad reject-dict
^https:\/\/api\.example\.com\/config response-body-json-replace data.enabled false data.items []
^https:\/\/api\.example\.com\/feed response-body-json-jq '.items |= map(select(.ad != true))'
^https:\/\/api\.example\.com\/mock mock-response-body data-type=json status-code=200 data="{"ok":true}"
^https:\/\/api\.example\.com\/external response-body-json-jq jq-path="https://example.com/a.jq"
[Script]
http-response ^https:\/\/api\.example\.com script-path=https://example.com/a.js
cron "0 0 * * *" script-path=https://example.com/daily.js
[MitM]
hostname=api.example.com, *.wild.example.com
'''

parsed = sync.parse_module(MODULE, "test", "https://example.com/test.lpx")
assert parsed["hosts"] == ["api.example.com"]
assert [rule["action"] for rule in parsed["rules"]] == [
    "reject-dict", "response-body-json-replace", "response-body-json-jq",
    "mock-response-body",
]
assert parsed["rules"][1]["arguments"]["pairs"] == [
    ["data.enabled", False], ["data.items", []],
]
assert parsed["rules"][3]["arguments"]["body"] == '{"ok":true}'
assert all(rule["hosts"] == ["api.example.com"] for rule in parsed["rules"])
assert parsed["stats"] == {
    "parsed_rewrites": 4,
    "supported_rewrites": 4,
    "unreachable_rewrites": 0,
    "converted_script_rules": 0,
    "unsupported_rewrites": 1,
    "unsupported_actions": {"response-body-json-jq": 1},
    "script_declarations": 1,
    "converted_scripts": 0,
    "unported_scripts": 1,
    "imported_external_jq": 0,
    "skipped_hosts": 0,
    "declared_exact_hosts": 1,
    "declared_wildcard_hosts": 1,
    "excluded_module_hosts": 0,
    "unused_hosts": 0,
}

GROUPED_MODULE = r'''
[Rewrite]
^https:\/\/(?:api|app)\.example\.com\/ad reject-dict
[Script]
http-response ^https:\/\/script-only\.example\.com script-path=https://example.com/a.js
[MitM]
hostname=api.example.com, app.example.com, script-only.example.com
'''
grouped = sync.parse_module(GROUPED_MODULE, "grouped")
assert grouped["hosts"] == ["api.example.com", "app.example.com"]
assert grouped["rules"][0]["hosts"] == ["api.example.com", "app.example.com"]
assert grouped["stats"]["unused_hosts"] == 1
assert grouped["stats"]["unported_scripts"] == 1

WILDCARD_MODULE = r'''
[Rewrite]
^https:\/\/m5\.amap\.com\/feed reject-dict
^https:\/\/(?:api|info)\.amap\.com\/config reject-dict
^https:\/\/ads\.amap\.com\/blocked reject-dict
[MitM]
hostname=*.amap.com, -ads.amap.com
'''
wildcard = sync.parse_module(WILDCARD_MODULE, "wildcard")
assert wildcard["hosts"] == ["api.amap.com", "info.amap.com", "m5.amap.com"]
assert len(wildcard["rules"]) == 2
assert wildcard["stats"]["unreachable_rewrites"] == 1
assert wildcard["stats"]["declared_wildcard_hosts"] == 1
assert wildcard["stats"]["excluded_module_hosts"] == 1

config = {"sources": [
    {"name": "one", "url": "https://example.com/one", "enabled": True},
    {"name": "off", "url": "https://example.com/off", "enabled": False},
]}
compiled = sync.compile_sources(config, fetcher=lambda _url: MODULE)
assert compiled["stats"]["source_count"] == 1
assert compiled["stats"]["host_count"] == 1
assert compiled["stats"]["declared_host_count"] == 1
assert compiled["stats"]["excluded_host_count"] == 0
assert compiled["stats"]["rule_count"] == 4
assert compiled["stats"]["script_declarations"] == 1
assert compiled["stats"]["converted_scripts"] == 0
assert compiled["stats"]["unported_scripts"] == 1
assert compiled["failures"] == []

SCRIPT_TEXT = "const pinned = true;\n"
JQ_TEXT = ".external = true\n"


def private_fetch(url):
    return {
        "https://example.com/one": MODULE,
        "https://example.com/a.js": SCRIPT_TEXT,
        "https://example.com/a.jq": JQ_TEXT,
    }[url]


private_config = {
    "sources": [{"name": "one", "url": "https://example.com/one"}],
    "script_conversions": [{
        "name": "example script",
        "script_url": "https://example.com/a.js",
        "sha256": hashlib.sha256(SCRIPT_TEXT.encode()).hexdigest(),
        "entries": [{
            "phase": "response",
            "pattern": r"^https:\/\/api\.example\.com",
            "rules": [{
                "action": "response-body-json-jq",
                "arguments": {"program": ".script_converted = true"},
            }],
        }],
    }],
    "external_jq_pins": [{
        "name": "example jq",
        "url": "https://example.com/a.jq",
        "sha256": hashlib.sha256(JQ_TEXT.encode()).hexdigest(),
    }],
}
converted = sync.compile_sources(private_config, fetcher=private_fetch)
assert converted["stats"]["rule_count"] == 6
assert converted["stats"]["script_declarations"] == 1
assert converted["stats"]["converted_scripts"] == 1
assert converted["stats"]["unported_scripts"] == 0
assert converted["stats"]["converted_script_rules"] == 1
assert converted["stats"]["imported_external_jq"] == 1
assert converted["stats"]["unsupported_rewrites"] == 0
assert converted["stats"]["stale_pinned_resources"] == 0
assert converted["stats"]["active_script_conversion_entries"] == 1
assert any(rule["source"] == "one (script)" for rule in converted["rules"])

stale_script = sync.compile_sources(
    private_config,
    fetcher=lambda url: "changed\n" if url.endswith("a.js") else private_fetch(url),
)
assert stale_script["stats"]["converted_scripts"] == 0
assert stale_script["stats"]["unported_scripts"] == 1
assert stale_script["stats"]["stale_pinned_resources"] == 1
assert stale_script["stats"]["rule_count"] == 5

stale_jq = sync.compile_sources(
    private_config,
    fetcher=lambda url: "changed\n" if url.endswith("a.jq") else private_fetch(url),
)
assert stale_jq["stats"]["converted_scripts"] == 1
assert stale_jq["stats"]["imported_external_jq"] == 0
assert stale_jq["stats"]["unsupported_rewrites"] == 1
assert stale_jq["stats"]["rule_count"] == 5

resource_failure = sync.compile_sources(
    private_config,
    fetcher=lambda url: (_ for _ in ()).throw(RuntimeError("offline"))
    if url.endswith("a.js") else private_fetch(url),
)
assert resource_failure["stats"]["pinned_resource_failures"] == 1
assert resource_failure["stats"]["failed_sources"] == 1
assert "pinned resource unavailable" in resource_failure["failures"][0]["error"]

for invalid_private in (
    {"script_conversions": "bad"},
    {"script_conversions": [{"script_url": "http://example.com/a.js",
                              "sha256": "0" * 64, "entries": []}]},
    {"external_jq_pins": [{"url": "https://example.com/a.jq", "sha256": "BAD"}]},
):
    try:
        sync.compile_sources(invalid_private, fetcher=lambda _url: "")
    except sync.CompileError:
        pass
    else:
        raise AssertionError(f"invalid private conversion config accepted: {invalid_private!r}")

excluded = sync.compile_sources({
    "sources": [{"name": "one", "url": "https://example.com/one"}],
    "mitm_exclude_hosts": ["API.EXAMPLE.COM."],
}, fetcher=lambda _url: MODULE)
assert excluded["hosts"] == []
assert excluded["excluded_hosts"] == ["api.example.com"]
assert excluded["stats"]["declared_host_count"] == 1
assert excluded["stats"]["excluded_host_count"] == 1
assert excluded["stats"]["rule_count"] == 0
assert excluded["stats"]["excluded_rewrites"] == 4

for invalid_exclusions in ("api.example.com", ["*.example.com"], [123]):
    try:
        sync.compile_sources({"sources": [], "mitm_exclude_hosts": invalid_exclusions})
    except sync.CompileError:
        pass
    else:
        raise AssertionError(f"invalid MITM exclusions accepted: {invalid_exclusions!r}")

barrier = threading.Barrier(sync.SOURCE_FETCH_WORKERS)
worker_ids = set()
worker_lock = threading.Lock()


def concurrent_fetch(_url):
    with worker_lock:
        worker_ids.add(threading.get_ident())
    barrier.wait(timeout=10)
    return MODULE


parallel = sync.compile_sources({"sources": [
    {"name": str(index), "url": f"https://example.com/{index}"}
    for index in range(sync.SOURCE_FETCH_WORKERS)
]}, fetcher=concurrent_fetch)
assert parallel["stats"]["source_count"] == sync.SOURCE_FETCH_WORKERS
assert len(worker_ids) == sync.SOURCE_FETCH_WORKERS

partial = sync.compile_sources({"sources": [
    {"name": "one", "url": "https://example.com/one"},
    {"name": "broken", "url": "https://example.com/broken"},
]}, fetcher=lambda url: (_ for _ in ()).throw(RuntimeError("offline"))
   if url.endswith("broken") else MODULE)
assert partial["stats"]["failed_sources"] == 1
assert partial["failures"][0]["name"] == "broken"

domain_set = """
# comment
.ads.example.com
exact.example.net
*.unsupported.example.org
"""
parsed_domains = sync.parse_domain_source(
    domain_set, "domain-set", "https://example.com/domains", "domain-set")
assert parsed_domains["rules"] == [
    "DOMAIN-SUFFIX,ads.example.com", "DOMAIN,exact.example.net",
]
assert parsed_domains["stats"]["unsupported_lines"] == 1

classical = """
DOMAIN,api.ads.example.com
DOMAIN,api-noresolve.example.com,no-resolve
DOMAIN-SUFFIX,ads.example.com
DOMAIN-KEYWORD,-ad.example
IP-CIDR,192.0.2.9/24,no-resolve
PROCESS-NAME,bad
"""
parsed_classical = sync.parse_domain_source(
    classical, "classical", "https://example.com/rules", "classical")
assert parsed_classical["rules"] == [
    "DOMAIN,api.ads.example.com", "DOMAIN,api-noresolve.example.com",
    "DOMAIN-SUFFIX,ads.example.com", "DOMAIN-KEYWORD,-ad.example",
    "IP-CIDR,192.0.2.0/24,no-resolve",
]
assert parsed_classical["stats"]["unsupported_lines"] == 1

auto_list = """
# mixed plain list
.suffix.auto.example
exact.auto.example
commented.auto.example # inline comment
DOMAIN-SUFFIX,tracker.auto.example
DOMAIN-KEYWORD,ad-token
*.wild.auto.example
||unsupported.example^
"""
parsed_auto = sync.parse_domain_source(
    auto_list, "auto-list", "https://example.com/auto.list", "auto")
assert parsed_auto["rules"] == [
    "DOMAIN-SUFFIX,suffix.auto.example",
    "DOMAIN,exact.auto.example",
    "DOMAIN,commented.auto.example",
    "DOMAIN-SUFFIX,tracker.auto.example",
    "DOMAIN-KEYWORD,ad-token",
    "DOMAIN-WILDCARD,*.wild.auto.example",
]
assert parsed_auto["stats"]["unsupported_lines"] == 1

deduplicated = sync.parse_domain_source(
    "duplicate.example\n" * 1000, "duplicates", "", "auto")
assert deduplicated["rules"] == ["DOMAIN,duplicate.example"]

original_line_limit = sync.MAX_DOMAIN_SOURCE_LINES
sync.MAX_DOMAIN_SOURCE_LINES = 2
try:
    sync.parse_domain_source("one.example\ntwo.example\nthree.example", "dense", "", "auto")
except sync.CompileError as exc:
    assert "line limit" in str(exc)
else:
    raise AssertionError("dense source must be rejected before splitting into an unbounded list")
finally:
    sync.MAX_DOMAIN_SOURCE_LINES = original_line_limit

original_source_rule_limit = sync.MAX_DOMAIN_RULES_PER_SOURCE
sync.MAX_DOMAIN_RULES_PER_SOURCE = 2
try:
    sync.parse_domain_source("one.example\ntwo.example\nthree.example", "large", "", "auto")
except sync.CompileError as exc:
    assert "rule limit" in str(exc)
else:
    raise AssertionError("per-source rule limit must be enforced")
finally:
    sync.MAX_DOMAIN_RULES_PER_SOURCE = original_source_rule_limit

yaml_provider = """
name: synthetic
payload:
  - 'DOMAIN-SUFFIX,yaml-classical.example'
  - ".yaml-domain.example" # quoted domain behavior
  - plain-yaml.example # unquoted domain behavior
  - '*.wild-yaml.example'
  - {bad: mapping}
interval: 86400
"""
parsed_yaml = sync.parse_domain_source(
    yaml_provider, "auto-yaml", "https://example.com/rules.yaml", "auto")
assert parsed_yaml["rules"] == [
    "DOMAIN-SUFFIX,yaml-classical.example",
    "DOMAIN-SUFFIX,yaml-domain.example",
    "DOMAIN,plain-yaml.example",
    "DOMAIN-WILDCARD,*.wild-yaml.example",
]
assert parsed_yaml["stats"]["unsupported_lines"] == 1

json_provider = json.dumps({"payload": ["+.json.example", "json-exact.example", 7]})
parsed_json_provider = sync.parse_domain_source(
    json_provider, "auto-json", "https://example.com/rules.json", "auto")
assert parsed_json_provider["rules"] == [
    "DOMAIN-SUFFIX,json.example", "DOMAIN,json-exact.example",
]
assert parsed_json_provider["stats"]["unsupported_lines"] == 1

domain_config = {"domain_sources": [
    {"name": "one", "url": "https://example.com/one", "format": "domain-set"},
    {"name": "two", "url": "https://example.com/two", "format": "classical"},
]}
compiled_domains = sync.compile_domain_sources(
    domain_config, fetcher=lambda url: domain_set if url.endswith("one") else classical)
assert compiled_domains["stats"] == {
    "domain_source_count": 2,
    "domain_failed_sources": 0,
    "domain_rule_count": 6,
    "domain_local_rule_count": 0,
    "domain_unsupported_lines": 2,
}
domain_rules, classical_rules = sync.split_domain_rules(compiled_domains["rules"])
assert domain_rules == [
    "+.ads.example.com", "exact.example.net", "api.ads.example.com",
    "api-noresolve.example.com",
]
assert classical_rules == [
    "DOMAIN-KEYWORD,-ad.example", "IP-CIDR,192.0.2.0/24,no-resolve",
]
auto_domains, auto_classical = sync.split_domain_rules(parsed_auto["rules"])
assert auto_domains == [
    "+.suffix.auto.example", "exact.auto.example", "commented.auto.example",
    "+.tracker.auto.example", "*.wild.auto.example",
]
assert auto_classical == ["DOMAIN-KEYWORD,ad-token"]

compiled_local = sync.compile_domain_sources({
    "domain_sources": [],
    "local_domain_rules": [
        "local-exact.example",
        "+.local-suffix.example",
        "DOMAIN,local-exact.example",
        "DOMAIN-KEYWORD,local-ad-token",
    ],
})
assert compiled_local["rules"] == [
    "DOMAIN,local-exact.example",
    "DOMAIN-SUFFIX,local-suffix.example",
    "DOMAIN-KEYWORD,local-ad-token",
]
assert compiled_local["stats"] == {
    "domain_source_count": 0,
    "domain_failed_sources": 0,
    "domain_rule_count": 3,
    "domain_local_rule_count": 3,
    "domain_unsupported_lines": 0,
}
for invalid_local in ("not-a-list", [7], ["PROCESS-NAME,bad"]):
    try:
        sync.compile_domain_sources({"local_domain_rules": invalid_local})
    except sync.CompileError:
        pass
    else:
        raise AssertionError(f"invalid local rules accepted: {invalid_local!r}")

original_total_rule_limit = sync.MAX_DOMAIN_RULES_TOTAL
sync.MAX_DOMAIN_RULES_TOTAL = 2
try:
    sync.compile_domain_sources({"domain_sources": [
        {"name": "one", "url": "https://example.com/one"},
        {"name": "two", "url": "https://example.com/two"},
    ]}, fetcher=lambda url: ("one.example\ntwo.example" if url.endswith("one")
                            else "three.example"))
except sync.CompileError as exc:
    assert "compiled domain rules" in str(exc)
else:
    raise AssertionError("combined rule limit must be enforced")
finally:
    sync.MAX_DOMAIN_RULES_TOTAL = original_total_rule_limit

original_source_limit = sync.MAX_ADBLOCK_SOURCES
sync.MAX_ADBLOCK_SOURCES = 1
try:
    sync.compile_domain_sources({"domain_sources": [
        {"url": "https://example.com/one"},
        {"url": "https://example.com/two"},
    ]}, fetcher=lambda _url: "one.example")
except sync.CompileError as exc:
    assert "source limit" in str(exc)
else:
    raise AssertionError("source count limit must be enforced")
finally:
    sync.MAX_ADBLOCK_SOURCES = original_source_limit

with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    provider = root / "provider.yaml"
    sync.atomic_write_provider(str(provider), compiled_domains["rules"])
    assert provider.read_text(encoding="utf-8").startswith(
        'payload:\n  - "DOMAIN-SUFFIX,ads.example.com"\n')
    assert os.stat(provider).st_mode & 0o777 == 0o600

    converter = root / "fake-mihomo"
    converter.write_text(
        "#!/bin/sh\n"
        "test \"$1 $2 $3\" = \"convert-ruleset domain text\" || exit 2\n"
        "cp \"$4\" \"$5\"\n",
        encoding="utf-8",
    )
    converter.chmod(converter.stat().st_mode | stat.S_IXUSR)
    mrs = root / "provider.mrs"
    sync.atomic_write_domain_mrs(str(mrs), domain_rules, str(converter))
    assert mrs.read_text(encoding="utf-8").splitlines() == domain_rules
    assert os.stat(mrs).st_mode & 0o777 == 0o600

    failing = root / "failing-mihomo"
    failing.write_text("#!/bin/sh\nexit 9\n", encoding="utf-8")
    failing.chmod(failing.stat().st_mode | stat.S_IXUSR)
    mrs.write_bytes(b"previous")
    try:
        sync.atomic_write_domain_mrs(str(mrs), domain_rules, str(failing))
    except sync.CompileError:
        pass
    else:
        raise AssertionError("failed MRS conversion must be rejected")
    assert mrs.read_bytes() == b"previous"

    fallback = root / "classical.yaml"
    sync.atomic_write_provider(str(fallback), classical_rules)
    assert fallback.read_text(encoding="utf-8").splitlines() == [
        "payload:",
        '  - "DOMAIN-KEYWORD,-ad.example"',
        '  - "IP-CIDR,192.0.2.0/24,no-resolve"',
    ]

    current = root / "sources.json"
    defaults = root / "defaults.json"
    current.write_text(json.dumps({
        "sources": [],
        "mitm_exclude_hosts": ["private.example.com"],
        "compatibility_routes": [
            {"type": "domain", "value": "private.example.com", "outbound": "private"},
        ],
    }), encoding="utf-8")
    defaults.write_text(json.dumps({"sources": [1], "domain_sources": [2]}), encoding="utf-8")
    assert sync.merge_source_defaults(str(current), str(defaults))
    assert json.loads(current.read_text(encoding="utf-8")) == {
        "sources": [], "domain_sources": [2],
        "mitm_exclude_hosts": ["private.example.com"],
        "compatibility_routes": [
            {"type": "domain", "value": "private.example.com", "outbound": "private"},
        ],
    }
    assert not sync.merge_source_defaults(str(current), str(defaults))

with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    cache = root / "modules"
    source_path = root / "sources.json"
    source_path.write_text(json.dumps({
        "sources": [{"name": "one", "url": "https://example.com/one"}],
    }), encoding="utf-8")
    assert sync.pin_missing_modules(
        str(source_path), fetcher=lambda _url: MODULE, cache_dir=str(cache)) == 1
    pinned_config = json.loads(source_path.read_text(encoding="utf-8"))
    approved = hashlib.sha256(MODULE.encode()).hexdigest()
    assert pinned_config["sources"][0]["sha256"] == approved
    cached_files = list(cache.glob("*.lpx"))
    assert len(cached_files) == 1
    assert os.stat(cached_files[0]).st_mode & 0o777 == 0o600

    first = sync.compile_sources(
        pinned_config, fetcher=lambda _url: MODULE,
        module_cache_dir=str(cache), require_module_pins=True)
    assert first["stats"]["pending_module_updates"] == 0
    changed_module = MODULE.replace(r"\/ad reject-dict", r"\/new-ad reject-dict")
    pending = sync.compile_sources(
        pinned_config, fetcher=lambda _url: changed_module,
        module_cache_dir=str(cache), require_module_pins=True)
    assert pending["stats"]["pending_module_updates"] == 1
    assert pending["rules"] == first["rules"], "unapproved module must keep last-known-good rules"
    assert pending["pending_updates"][0]["approved_sha256"] == approved
    assert pending["pending_updates"][0]["sha256"] == hashlib.sha256(
        changed_module.encode()).hexdigest()
    update = pending["pending_updates"][0]
    assert update["added_rule_count"] == 1
    assert update["removed_rule_count"] == 1
    assert update["added_rules"][0]["action"] == "reject-dict"
    assert "new-ad" in update["added_rules"][0]["pattern"]
    assert "/ad" in update["removed_rules"][0]["pattern"]

    missing_cache = sync.compile_sources(
        pinned_config, fetcher=lambda _url: changed_module,
        module_cache_dir=str(root / "missing-cache"), require_module_pins=True)
    assert missing_cache["stats"]["failed_sources"] == 1
    assert "last-known-good cache is missing" in missing_cache["failures"][0]["error"]

    cached = sync.compile_sources(
        pinned_config,
        fetcher=lambda _url: (_ for _ in ()).throw(RuntimeError("offline")),
        module_cache_dir=str(cache), require_module_pins=True)
    assert cached["stats"]["cached_module_sources"] == 1
    assert cached["rules"] == first["rules"]

    unpinned = sync.compile_sources(
        {"sources": [{"url": "https://example.com/unapproved"}]},
        fetcher=lambda _url: MODULE, module_cache_dir=str(cache),
        require_module_pins=True)
    assert unpinned["stats"]["source_count"] == 0
    assert "not approved" in unpinned["failures"][0]["error"]

try:
    sync.parse_action("response-body-json-jq", "'env'")
except sync.CompileError:
    pass
else:
    raise AssertionError("unsafe jq capability must be rejected")

# Loon 3.5 JS-style syntax, character-class & exact-host regex matching, and IP filtering.
LOON35_MODULE = r'''
#!name=loon35-test
[Rewrite]
request if ${url} ~= /^https:\/\/ap[ip]\.example\.com\/ad$/i then reject_dict()
request if ${url} ~= /^https:\/\/node\d?-api\.example\.com\/dns\?/i then reject(200)
response if ${url} ~= /^https:\/\/api\.example\.com\/feed\?/i then response.json.delete(["$.data.ad", "$.data.promo"])
response if ${url} ~= /^https:\/\/api\.example\.com\/empty\?/i then response.json.jq("")
response if ${url} ~= /^https:\/\/api\.example\.com\/mock$/i then response.body.mock("text", "AAAAAAA=", 200, true)
response if ${url} ~= /^https:\/\/api\.example\.com\/mock$/i then response.header.add("grpc-status", "0")
request if ${url} ~= /^https:\/\/undeclared\.example\.com\/ad$/i then reject(404)
[Script]
response if ${url} ~= /^https:\/\/api\.example\.com\/script$/i then script("https://example.com/s.js")
[MitM]
hostname=198.51.100.10, api.example.com, app.example.com, node2-api.example.com
'''
parsed35 = sync.parse_module(LOON35_MODULE, "loon35", "https://example.com/loon35.lpx")
assert "198.51.100.10" not in parsed35["hosts"], "pure IP literals must not enter MITM host list"
assert parsed35["stats"]["skipped_hosts"] == 1
assert parsed35["hosts"] == ["api.example.com", "app.example.com", "node2-api.example.com"]
assert parsed35["stats"]["unsupported_rewrites"] == 0, "empty response.json.jq should be a no-op"
assert parsed35["stats"]["unreachable_rewrites"] == 1, "undeclared host must remain unreachable"
assert parsed35["stats"]["script_declarations"] == 1
by_action = {r["action"]: r for r in parsed35["rules"]}
assert by_action["reject-dict"]["hosts"] == ["api.example.com", "app.example.com"]
assert by_action["reject-200"]["hosts"] == ["node2-api.example.com"]
assert by_action["response-body-json-del"]["arguments"]["values"] == ["data.ad", "data.promo"]
assert by_action["mock-response-body"]["arguments"]["base64"] is True
assert by_action["response-header-add"]["arguments"]["values"] == ["grpc-status", "0"]

# Module [Rule] extraction: REJECT enters reject_rules; DIRECT/PROXY enters allow_domains.
RULE_ONLY_MODULE = r'''
#!name=rule-only-test
[Rule]
DOMAIN, sdk.ads.example.com, REJECT // inline comment
DOMAIN-SUFFIX, track.example.com, REJECT-DROP
DOMAIN-KEYWORD, adtracker, REJECT
DOMAIN-KEYWORD, ad, REJECT
IP-CIDR, 198.51.100.5/32, REJECT, no-resolve
DOMAIN, login.track.example.com, DIRECT
DOMAIN-SUFFIX, safe.example.org, PROXY
USER-AGENT, "BadSDK*", REJECT
'''
parsed_rules = sync.parse_module(RULE_ONLY_MODULE, "rule-only", "https://example.com/r.lpx")
assert parsed_rules["reject_rules"] == [
    "DOMAIN,sdk.ads.example.com",
    "DOMAIN-SUFFIX,track.example.com",
    "DOMAIN-KEYWORD,adtracker",
    "DOMAIN-KEYWORD,ad",
    "IP-CIDR,198.51.100.5/32,no-resolve",
]
assert parsed_rules["allow_domains"] == [
    "full:login.track.example.com",
    "domain:safe.example.org",
]
mos_lines = sync.build_mosdns_reject_lines(parsed_rules["reject_rules"] + ["DOMAIN-WILDCARD,*.wild.example.net"])
assert mos_lines == [
    "full:sdk.ads.example.com",
    "domain:track.example.com",
    "keyword:adtracker",
    "domain:wild.example.net",
], f"unexpected mosdns reject lines: {mos_lines}"

compiled_rule_only = sync.compile_sources(
    {"sources": [{"name": "r", "url": "https://example.com/r.lpx"}],
     "mitm_exclude_hosts": ["keep.example.com"]},
    fetcher=lambda _url: RULE_ONLY_MODULE,
)
assert compiled_rule_only["module_reject_rules"] == parsed_rules["reject_rules"]
assert "full:keep.example.com" in compiled_rule_only["allow_domains"]
assert "full:login.track.example.com" in compiled_rule_only["allow_domains"]

print("adblock-sync regression OK")
