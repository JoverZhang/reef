from __future__ import annotations

import copy
import re
from typing import Any
from urllib.parse import urlsplit

from subscriptions.upstream import fetch_nodes, validate_nodes


INPUT_KEYS = {"proxies", "proxy-providers", "proxy-groups", "exits", "pools"}
PROBE_URL = "https://www.gstatic.com/generate_204"


def _name(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value.strip() or value != value.strip() or any(
        ord(c) < 32 or c in ",=\x7f\x85\u2028\u2029" for c in value
    ):
        raise ValueError(f"{label} must be a name representable in both clients")


def _mapping(value: Any, fields: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) - fields:
        raise ValueError(f"{label} contains unsupported fields or is not a mapping")


def _patterns(value: Any, label: str) -> list[re.Pattern]:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a regular expression string")
    try:
        return [re.compile(pattern) for pattern in value.split("`") if pattern]
    except re.error:
        raise ValueError(f"{label} has an unsupported regular expression") from None


def _url(value: Any, label: str) -> None:
    try:
        parsed = urlsplit(value) if isinstance(value, str) else None
        valid = (
            parsed and parsed.scheme in {"http", "https"} and parsed.hostname
            and (parsed.port is None or 1 <= parsed.port <= 65535)
            and not any(c.isspace() or ord(c) < 32 for c in value)
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValueError(f"{label} must be an HTTP(S) URL")


def validate_input(values: dict[str, Any]) -> None:
    proxies = values.get("proxies", [])
    if not isinstance(proxies, list):
        raise ValueError("proxies must be a list")
    validate_nodes(proxies, "proxies", set(), allow_dialer=True)
    providers = values.get("proxy-providers", {})
    if not isinstance(providers, dict):
        raise ValueError("proxy-providers must be a mapping")
    for index, (name, spec) in enumerate(providers.items(), start=1):
        label = f"proxy-provider #{index}"
        _name(name, label)
        _mapping(spec, {
            "type", "url", "upstreams", "payload", "filter", "exclude-filter",
            "exclude-type", "override",
        }, label)
        if spec.get("type") not in ("http", "inline"):
            raise ValueError(f"{label} type must be http or inline")
        if spec["type"] == "http":
            if ("url" in spec) == ("upstreams" in spec):
                raise ValueError(f"{label} requires either url or upstreams")
            if "upstreams" in spec:
                if not isinstance(spec["upstreams"], list) or not spec["upstreams"]:
                    raise ValueError(f"{label} upstreams must be a nonempty list")
                for position, source in enumerate(spec["upstreams"], start=1):
                    source_label = f"{label} upstream #{position}"
                    _mapping(source, {"name", "url"}, source_label)
                    _name(source.get("name"), f"{source_label} name")
                    _url(source.get("url"), f"{source_label} url")
            else:
                _url(spec["url"], f"{label} url")
            if "payload" in spec:
                raise ValueError(f"{label} HTTP fallback payload is not supported")
        elif not isinstance(spec.get("payload"), list) or {"url", "upstreams"}.intersection(spec):
            raise ValueError(f"{label} inline type requires payload and no upstream URLs")
        else:
            validate_nodes(spec["payload"], label, set(), allow_dialer=True)
        for key in ("filter", "exclude-filter"):
            _patterns(spec.get(key, ""), f"{label} {key}")
        if not isinstance(spec.get("exclude-type", ""), str):
            raise ValueError(f"{label} exclude-type must be a string")
        override = spec.get("override", {})
        _mapping(override, {"additional-prefix", "additional-suffix", "dialer-proxy"}, f"{label} override")
        if any(not isinstance(value, str) for value in override.values()):
            raise ValueError(f"{label} name overrides must be strings")
        if "dialer-proxy" in override:
            _name(override["dialer-proxy"], f"{label} dialer-proxy")

    groups = values.get("proxy-groups", [])
    if not isinstance(groups, list):
        raise ValueError("proxy-groups must be a list")
    names = set()
    for index, group in enumerate(groups, start=1):
        label = f"proxy-group #{index}"
        _mapping(group, {
            "name", "type", "proxies", "use", "url", "interval", "timeout", "tolerance",
            "lazy", "include-all", "include-all-proxies", "include-all-providers",
        }, label)
        name = group.get("name")
        _name(name, label)
        if name in names or name in {"Reef", "DIRECT", "REJECT", "GLOBAL", "direct", "reject"}:
            raise ValueError(f"{label} has a duplicate or reserved name")
        names.add(name)
        if group.get("type") not in ("select", "url-test"):
            raise ValueError(f"{label} type must be select or url-test")
        if group["type"] == "select" and {"url", "interval", "timeout", "tolerance", "lazy"}.intersection(group):
            raise ValueError(f"{label} probe fields require type url-test")
        for key in ("proxies", "use"):
            members = group.get(key, [])
            if not isinstance(members, list):
                raise ValueError(f"{label} {key} must be a list")
            for member in members:
                _name(member, f"{label} {key}")
        for key in ("lazy", "include-all", "include-all-proxies", "include-all-providers"):
            if key in group and type(group[key]) is not bool:
                raise ValueError(f"{label} {key} must be a boolean")
        for key in ("interval", "timeout", "tolerance"):
            if key in group and (
                type(group[key]) is not int or group[key] < (0 if key == "tolerance" else 1)
            ):
                raise ValueError(f"{label} {key} must be a valid integer")
        if "url" in group:
            _url(group["url"], f"{label} url")
    if groups and "PROXY" not in names:
        raise ValueError("proxy-groups must define PROXY for the three profile templates")
    if "exits" in values or "pools" in values:
        exits, pools = values.get("exits"), values.get("pools")
        if not isinstance(exits, list) or not exits:
            raise ValueError("exits must be a nonempty list of inline provider names")
        if not isinstance(pools, dict) or not pools:
            raise ValueError("pools must be a nonempty mapping of stable numeric IDs to pool objects")
        if groups:
            raise ValueError("exits/pools cannot be combined with explicit proxy-groups")
        if proxies:
            raise ValueError("top-level proxies are unused with exits/pools; use an inline exit provider")
        for index, name in enumerate(exits, start=1):
            label = f"relay exit #{index}"
            _name(name, label)
            if name not in providers or providers[name]["type"] != "inline":
                raise ValueError(f"{label} must reference an inline proxy-provider")
            spec = providers[name]
            if "dialer-proxy" in spec.get("override", {}) or any(
                "dialer-proxy" in node for node in spec["payload"]
            ):
                raise ValueError(f"{label} must not already define dialer-proxy")
        if len(set(exits)) != len(exits):
            raise ValueError("exits contains duplicate provider names")
        ids = set()
        for key, pool in pools.items():
            if type(key) not in (int, str) or not re.fullmatch(r"[1-9][0-9]*", str(key)) or str(key) in ids:
                raise ValueError("pools requires unique positive numeric IDs without leading zeros")
            ids.add(str(key))
            label = f"pool #{key}"
            _mapping(pool, {"name", "relay", "relay-exclude-endpoints"}, label)
            _name(pool.get("name"), "pool provider")
            if type(pool.get("relay", False)) is not bool:
                raise ValueError("pool relay must be a boolean")
            if pool["name"] not in providers or pool["name"] in exits:
                raise ValueError("pool must reference an existing non-exit provider")
            if "relay-exclude-endpoints" in pool:
                exclusions = pool["relay-exclude-endpoints"]
                if not pool.get("relay", False) or not isinstance(exclusions, dict):
                    raise ValueError(f"{label} relay-exclude-endpoints must be a mapping on a relay-enabled pool")
                for exit_name, endpoints in exclusions.items():
                    if exit_name not in exits:
                        raise ValueError(f"{label} relay-exclude-endpoints must reference a configured exit")
                    payload_names = {node["name"] for node in providers[exit_name]["payload"]}
                    if not isinstance(endpoints, list) or not endpoints or any(
                        not isinstance(endpoint, str) or endpoint not in payload_names
                        for endpoint in endpoints
                    ):
                        raise ValueError(f"{label} relay-exclude-endpoints must list existing payload endpoint names")
        if len({pool["name"] for pool in pools.values()}) != len(pools):
            raise ValueError("pools contains duplicate provider names")
        used = set(exits) | {pool["name"] for pool in pools.values()}
        for index, name in enumerate(providers, start=1):
            if name not in used:
                raise ValueError(f"proxy-provider #{index} is unused; reference it in exits or pools, or remove it")


def provider_upstreams(spec: dict) -> list[dict]:
    if spec["type"] != "http":
        return []
    return spec["upstreams"] if "upstreams" in spec else [{"url": spec["url"]}]


def load_providers(
    specs: dict[str, dict], exits: list[str] | None = None,
    *, original_names: dict[str, dict[str, str]] | None = None, tunnel: dict | None = None,
) -> tuple[list[dict], dict[str, list[str]]]:
    nodes: dict[str, dict] = {}
    members = {}
    cache = {}
    for index, (name, spec) in enumerate(specs.items(), start=1):
        label = f"proxy-provider #{index}"
        include = _patterns(spec.get("filter", ""), f"{label} filter")
        exclude = _patterns(spec.get("exclude-filter", ""), f"{label} exclude-filter")
        excluded_types = spec.get("exclude-type", "").split("|")
        selected = {}
        originals = {}
        override = spec.get("override", {})
        sources = provider_upstreams(spec) if spec["type"] == "http" else [{}]
        for source in sources:
            if spec["type"] == "http":
                url = source["url"]
                if url not in cache:
                    cache[url] = fetch_nodes(url, f"upstream URL #{len(cache) + 1} ({label})", tunnel=tunnel)
                candidates = cache[url]
            else:
                candidates = spec["payload"]
            prefix = f"{source['name']} | " if "name" in source else ""
            for candidate in candidates:
                if (
                    (include and not any(pattern.search(candidate["name"]) for pattern in include))
                    or any(pattern.search(candidate["name"]) for pattern in exclude)
                    or candidate["type"] in excluded_types
                ):
                    continue
                node = copy.deepcopy(candidate)
                node["name"] = (
                    override.get("additional-prefix", "") + prefix + node["name"]
                    + override.get("additional-suffix", "")
                )
                if exits and name in exits:
                    node["name"] = f"{name} | {node['name']}"
                if "dialer-proxy" in override:
                    node["dialer-proxy"] = override["dialer-proxy"]
                if node["name"] in selected and node != selected[node["name"]]:
                    raise ValueError(f"{label} has a conflicting node name")
                selected.setdefault(node["name"], node)
                originals[node["name"]] = candidate["name"]
        if not selected:
            raise ValueError(f"{label} has no nodes after filtering")
        validate_nodes(list(selected.values()), label, set(), allow_dialer=True)
        for node in selected.values():
            if node["name"] in nodes and node != nodes[node["name"]]:
                raise ValueError(f"{label} has a conflicting node name")
            nodes.setdefault(node["name"], node)
        members[name] = list(selected)
        if original_names is not None:
            original_names[name] = originals
    return list(nodes.values()), members


def relay_memberships(
    providers: dict[str, list[str]], original_names: dict[str, dict[str, str]],
    exits: list[str], pools: dict[str, dict[str, Any]],
) -> dict[str, dict[str, list[str]]]:
    """Return eligible endpoint names by exit and relay pool in configuration order."""
    paths = {}
    for index, name in enumerate(exits, start=1):
        paths[name] = {}
        for pool_id, pool in pools.items():
            if not pool["relay"]:
                continue
            excluded = set(pool.get("relay-exclude-endpoints", {}).get(name, []))
            members = [
                member for member in providers[name] if original_names[name][member] not in excluded
            ]
            if not members:
                raise ValueError(f"Relay exit #{index} via pool #{pool_id} has no endpoints after exclusions")
            paths[name][pool["name"]] = members
    return paths


def relay_groups(
    nodes: list[dict], providers: dict[str, list[str]], exits: list[str], pools: list[str],
    relay_paths: dict[str, dict[str, list[str]]],
) -> tuple[list[dict], list[dict]]:
    by_name = {node["name"]: node for node in nodes}
    exit_names = {name for provider in exits for name in providers[provider]}
    result = [node for node in nodes if node["name"] not in exit_names]
    choices = []
    groups = [{"name": "PROXY", "type": "select", "proxies": choices}]
    for name in exits:
        paths = [
            (f"RELAY | {name} | {pool}", f"POOL | {pool}", members)
            for pool, members in relay_paths[name].items()
        ]
        paths.append((f"DIRECT | {name}", None, providers[name]))
        for path, dialer, endpoints in paths:
            members = []
            for member in endpoints:
                node = copy.deepcopy(by_name[member])
                endpoint_name = member.removeprefix(name + " | ")
                node["name"] = path if len(endpoints) == 1 else f"{path} | {endpoint_name}"
                if dialer:
                    node["dialer-proxy"] = dialer
                result.append(node)
                members.append(node["name"])
            choices.append(path)
            if len(members) > 1:
                groups.append({"name": path, "type": "url-test", "proxies": members})
    for name in pools:
        group_name = f"POOL | {name}"
        choices.append(group_name)
        groups.append({"name": group_name, "type": "url-test", "use": [name]})
    return result, groups


def resolve_groups(
    groups: list[dict], providers: dict[str, list[str]], top_names: list[str], all_names: list[str],
) -> list[dict]:
    group_names = {group["name"] for group in groups}
    if group_names.intersection(all_names):
        raise ValueError("proxy-group name conflicts with a node")
    result = []
    for index, group in enumerate(groups, start=1):
        label = f"proxy-group #{index}"
        selected = list(group.get("proxies", []))
        if group.get("include-all") or group.get("include-all-proxies"):
            selected.extend(sorted(top_names))
        uses = group.get("use", [])
        if group.get("include-all") or group.get("include-all-providers"):
            uses = sorted(providers)
        for name in uses:
            if name not in providers:
                raise ValueError(f"{label} references an unknown proxy-provider")
            selected.extend(providers[name])
        selected = list(dict.fromkeys(selected))
        if not selected:
            raise ValueError(f"{label} has no members")
        if set(selected) - set(all_names) - group_names - {"DIRECT", "REJECT"}:
            raise ValueError(f"{label} references an unknown node or group")
        resolved = {key: value for key, value in group.items() if key not in {
            "use", "include-all", "include-all-proxies", "include-all-providers",
        }}
        resolved["proxies"] = selected
        if group["type"] == "url-test":
            for key, value in {"url": PROBE_URL, "interval": 300, "timeout": 5000,
                               "tolerance": 50, "lazy": True}.items():
                resolved.setdefault(key, value)
        result.append(resolved)
    return result


def validate_chains(proxies: list[dict], groups: list[dict], managed_names: list[str]) -> None:
    edges = {group["name"]: group["proxies"] for group in groups}
    known = set(edges) | {node["name"] for node in proxies} | set(managed_names) | {"DIRECT", "REJECT"}
    for index, node in enumerate(proxies, start=1):
        if "dialer-proxy" not in node:
            continue
        if not groups:
            raise ValueError("client-side relay requires explicit proxy-groups including PROXY")
        target = node["dialer-proxy"]
        if target not in known:
            raise ValueError(f"proxy node #{index} dialer-proxy references an unknown node or group")
        edges[node["name"]] = [target]
    visited, active = set(), set()

    def visit(name: str) -> None:
        if name in active:
            raise ValueError("proxy/group references contain a cycle")
        if name in visited:
            return
        active.add(name)
        for child in edges[name]:
            if child in edges:
                visit(child)
        active.remove(name)
        visited.add(name)

    for name in edges:
        visit(name)


def qx_policies(groups: list[dict], node_aliases: dict[str, str]) -> tuple[list[str], str, int]:
    aliases = {**node_aliases, "DIRECT": "direct", "REJECT": "reject"}
    aliases.update({group["name"]: group["name"] for group in groups})
    aliases["PROXY"] = "Reef"
    lines, probes = [], set()
    for index, group in enumerate(groups, start=1):
        if group["type"] == "select" and {"url", "interval", "timeout", "tolerance", "lazy"}.intersection(group):
            raise ValueError(f"proxy-group #{index} health-check options require url-test for QX conversion")
        if group["type"] == "url-test":
            if group["timeout"] > 5000:
                raise ValueError(f"proxy-group #{index} timeout exceeds the QX limit of 5000 ms")
            if set(group["proxies"]) & {item["name"] for item in groups}:
                raise ValueError(f"proxy-group #{index}: QX latency groups cannot contain other groups")
        members = list(dict.fromkeys(aliases[name] for name in group["proxies"] if name in aliases))
        if not members:
            raise ValueError(f"proxy-group #{index} has no Quantumult X-compatible members")
        kind = "static" if group["type"] == "select" else "url-latency-benchmark"
        line = f"{kind}={aliases[group['name']]}, " + ", ".join(members)
        if kind == "url-latency-benchmark":
            probes.add((group["url"], group["timeout"]))
            line += f", check-interval={group['interval']}, tolerance={group['tolerance']}"
            line += ", alive-checking=" + ("false" if group["lazy"] else "true")
        lines.append(line)
    if len(probes) > 1:
        raise ValueError("Quantumult X latency groups require one common probe URL and timeout")
    url, timeout = next(iter(probes), (PROBE_URL, 5000))
    # QX requires HTTP probes; only the built-in endpoint has a known HTTP equivalent.
    if url == PROBE_URL:
        url = url.replace("https://", "http://", 1)
    if not url.startswith("http://"):
        raise ValueError("Quantumult X server_check_url requires an HTTP probe URL")
    return lines, url, timeout
