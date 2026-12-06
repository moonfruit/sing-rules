#!/usr/bin/env python
"""从标准输入读取 sing-box 配置 JSON，裁剪 rule_set / rules / outbounds 后写入标准输出。

保留的 rule_set:
  Direct, DoH, FakeIpBypass, GFW, GeoIP@CN, GeoSites@!CN, GeoSites@CN, HomeInside, Lan,
  Private, Proxy

处理流程:
  1. 仅保留白名单中的 rule_set，记录被移除的 rule_set；
     dns.rules 不参与裁剪，若其引用了被移除的 rule_set 则直接报错
  2. 扫描 route.rules：凡引用被移除 rule_set 的顶层规则一并删除，记录这些规则的 outbound
  3. 再扫描 route.rules：若规则的 outbound 落在记录集合中且该规则未引用保留的 rule_set，
     则同样删除（清理 AI/ChatGPT 这类依附出口的探测规则）
  4. 基于最终剩余规则重新统计引用，从 outbounds 中删除不再被引用的目标出口；
     同时清理其他 selector/urltest 的 outbounds 引用
  5. 计算所有 outbound 的可达集合（配置中直接引用的出口作为根，沿分组成员和 detour 继续查找），
     删除不可达的 outbound，并清理残留引用
"""

from __future__ import annotations

import json
import sys

from common.config import INFO_STATUS_RE, outbound_refs, referenced_tags, remove_outbounds, root_outbound_refs

KEEP_RULE_SETS = {
    "Direct",
    "DoH",
    "FakeIpBypass",
    "GFW",
    "GeoIP@CN",
    "GeoSites@!CN",
    "GeoSites@CN",
    "HomeInside",
    "Lan",
    "Private",
    "Proxy",
}


def rule_set_tags(rule: dict) -> list[str]:
    rs = rule.get("rule_set")
    if isinstance(rs, str):
        return [rs]
    if isinstance(rs, list):
        return [x for x in rs if isinstance(x, str)]
    return []


def rule_set_tags_deep(rule: dict) -> list[str]:
    tags = rule_set_tags(rule)
    for nested in rule.get("rules", []) or []:
        if isinstance(nested, dict):
            tags.extend(rule_set_tags_deep(nested))
    return tags


def rule_refs_any(rule: dict, targets: set[str]) -> bool:
    if any(t in targets for t in rule_set_tags(rule)):
        return True
    for nested in rule.get("rules", []) or []:
        if isinstance(nested, dict) and rule_refs_any(nested, targets):
            return True
    return False


def main() -> None:
    config = json.load(sys.stdin)

    route = config.get("route", {})
    rule_sets = route.get("rule_set", []) or []
    kept_sets = [rs for rs in rule_sets if rs.get("tag") in KEEP_RULE_SETS]
    removed_sets = sorted(
        {rs.get("tag") for rs in rule_sets if rs.get("tag") not in KEEP_RULE_SETS}
    )
    route["rule_set"] = kept_sets
    removed_set_tags = set(removed_sets)
    kept_set_tags = set(KEEP_RULE_SETS)

    # dns.rules 不做裁剪：一旦引用了被移除的 rule_set，生成的配置无法通过 sing-box check
    dangling = sorted(
        {
            tag
            for rule in (config.get("dns", {}) or {}).get("rules", []) or []
            if isinstance(rule, dict)
            for tag in rule_set_tags_deep(rule)
            if tag in removed_set_tags
        }
    )
    if dangling:
        raise SystemExit(
            "dns.rules 引用了被移除的 rule_set: "
            + ", ".join(dangling)
            + "，请将其加入 KEEP_RULE_SETS"
        )

    # Pass 1: 标记引用被删 rule_set 的规则
    removed_outbounds: set[str] = set()
    rules = route.get("rules", []) or []
    pass1_remove = [False] * len(rules)
    for i, r in enumerate(rules):
        if isinstance(r, dict) and rule_refs_any(r, removed_set_tags):
            ob = r.get("outbound")
            if isinstance(ob, str):
                removed_outbounds.add(ob)
            pass1_remove[i] = True

    # Pass 2: 级联移除——outbound 命中 removed_outbounds 且规则未引用任何保留的 rule_set
    removed_flags = list(pass1_remove)
    for i, r in enumerate(rules):
        if removed_flags[i] or not isinstance(r, dict):
            continue
        ob = r.get("outbound")
        if (
            isinstance(ob, str)
            and ob in removed_outbounds
            and not rule_refs_any(r, kept_set_tags)
        ):
            removed_flags[i] = True

    removed_rules = [r for r, rm in zip(rules, removed_flags) if rm]
    after_pass2 = [r for r, rm in zip(rules, removed_flags) if not rm]
    route["rules"] = after_pass2

    roots = set(referenced_tags(root_outbound_refs(config)))
    outbounds_to_remove = removed_outbounds - roots

    remove_outbounds(config, outbounds_to_remove)

    by_tag = {
        o["tag"]: o
        for o in config["outbounds"]
        if isinstance(o, dict) and isinstance(o.get("tag"), str)
    }
    # 信息组在面板中独立显示，即使没有路由引用也要保留它和它的出口。
    for tag, outbound in by_tag.items():
        if outbound.get("type") == "selector" and INFO_STATUS_RE.search(tag):
            roots.add(tag)
    reachable: set[str] = set()
    stack = [t for t in roots if t in by_tag]
    while stack:
        tag = stack.pop()
        if tag in reachable:
            continue
        reachable.add(tag)
        node = by_tag.get(tag)
        if not node:
            continue
        for child in referenced_tags(outbound_refs(node)):
            if isinstance(child, str) and child not in reachable and child in by_tag:
                stack.append(child)

    orphan_outbounds = by_tag.keys() - reachable
    remove_outbounds(config, orphan_outbounds)

    print("Removed rule_sets:", ", ".join(removed_sets) or "(none)", file=sys.stderr)
    print(f"Removed rules ({len(removed_rules)}):", file=sys.stderr)
    for r in removed_rules:
        print(json.dumps(r, ensure_ascii=False), file=sys.stderr)
    print(
        "Removed outbounds:",
        ", ".join(sorted(outbounds_to_remove)) or "(none)",
        file=sys.stderr,
    )
    print(
        "Removed orphan outbounds:",
        ", ".join(sorted(orphan_outbounds)) or "(none)",
        file=sys.stderr,
    )
    kept_but_shared = removed_outbounds & roots
    if kept_but_shared:
        print(
            "Kept (still referenced by configuration):",
            ", ".join(sorted(kept_but_shared)),
            file=sys.stderr,
        )

    json.dump(config, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
