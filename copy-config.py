#!/usr/bin/env python
"""
生成移动端配置，移除 Block 相关的规则和 rule_set 引用，以及 outbounds 中的 "全球拦截"。

同时裁剪 outbound：
  1. 删除以 '👍' / '🛢️' 结尾的 urltest 及其引用
  2. 仅按白名单裁剪 urltest 及其引用
     (白名单: 自动选择 / 自然选择 / 美国节点 / 以 🎬 结尾)
     优先保留省流节点和它使用的供应商组，缺少省流节点时保留自动选择。
     Ash 省流测速排除测试和备用入口，手动组保留这些节点。
     自然选择 AI 与自然选择 ChatGPT 的节点相同时，统一使用 ChatGPT 组
  3. 剩余 urltest 中 interval < 3m 时移除该字段
  4. 把 '👻 透明代理' 等 selector 的默认出口提到首位
  5. 清理 outbounds 为空的 selector：信息型节点 (形如 '🌸 NanoCloud 🔴 (...)') 优先指向同供应商的省流组，其次使用默认出口，
     其余直接删除并级联清理
"""

import json
import re
import sys
import unicodedata
from enum import Enum
from typing import Any

from common.config import INFO_STATUS_RE, outbound_refs, remove_outbounds, root_outbound_refs

BLOCK_OUTBOUND = "全球拦截"

PRUNE_SUFFIXES = ("👍", "🛢️")

URLTEST_KEEP_KEYWORDS = ("自动选择", "自然选择", "美国节点")
URLTEST_KEEP_SUFFIX = "🎬"

INTERVAL_THRESHOLD_SECONDS = 180

DEFAULT_OUTBOUND = "🔰 默认出口"
ASH_CHEAP = "👻 Ash 🛢️"

# 这些 selector 在 iPhone / Apple TV 上默认走代理，把默认出口提到首位
DEFAULT_FIRST_SELECTORS = ("👻 透明代理",)


class Action(Enum):
    REMOVE = 1
    REPLACED = 2
    KEEP = 3


def filter_rules(rules) -> list[Any]:
    filtered = []
    for rule in rules:
        action, value = _is_block_rule(rule)
        if action == Action.REMOVE:
            continue
        if action == Action.REPLACED:
            rule["rule_set"] = value
        filtered.append(rule)
    return filtered


def _is_block_rule(rule) -> tuple[Action, list[str] | None]:
    """检查规则是否应完全移除或需要从中删除 Block"""
    rs = rule.get("rule_set")
    if rs == "Block":
        return Action.REMOVE, None
    if isinstance(rs, list):
        if rs == ["Block"]:
            return Action.REMOVE, None
        if "Block" in rs:
            return Action.REPLACED, [x for x in rs if x != "Block"]
    return Action.KEEP, None


def filter_rule_sets(rule_sets) -> list[Any]:
    filtered = []
    for rs in rule_sets:
        if rs.get("tag") == "Block":
            continue
        filtered.append(rs)
    return filtered


def _block_outbound_tags(outbounds) -> set[str]:
    return {ob["tag"] for ob in outbounds if isinstance(ob.get("tag"), str) and BLOCK_OUTBOUND in ob["tag"]}


def _is_kept_urltest(tag: str) -> bool:
    if tag.endswith(PRUNE_SUFFIXES):
        return False
    if tag.endswith(URLTEST_KEEP_SUFFIX):
        return True
    return any(kw in tag for kw in URLTEST_KEEP_KEYWORDS)


def _keep_mobile_selection(config: dict) -> set[str]:
    groups = {ob["tag"]: ob for ob in config["outbounds"] if ob.get("type") in ("selector", "urltest")}
    cheap, auto = "🛢️ 省流节点", "♻️ 自动选择"
    if cheap in groups and auto in groups:
        _replace_outbound(config, auto, cheap)
    selected = groups.get(cheap) or groups.get(auto)
    if not selected:
        return set()
    return {selected["tag"], *selected["outbounds"]}


def _urltest_tags_to_remove(outbounds, providers: set[str]) -> set[str]:
    return {
        ob["tag"]
        for ob in outbounds
        if ob.get("type") == "urltest" and isinstance(ob.get("tag"), str) and ob["tag"] not in providers
        and not _is_kept_urltest(ob["tag"])
    }


def _merge_natural_ai_group(config: dict) -> None:
    ai = "🤖 自然选择 AI"
    chatgpt = "🤖 自然选择 ChatGPT"
    groups = {
        ob["tag"]: ob.get("outbounds", [])
        for ob in config["outbounds"]
        if ob.get("tag") in (ai, chatgpt) and ob.get("type") in ("selector", "urltest")
    }
    if ai not in groups or chatgpt not in groups or set(groups[ai]) != set(groups[chatgpt]):
        return

    _replace_outbound(config, ai, chatgpt)


def _replace_outbound(config: dict, source: str, target: str) -> None:
    _replace_outbound_refs(config, source, target)
    remove_outbounds(config, {source})


def _replace_outbound_refs(config: dict, source: str, target: str) -> None:
    fields = list(root_outbound_refs(config))
    for ob in config["outbounds"]:
        fields.extend(outbound_refs(ob))
    for options, key in fields:
        value = options.get(key)
        if value == source:
            options[key] = target
        elif isinstance(value, list) and source in value:
            first = next(i for i, tag in enumerate(value) if tag in (source, target))
            rest = [tag for tag in value[first + 1 :] if tag not in (source, target)]
            options[key] = [*value[:first], target, *rest]


_DURATION_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([a-zµμ]+)")
_UNIT_SECONDS = {
    "ns": 1e-9,
    "us": 1e-6,
    "µs": 1e-6,
    "μs": 1e-6,
    "ms": 1e-3,
    "s": 1.0,
    "m": 60.0,
    "h": 3600.0,
}


def _parse_duration_seconds(value: Any) -> float | None:
    """解析 Go time.Duration 风格字符串，失败返回 None。"""
    if not isinstance(value, str) or not value:
        return None
    total = 0.0
    pos = 0
    for m in _DURATION_RE.finditer(value):
        if m.start() != pos:
            return None
        unit = m.group(2)
        if unit not in _UNIT_SECONDS:
            return None
        total += float(m.group(1)) * _UNIT_SECONDS[unit]
        pos = m.end()
    if pos != len(value):
        return None
    return total


def _trim_short_intervals(outbounds, threshold_seconds: float) -> None:
    for ob in outbounds:
        if ob.get("type") != "urltest":
            continue
        seconds = _parse_duration_seconds(ob.get("interval"))
        if seconds is not None and seconds < threshold_seconds:
            ob.pop("interval", None)


def _promote_default_outbound(outbounds) -> None:
    """把 DEFAULT_FIRST_SELECTORS 中 selector 的默认出口移到 outbounds 首位。"""
    for ob in outbounds:
        if ob.get("tag") not in DEFAULT_FIRST_SELECTORS or ob.get("type") != "selector":
            continue
        tags = ob.get("outbounds")
        if not isinstance(tags, list) or DEFAULT_OUTBOUND not in tags:
            continue
        ob["outbounds"] = [DEFAULT_OUTBOUND, *(t for t in tags if t != DEFAULT_OUTBOUND)]


def _prune_empty_groups(config: dict) -> None:
    """循环清理 outbounds 为空的分组，信息组优先回退到同一供应商的省流组。"""
    while True:
        tags = {ob.get("tag") for ob in config["outbounds"]}
        to_remove: set[str] = set()
        for ob in config.get("outbounds") or []:
            if ob.get("type") not in ("selector", "urltest"):
                continue
            tag = ob.get("tag", "")
            if ob["type"] == "selector" and (status := INFO_STATUS_RE.search(tag)):
                if not ob.get("outbounds") or ob["outbounds"] == [DEFAULT_OUTBOUND]:
                    provider = tag[:status.start()].rstrip()
                    cheap = f"{provider} 🛢️"
                    ob["outbounds"] = [cheap if cheap in tags else DEFAULT_OUTBOUND]
            if ob.get("outbounds"):
                if "default" in ob and ob["default"] not in ob["outbounds"]:
                    del ob["default"]
                continue
            to_remove.add(tag)
        if not to_remove:
            return
        remove_outbounds(config, to_remove)


def _shorten_provider_info(config: dict) -> None:
    tags = {ob.get("tag") for ob in config["outbounds"]}
    for group in config["outbounds"]:
        tag = group.get("tag", "")
        if group.get("type") != "selector" or not (status := INFO_STATUS_RE.search(tag)):
            continue
        provider = tag[:status.start()].rstrip()
        icon = provider.partition(" ")[0]
        has_icon = icon and (unicodedata.category(icon[0]) == "So" or icon.endswith("\u20e3"))
        short_tag = f"{icon} {status.group()}" if has_icon else status.group()
        if short_tag in tags:
            continue
        tags.add(short_tag)
        group["tag"] = short_tag
        _replace_outbound_refs(config, tag, short_tag)


def main():
    config = json.load(sys.stdin)

    if "route" in config:
        route = config["route"]
        if "rules" in route:
            route["rules"] = filter_rules(route["rules"])
        if "rule_set" in route:
            route["rule_set"] = filter_rule_sets(route["rule_set"])

    outbounds = config.get("outbounds")
    if isinstance(outbounds, list):
        providers = _keep_mobile_selection(config)
        tags_to_remove = _block_outbound_tags(outbounds) | _urltest_tags_to_remove(outbounds, providers)
        for group in config["outbounds"]:
            if group.get("type") == "urltest" and group["tag"] == ASH_CHEAP:
                group["outbounds"] = [
                    tag for tag in group["outbounds"]
                    if not tag.partition(" · ")[2].startswith(("测试", "备用"))
                ]
        remove_outbounds(config, tags_to_remove)
        _merge_natural_ai_group(config)
        _trim_short_intervals(config["outbounds"], INTERVAL_THRESHOLD_SECONDS)
        _promote_default_outbound(config["outbounds"])
        _prune_empty_groups(config)
        _shorten_provider_info(config)

    json.dump(config, sys.stdout, ensure_ascii=False, indent=2)
    print()


if __name__ == "__main__":
    main()
