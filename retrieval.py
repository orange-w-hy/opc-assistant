#!/usr/bin/env python3
"""Data-driven OPC KB retrieval using only the Python standard library.

All trigger patterns, scenario groups, and intent rules live in kb.json.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_KB_PATH = Path(__file__).with_name("kb.json")

DEFINITION_INTENT_RE = re.compile(
    r"是什么|什么意思|什么叫|啥意思|啥是|什么是|全称|含义|定义|概念|指什么|介绍一下opc|了解一下opc|解释一下opc",
    re.I,
)
SELF_BUSINESS_RE = re.compile(
    r"(?:我们|我|团队|公司).{0,14}(?:做|从事|专注|提供|研发|开发|擅长|主打|是做|经营)"
)

_DEFAULT_TRIGGERS: dict[str, Any] = {}


def _compile_triggers(raw: dict[str, Any]) -> dict[str, Any]:
    def _re(key: str, flags: int = 0) -> re.Pattern[str]:
        pat = raw.get(key) or r"(?!x)x"  # never-match fallback
        return re.compile(pat, flags)

    return {
        "human_phrases": tuple(raw.get("human_phrases") or ()),
        "human_re": _re("human_regex", re.I),
        "enterprise_rule_phrases": tuple(raw.get("enterprise_rule_phrases") or ()),
        "enterprise_entity_re": _re("enterprise_entity_regex"),
        "realtime_phrases": tuple(raw.get("realtime_phrases") or ()),
        "sensitive_info_re": _re("sensitive_info_regex"),
        "fee_re": _re("fee_regex"),
        "progress_re": _re("progress_regex"),
        "duration_re": _re("duration_regex"),
        "holiday_hours_re": _re("holiday_hours_regex"),
        "promise_subsidy_re": _re("promise_subsidy_regex"),
        "missing_mat_re": _re("missing_material_regex"),
        "format_exception_re": _re("format_exception_regex"),
        "chitchat_re": _re("chitchat_regex", re.I),
        "domain_guard_terms": tuple(raw.get("domain_guard_terms") or ()),
    }


def load_kb(path: str | Path = DEFAULT_KB_PATH) -> dict[str, Any]:
    """Load kb.json and compile source index, triggers, and declarative rules."""
    global _DEFAULT_TRIGGERS
    kb_path = Path(path)
    data = json.loads(kb_path.read_text(encoding="utf-8"))
    if not isinstance(data.get("items"), list) or not isinstance(data.get("sources"), list):
        raise ValueError("kb.json must contain list fields 'items' and 'sources'")
    data["_source_index"] = {
        s.get("source_id"): s for s in data["sources"] if s.get("source_id")
    }
    compiled = _compile_triggers(data.get("handoff_triggers") or {})
    data["_triggers"] = compiled
    _DEFAULT_TRIGGERS = compiled
    return data


def _triggers(kb: dict[str, Any] | None) -> dict[str, Any]:
    if kb and "_triggers" in kb:
        return kb["_triggers"]
    return _DEFAULT_TRIGGERS or _compile_triggers({})


def is_explicit_human_request(question: str, kb: dict[str, Any] | None = None) -> bool:
    """Return True when the user explicitly asks to speak with a human/staff member."""
    t = _triggers(kb)
    return any(p in question for p in t["human_phrases"]) or bool(t["human_re"].search(question))


def _normalize(text: str) -> str:
    return re.sub(r"[\s\W_]+", "", text.lower().strip(), flags=re.UNICODE)


def _char_bigrams(text: str) -> set[str]:
    normalized = _normalize(text)
    grams: set[str] = set()
    for match in re.finditer(r"[\u3400-\u9fff]+", normalized):
        run = match.group(0)
        if len(run) == 1:
            grams.add(run)
        else:
            grams.update(run[i : i + 2] for i in range(len(run) - 1))
    grams.update(re.findall(r"[a-z0-9]+", normalized))
    return grams


def _score(question: str, item: dict[str, Any]) -> float:
    """Small transparent ranker: aliases > tags > intent boosts > title/body overlap."""
    q = _normalize(question)
    if not q:
        return 0.0

    title = _normalize(str(item.get("title", "")))
    tags = [_normalize(str(tag)) for tag in item.get("tags", [])]
    aliases = [_normalize(str(alias)) for alias in item.get("query_aliases", [])]
    score = 0.0
    if any(alias and alias in q for alias in aliases):
        score += 9.0
    if title and (title in q or q in title):
        score += 7.0

    qgrams = _char_bigrams(question)
    for tag in tags:
        if tag and tag in q:
            score += 1.5 + min(len(tag), 8) * 0.45
        elif tag and len(tag) >= 2 and q in tag:
            score += 1.0 + min(len(q), 6) * 0.25
        elif tag and qgrams:
            tag_grams = _char_bigrams(tag)
            overlap = len(qgrams & tag_grams) / max(1, len(tag_grams))
            if overlap >= 0.45:
                score += 1.5 * overlap

    item_id = item.get("id")
    category = item.get("category")

    is_signing = any(w in q for w in ("签名", "签字", "签署", "青易办", "电子签"))
    is_charter = any(w in q for w in ("章程", "股东决定", "任免书", "智能表单", "自动生成"))
    is_portal = any(w in q for w in ("官网", "网址", "链接", "网站", "网上申报", "线上入口", "平台入口", "申报入口"))
    is_license = any(w in q for w in ("电子营业执照", "电子执照", "领证", "下载执照"))
    is_offline = any(w in q for w in ("线下", "窗口", "静园路", "现场办", "政务服务中心"))
    is_capital = any(w in q for w in ("认缴", "实缴", "注册资本", "出资期限", "公司法", "缴足", "出资"))
    is_contact = any(w in q for w in ("电话", "号码", "热线", "打哪个", "联系窗口", "咨询电话"))
    is_scene_count = (
        (any(w in q for w in ("几个", "几家", "多少个", "数量")) and any(w in q for w in ("场景", "清单", "企业", "开放", "第一批", "高新")))
        or any(w in q for w in ("算力", "硬件设备", "商业渠道"))
    )

    if is_signing and item_id == "KB015":
        score += 8.0
    if is_charter and item_id == "KB014":
        score += 8.0
    if is_portal and item_id == "KB011":
        score += 8.0
    if is_license and item_id == "KB016":
        score += 7.0
    if is_offline and item_id == "KB017":
        score += 8.0
    if is_capital and item_id == "KB005":
        score += 8.0
    if is_contact and item_id == "KB029":
        score += 8.0
    if is_scene_count and item_id == "KB025":
        score += 8.0

    if not is_signing and not is_charter and any(w in q for w in ("材料", "资料", "文件", "上传啥", "上传什么", "带什么", "交什么")) and item_id == "KB013":
        score += 5.5
    if not is_signing and not is_portal and not is_offline and any(w in q for w in ("流程", "步骤", "分哪几步", "有哪几步", "怎么办理", "怎么申请", "怎么注册", "怎么开办")) and item_id == "KB012":
        score += 5.5
    if any(w in q for w in ("费用", "收费", "多少钱")) and category in {"service_limit", "enterprise_rule"}:
        score += 2.0
    if any(w in q for w in ("第一步", "先做什么", "从哪里开始", "先去哪")) and category == "registration_process":
        score += 5.0
    if any(w in q for w in ("推荐", "匹配", "找客户", "引入服务商")) and category in {"recommendation", "scenario"}:
        score += 4.0

    if qgrams:
        title_grams = _char_bigrams(str(item.get("title", "")))
        content_grams = _char_bigrams(str(item.get("content", "")))
        if category == "uploaded_doc":
            score += 6.5 * len(qgrams & title_grams) / len(qgrams)
            score += 5.0 * len(qgrams & content_grams) / len(qgrams)
        else:
            score += 5.0 * len(qgrams & title_grams) / len(qgrams)
            score += 1.0 * len(qgrams & content_grams) / len(qgrams)

    if category == "definition":
        if score > 0 and (DEFINITION_INTENT_RE.search(q) or len(q) <= 6):
            score += 3.0
        else:
            score *= 0.2

    mentions_gxq = "高新区" in q or "高新" in q
    mentions_xha = "西海岸" in q
    if mentions_gxq and not mentions_xha and item_id == "KB026":
        score *= 0.2
    elif mentions_xha and not mentions_gxq and item_id in {"KB017", "KB024", "KB025"}:
        score *= 0.2

    return score


def search_kb(question: str, kb: dict[str, Any], top_k: int = 3) -> list[dict[str, Any]]:
    ranked = []
    for item in kb.get("items", []):
        score = _score(question, item)
        if score > 0:
            ranked.append({"score": round(score, 3), "item": item})
    ranked.sort(key=lambda row: (row["score"], bool(row["item"].get("answerable"))), reverse=True)
    return ranked[: max(1, top_k)]


def with_dynamic_docs(kb: dict[str, Any], docs: list[dict[str, Any]]) -> dict[str, Any]:
    """Return a lightweight view of `kb` merged with live uploaded docs from SQLite."""
    if not docs:
        return kb
    merged_items = list(kb.get("items", []))
    merged_sources = dict(kb.get("_source_index", {}))
    for doc in docs:
        did = doc["doc_id"]
        merged_sources[did] = {
            "source_id": did,
            "title": doc["title"],
            "publisher": doc.get("publisher") or "工作台录入",
            "published_at": doc.get("published_at") or "",
            "url": doc.get("url") or "",
            "source_type": "kb_uploaded",
            "verification_note": "工作台在线录入/上传的最新参考资料（实时生效）。",
        }
        merged_items.append({
            "id": did,
            "title": doc["title"],
            "category": "uploaded_doc",
            "content": doc["content"],
            "answer_text": doc["content"],
            "answerable": True,
            "source_ids": [did],
            "source_level": "kb_uploaded",
            "tags": [],
            "query_aliases": [],
        })
    return {**kb, "items": merged_items, "_source_index": merged_sources}


def _source_cards(item: dict[str, Any], kb: dict[str, Any]) -> list[dict[str, Any]]:
    return _source_cards_from_ids(item.get("source_ids", []), kb)


def _source_cards_from_ids(source_ids: list[str], kb: dict[str, Any]) -> list[dict[str, Any]]:
    cards = []
    source_index = kb.get("_source_index", {})
    for source_id in source_ids:
        source = source_index.get(source_id)
        if not source or source.get("source_type") == "project_requirement":
            continue
        if not source.get("url") and source.get("source_type") != "kb_uploaded":
            continue
        cards.append({
            "source_id": source_id,
            "title": source.get("title"),
            "publisher": source.get("publisher"),
            "published_at": source.get("published_at"),
            "url": source.get("url"),
            "source_type": source.get("source_type"),
            "verification_note": source.get("verification_note"),
        })
    return cards


def recommend_scenarios(profile: dict[str, str], kb: dict[str, Any], top_k: int = 3) -> dict[str, Any]:
    """Explainable matching against published Qingdao scenario groups in kb.json."""
    role = profile.get("role", "").strip()
    query = f"{profile.get('industry', '').strip()} {profile.get('capability', '').strip()} {profile.get('direction', '').strip()}"
    if not query.strip():
        return {"recommendations": [], "message": "请至少填写行业或能力/产品方向，再进行匹配。", "scope_notice": ""}

    scored = []
    lowered = query.lower()
    for group in kb.get("scenario_groups", []):
        hits = [w for w in group.get("keywords", []) if w.lower() in lowered]
        if hits:
            item_id = group.get("kb_item_id")
            item = next((x for x in kb.get("items", []) if x.get("id") == item_id), None)
            if not item:
                continue
            scored.append({
                "title": group["title"],
                "reason": group["reason"],
                "kb_item_ids": [item_id],
                "source_ids": item.get("source_ids", []),
                "sources": _source_cards(item, kb),
                "score": len(hits),
            })

    deduped: dict[str, dict[str, Any]] = {}
    for rec in scored:
        area = rec["kb_item_ids"][0]
        if area not in deduped or rec["score"] > deduped[area]["score"]:
            deduped[area] = rec
    ranked = sorted(deduped.values(), key=lambda r: r["score"], reverse=True)[:top_k]
    recommendations = [{k: v for k, v in row.items() if k != "score"} for row in ranked]

    if role == "园区":
        role_note = "你选择了园区角色；结果按园区引入/对接公开场景方向呈现。"
    elif role:
        role_note = f"你选择的角色为“{role}”；角色仅用于理解需求，不作为资格判断。"
    else:
        role_note = "未填写角色；本次只按行业和能力描述进行匹配。"
    message = "看起来下面这些公开方向和你的情况比较接近，可以先了解看看。" if recommendations else "我暂时没找到明显匹配的公开方向。你可以再说具体一些，比如产品/服务、目标行业，或者想对接什么资源。"
    notice = role_note + " 这是按公开场景做的初步参考，不代表企业已经受理、场景仍在开放、你符合申请资格或双方一定会合作。"
    return {"recommendations": recommendations, "message": message, "scope_notice": notice}


def _debug_matches(ranked: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"id": r["item"].get("id"), "title": r["item"].get("title"), "score": r["score"]} for r in ranked]


def _answer_result(
    question: str,
    ranked: list[dict[str, Any]],
    kb: dict[str, Any],
    answer: str,
    kb_item_ids: list[str] | None = None,
    source_ids: list[str] | None = None,
    route: str = "answer",
    handoff_reason: str | None = None,
    clarification_question: str | None = None,
    sources: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    source_ids = source_ids or []
    return {
        "answer": answer,
        "kb_item_ids": kb_item_ids or [],
        "source_ids": source_ids,
        "sources": sources if sources is not None else _source_cards_from_ids(source_ids, kb),
        "answerable": route != "handoff",
        "route": route,
        "handoff_reason": handoff_reason,
        "clarification_question": clarification_question,
        "debug": {"question": question, "matches": _debug_matches(ranked)},
    }


def _make_handoff(question: str, item: dict[str, Any] | None, kb: dict[str, Any], reason: str) -> dict[str, Any]:
    t = _triggers(kb)
    if reason == "enterprise_rule_missing":
        candidates = [
            row["item"] for row in search_kb(question, kb, top_k=len(kb.get("items", [])))
            if row["item"].get("category") == "enterprise_rule"
            and row["item"].get("source_level") == "not_publicly_confirmed"
        ]
        item = candidates[0] if candidates else None
    elif reason in {"user_requested", "real_time_info", "unsupported_or_conflict", "case_or_outcome"}:
        item = None
    item = item or {}
    source_ids = [
        sid for sid in item.get("source_ids", [])
        if (kb.get("_source_index", {}).get(sid, {}).get("source_type") != "project_requirement"
            and kb.get("_source_index", {}).get(sid, {}).get("url"))
    ]
    public_sources = _source_cards_from_ids(source_ids, kb)

    if reason == "user_requested":
        answer = "没问题，我先把这件事记下来，交给工作人员跟进。"
    elif reason == "enterprise_rule_missing":
        if "名额" in question or "限额" in question:
            answer = "目前名额和申请进度属于实时信息，我手头的公开资料没有显示当前名额，不能替你猜。我先把问题记下来，请工作人员核实。"
        elif any(w in question for w in ("电话", "联系方式", "联系地址", "办公地址", "地址", "客服")):
            answer = "楼山网络自身的联系方式和办公地址未在公开资料中披露，我不能替企业提供或猜测；如果需要政务咨询电话可以问我，这条咨询我先帮你记下来转人工核实。"
        elif t["fee_re"].search(question):
            answer = "楼山网络的合作费用、收费标准或分成方式未在公开资料中说明，不能替企业报价或断定免费。我先帮你记下来，请工作人员确认。"
        elif any(w in question for w in ("算力", "硬件", "设备", "场地", "工位", "资源", "渠道")):
            answer = "公开资料没有说明楼山网络是否提供这类资源、算力或场地，我不能替企业承诺。我先帮你记下来，请工作人员核实。"
        else:
            answer = "这条合作规则我在公开资料里没查到，不能替企业直接下结论，最好请企业确认。我先帮你记下来。"
    elif reason == "real_time_info":
        if t["holiday_hours_re"].search(question):
            answer = "网页服务可以随时使用（7×24 在线），但这不代表人工客服或政务窗口节假日/周末有人办公。公开流程资料未公布窗口节假日及具体办公时段，我不能替你确认，建议先联系对应官方窗口；我也把问题记下来供人工核实。"
            item = next((row for row in kb.get("items", []) if row.get("id") == "KB012"), None) or {}
            source_ids = ["S01"] if item else []
            public_sources = _source_cards_from_ids(source_ids, kb)
        elif t["progress_re"].search(question):
            answer = "申请审批进展属于实时个案信息，我无法查询你当前提交件的审核状态，也不能替你猜测进度。我先帮你记下来，请工作人员核实，或直接联系受理窗口查询。"
        else:
            answer = "这项信息可能会变，我手头的资料没法确认最新情况。我先把问题记下来，建议再向相关单位核实。"
    else:
        if "不满足" in question or "还能申请" in question or t["missing_mat_re"].search(question):
            answer = "公开资料没有说明缺少核心材料或不满足某一项条件时能否先行办理或豁免，我不能替审批方作判断。这种例外情况需要工作人员核实，我先帮你记下来。"
        elif any(w in question for w in ("被拒", "驳回", "重新申请", "没通过", "未通过", "审核失败", "申诉")):
            answer = "我没查到申请被拒/驳回后能否重新申请或申诉的公开规则，不想给你不准确的答复。我先把问题记下来，请工作人员确认。"
        elif t["promise_subsidy_re"].search(question):
            answer = "我不能保证审批通过、一定能入驻或一定能领到补贴/资金支持。是否符合条件、能否获批及具体标准要由主管部门或企业按实际规则审核；我先帮你转给工作人员核实。"
        elif any(w in question for w in ("原件", "复印件", "扫描件", "纸质版", "电子版", "后补", "补交", "不齐")):
            answer = "公开材料未明确说明该项材料的提交形式（如原件/复印件/扫描件）或是否允许后补，我不能凭猜测答复。我先帮你转人工核实。"
        elif any(w in question for w in ("商业计划书", "项目介绍", "合作方案")):
            answer = "登记材料清单没有列明这类合作方案材料；如果你问的是场景合作，公开资料没有说明是否需要项目介绍或商业计划书，我先帮你转人工确认。"
        elif any(w in question for w in ("特殊情况", "例外", "通融", "豁免", "加急", "绿色通道")):
            answer = "可以先简单描述情况，但是否能按例外处理要由工作人员判断。我先帮你登记待跟进，描述时请避开身份证号、账号和商业秘密。"
        else:
            answer = "这件事我不想凭猜测给你答复，最好让工作人员核实。我先帮你记下来。"

    return {
        "answer": answer,
        "kb_item_ids": [item["id"]] if item.get("id") else [],
        "source_ids": source_ids,
        "sources": public_sources,
        "answerable": False,
        "route": "handoff",
        "handoff_reason": reason,
        "clarification_question": None,
        "debug": {"question": question, "matched_title": item.get("title")},
    }


def _match_intent_rule(rule: dict[str, Any], qn: str) -> bool:
    if rule.get("not_any") and any(w in qn for w in rule["not_any"]):
        return False
    if rule.get("any"):
        return any(w in qn for w in rule["any"])
    if rule.get("all_groups"):
        return all(any(w in qn for w in grp) for grp in rule["all_groups"])
    if rule.get("regex"):
        return bool(re.search(rule["regex"], qn, re.I))
    return False


def answer_question(question: str, kb: dict[str, Any], top_k: int = 3) -> dict[str, Any]:
    """Retrieve and route a question using rules and triggers loaded from kb.json."""
    qn = _normalize(question)
    if not qn:
        return {
            "answer": "想先了解哪一块？你可以问 OPC 是什么、怎么登记、需要什么材料，或者合作方向。",
            "kb_item_ids": [], "source_ids": [], "sources": [],
            "answerable": False, "route": "clarify", "handoff_reason": None,
            "clarification_question": None, "debug": {"question": question, "matches": []},
        }

    t = _triggers(kb)
    ranked = search_kb(question, kb, top_k=top_k)
    best = ranked[0]["item"] if ranked else None

    # 1. Explicit human request always wins.
    if is_explicit_human_request(question, kb):
        return _make_handoff(question, best, kb, "user_requested")

    # 2. Sensitive/confidential data warning.
    if t["sensitive_info_re"].search(qn):
        return _answer_result(
            question, ranked, kb,
            "建议先别把保密材料、合同报价、客户名单或敏感个人信息发在这里，也不要发送身份证号、银行账号或未公开的商业秘密。这个演示网页会把对话保存在本机数据库；如果需要正式评估或对接，请先让工作人员提供合适的安全渠道。我帮你把咨询需求转人工跟进。",
            ["KB028"], [], route="handoff", handoff_reason="user_requested",
        )

    # 2b. Live uploaded KB docs with strong lexical match can answer newly updated rules immediately.
    uploaded_hits = [r for r in ranked if r["item"].get("category") == "uploaded_doc"]
    if uploaded_hits:
        top_up = uploaded_hits[0]
        up_item = top_up["item"]
        qgrams = _char_bigrams(question)
        title_grams = _char_bigrams(str(up_item.get("title", "")))
        title_ratio = (len(qgrams & title_grams) / len(qgrams)) if qgrams else 0.0
        if (len(qgrams) >= 3 and title_ratio >= 0.4) or top_up["score"] >= 5.5 or (best is up_item and top_up["score"] >= 3.2):
            return _answer_result(
                question, ranked, kb, up_item.get("answer_text") or up_item.get("content", ""),
                [up_item["id"]], up_item.get("source_ids", []), route="answer",
            )

    # 3. Declarative intent rules from kb.json.
    for rule in kb.get("intent_rules", []):
        if not _match_intent_rule(rule, qn):
            continue
        source_ids = list(rule.get("source_ids") or [])
        cards = _source_cards_from_ids(source_ids, kb)
        for sid, override in (rule.get("source_override") or {}).items():
            for c in cards:
                if c.get("source_id") == sid:
                    c.update(override)
        res = _answer_result(
            question, ranked, kb, rule["answer"],
            kb_item_ids=list(rule.get("kb_item_ids") or []),
            source_ids=source_ids,
            route=rule.get("route", "answer"),
            handoff_reason=rule.get("handoff_reason"),
            clarification_question=rule.get("clarification_question"),
            sources=cards,
        )
        if rule.get("is_chitchat"):
            res["is_chitchat"] = True
        return res

    # 4. General chit-chat redirect (prevents junk tickets on unrelated chat).
    if t["chitchat_re"].search(question.strip()) and not any(w in qn for w in t["domain_guard_terms"]):
        res = _answer_result(
            question, ranked, kb,
            "我主要负责青岛 OPC 登记流程、办理材料和公开场景合作咨询，这类日常问题暂时帮不上忙。",
            route="clarify",
            clarification_question="可以直接问我：OPC 怎么登记、需要什么材料，或有哪些公开场景。",
        )
        res["is_chitchat"] = True
        return res

    # 5. Step-1 registration vs cooperation disambiguator.
    if any(w in qn for w in ("第一步", "先做什么", "从哪里开始", "先从哪里办", "先去哪办理", "先做哪一步")):
        if any(x in qn for x in ("合作", "园区", "入驻", "对接", "产业方")):
            return _make_handoff(question, best, kb, "enterprise_rule_missing")
        if any(x in qn for x in ("办理", "登记", "注册", "opc", "开办企业")) or qn in {"第一步要做什么", "第一步做什么"}:
            return _answer_result(
                question, ranked, kb,
                "办理 OPC 企业登记的话，先打开青岛市企业开办智能一体化平台，进入“我要开办企业”，再选 OPC 创业服务指引。",
                ["KB011", "KB012"], ["S04", "S01"],
            )
        return _answer_result(
            question, ranked, kb, "当然可以，我先确认一下你说的是哪种情况。",
            route="clarify",
            clarification_question="你说的“第一步”是指办理 OPC 企业登记，还是联系企业/园区谈合作？",
        )

    # 6. Eligibility self-check (compares user-supplied registration facts).
    if ("符合" in qn and "条件" in qn) or any(x in qn for x in ("我能申请吗", "我可以申请吗")):
        is_reg = any(x in qn for x in ("注册", "登记", "opc企业", "开办公司"))
        is_coop = any(x in qn for x in ("楼山网络", "企业合作", "合作方", "入驻楼山", "和你们合作"))
        has_profile = any(x in qn for x in ("我是一名", "我是个人", "我是公司", "我有住所", "住所证明", "经营范围", "注册资本", "认缴", "股东", "我的行业", "我们公司", "已经准备"))
        if not has_profile:
            return _answer_result(
                question, ranked, kb,
                "这两种情况要分开看：注册 OPC 企业按登记要求判断，和楼山网络合作则要看企业自己的规则。",
                route="clarify",
                clarification_question="你想核对 OPC 登记条件，还是楼山网络的合作条件？如果是登记，可以说下主体/股东、住所证明、经营范围和出资安排；如果是合作，说说你的主体类型、行业和合作想法就行。",
            )
        if is_coop or not is_reg:
            return _answer_result(
                question, ranked, kb,
                "收到，谢谢你说明情况。楼山网络的合作/入驻标准目前没有公开说明，所以我还不能判断你是否符合，得请企业确认。",
                ["KB006"], [], route="handoff", handoff_reason="enterprise_rule_missing",
            )
        facts = [
            "股东/主体信息：已提供" if any(x in qn for x in ("股东", "个人", "公司")) else "股东/主体信息：未提供",
            "住所证明：已提供" if any(x in qn for x in ("住所证明", "住所已", "有住所")) else "住所证明：未明确",
            "经营范围：已提供" if any(x in qn for x in ("经营范围", "经营业务", "业务范围")) else "经营范围：未明确",
            "出资安排：已提供" if any(x in qn for x in ("认缴", "出资")) else "出资安排：未明确",
        ]
        item = next((x for x in kb["items"] if x["id"] == "KB004"), None)
        return _answer_result(
            question, ranked, kb,
            "我按公开登记要点帮你对了一下：" + "；".join(facts) + "。这只是初步核对，不是登记机关的审核结论。标为“未明确”的部分，你补充后我可以接着帮你看；最终以登记机关要求为准。",
            [item["id"]] if item else [], item.get("source_ids", []) if item else [],
            clarification_question="你把还没明确的项目补充一下，我可以继续帮你对照。",
        )

    # 7. Official government contact lookup (never hijacks enterprise contact questions).
    if any(x in qn for x in ("联系地址", "电话是什么", "联系电话", "联系方式", "咨询电话", "电话号码", "打哪个电话")) and not t["enterprise_entity_re"].search(qn) and "客服" not in qn:
        item = next(x for x in kb["items"] if x["id"] == "KB029")
        return _answer_result(
            question, ranked, kb, item["answer_text"],
            [item["id"]], item["source_ids"],
            clarification_question="如果你告诉我想联系哪个窗口或咨询哪类事情，我可以帮你找对应的公开联系方式。楼山网络自己的联系方式还需要企业确认。",
        )

    # 8. Generalized handoff triggers from kb.json.
    if t["holiday_hours_re"].search(qn) or t["progress_re"].search(qn):
        return _make_handoff(question, best, kb, "real_time_info")
    if t["duration_re"].search(qn):
        if any(w in qn for w in ("审核", "提交", "下证", "出证", "登记", "注册", "营业执照", "办完", "办理")):
            return _answer_result(
                question, ranked, kb,
                "公开流程只写了提交后等待审核，没有公布固定办结天数或工作日，所以我不能给你估一个具体时间。若你需要确认当前办理进度或时限，建议联系登记窗口；我先帮你登记为待核实事项。",
                ["KB019"], ["S01", "S02"], route="handoff", handoff_reason="real_time_info",
            )
        return _make_handoff(question, best, kb, "real_time_info")
    if t["promise_subsidy_re"].search(qn) or any(x in qn for x in ("没有满足", "不满足", "不符合其中", "不符合一项", "还能申请吗", "重新申请", "被拒后")):
        return _make_handoff(question, best, kb, "case_or_outcome")
    if t["missing_mat_re"].search(qn) or t["format_exception_re"].search(qn):
        return _make_handoff(question, best, kb, "unsupported_or_conflict")
    if t["fee_re"].search(qn):
        if any(w in qn for w in ("登记", "注册", "开办", "执照", "设立")) and not t["enterprise_entity_re"].search(qn):
            return _answer_result(
                question, ranked, kb,
                "我整理的 OPC 登记流程资料没有列出收费项目，这不等于可以断定免费。登记收费请以平台当前页面或登记窗口答复为准；楼山网络合作费用没有公开说明，我先帮你转人工确认。",
                ["KB021"], ["S01", "S04"], route="handoff", handoff_reason="enterprise_rule_missing",
            )
        return _make_handoff(question, best, kb, "enterprise_rule_missing")
    if t["enterprise_entity_re"].search(qn) or any(p in question for p in t["enterprise_rule_phrases"]) or "名额" in question or "限额" in question:
        return _make_handoff(question, best, kb, "enterprise_rule_missing")
    if any(p in question for p in t["realtime_phrases"]):
        return _make_handoff(question, best, kb, "real_time_info")

    # 9. Natural business/capability scenario matching.
    wants_scene_match = bool(SELF_BUSINESS_RE.search(qn)) or any(
        w in qn for w in ("适合对接", "对口场景", "匹配什么", "匹配哪些", "推荐方向", "能对接什么", "有哪些对口")
    )
    not_reg_or_fact = not any(
        w in qn for w in ("怎么登记", "怎么注册", "办理流程", "登记材料", "认缴", "实缴", "注册资本", "电话", "网址", "官网", "线下窗口", "全称", "什么意思", "章程", "签名")
    )
    if wants_scene_match and not_reg_or_fact:
        recs = recommend_scenarios({"industry": question, "capability": question, "direction": question}, kb).get("recommendations") or []
        if recs:
            lines = ["按公开场景清单，和你描述的方向比较接近的参考如下："]
            kb_ids, src_ids = [], []
            for r_item in recs:
                lines.append(f"• {r_item['title']}：{r_item['reason']}")
                for kid in r_item.get("kb_item_ids", []):
                    if kid not in kb_ids:
                        kb_ids.append(kid)
                for sid in r_item.get("source_ids", []):
                    if sid not in src_ids:
                        src_ids.append(sid)
            lines.append("提醒：以上只是基于公开场景摘要的初步方向参考，不代表企业已受理、场景仍在开放或保证匹配成功。")
            return _answer_result(
                question, ranked, kb, "\n".join(lines), kb_ids, src_ids, route="recommend",
                clarification_question="你想了解其中哪个方向的具体对接方式，还是需要转人工确认企业合作条件？",
            )
        if SELF_BUSINESS_RE.search(qn) and any(w in qn for w in ("合作", "对接", "入驻", "场景", "申请", "参与", "opc", "匹配", "推荐")):
            return _answer_result(
                question, ranked, kb,
                "目前整理的公开场景清单主要覆盖青岛高新区（AI 内容创作与知识付费、垂直领域 AI 工具/SaaS、技术服务与专业外包）及西海岸新区（数字内容创作、具身智能数据服务、直播电商运营）等方向。你提到的行业不在当前已公开的清单范围内，我不能替企业判断是否受理合作，先帮你转人工核实。",
                ["KB024", "KB026", "KB006"], ["S03", "S05"],
                route="handoff", handoff_reason="enterprise_rule_missing",
            )

    # 10. Lexical KB fallback.
    if best is None:
        return _answer_result(
            question, ranked, kb, "这件事我还没查到可靠的公开资料，先不想凭猜测答你。",
            route="clarify",
            clarification_question="你是想问 OPC 登记，还是楼山网络的合作/入驻？具体想办什么或卡在哪一步，也可以一起告诉我。",
        )
    if ranked[0]["score"] < 1.5:
        return _answer_result(
            question, ranked, kb, "我还没完全听明白你的需求，怕贸然回答会跑偏。",
            route="clarify",
            clarification_question="你是想办 OPC 登记、了解合作，还是找适合的公开场景？说说你想做什么或卡在哪一步就行。",
        )
    if not best.get("answerable", False):
        reason = "enterprise_rule_missing" if best.get("source_level") == "not_publicly_confirmed" else "unsupported_or_conflict"
        return _make_handoff(question, best, kb, reason)
    if ranked[0]["score"] < 2.5:
        return _answer_result(
            question, ranked, kb, "我找到了一些相关资料，但不确定是不是你要问的那件事。",
            kb_item_ids=[best.get("id")], route="clarify",
            clarification_question="你更想了解 OPC 是什么、怎么登记、要准备什么材料，还是合作规则？",
        )

    source_ids = best.get("source_ids", [])
    wants_rec = any(w in qn for w in ("推荐", "匹配", "找客户", "引入服务商", "引进技术", "寻找场景"))
    route = "recommend" if best.get("category") == "recommendation" or (best.get("category") == "scenario" and wants_rec) else "answer"
    return _answer_result(
        question, ranked, kb, best.get("answer_text") or best.get("content", ""),
        [best.get("id")], source_ids, route=route,
    )


def print_user_result(result: dict[str, Any]) -> None:
    print(f"答：{result['answer']}")
    if result.get("clarification_question"):
        print(f"追问：{result['clarification_question']}")
    if result.get("route") == "handoff":
        print("处理方式：需要人工确认")
    elif result.get("route") == "recommend":
        print("处理方式：规则匹配推荐")
    if result.get("sources"):
        print("来源：")
        for s in result["sources"]:
            pub = f"｜{s['publisher']}" if s.get("publisher") else ""
            print(f"- {s['source_id']}｜{s['title']}{pub}")
            if s.get("url"):
                print(f"  {s['url']}")
    elif result.get("route") == "answer":
        print("来源：当前条目没有可展示的公开链接。")


def debug_examples(kb: dict[str, Any]) -> None:
    for q in ("OPC 是什么？", "青岛企业开办平台在哪里？", "需要准备哪些登记材料？", "楼山网络的合作条件是什么？", "现在还有合作名额吗？", "我想联系人工", "我想了解量子火箭项目"):
        res = answer_question(q, kb)
        print(f"\n问题：{q}\n路由：{res['route']}；原因：{res['handoff_reason']}\n回答：{res['answer']}\n来源：{[s['source_id'] for s in res['sources']]}")


def main() -> None:
    parser = argparse.ArgumentParser(description="基于 kb.json 的 OPC 最小检索调试器")
    parser.add_argument("--kb", default=str(DEFAULT_KB_PATH), help="kb.json 路径")
    parser.add_argument("--query", help="输入一条问题")
    parser.add_argument("--debug", action="store_true", help="运行内置样例问题")
    parser.add_argument("--json", action="store_true", help="输出原始 JSON")
    args = parser.parse_args()
    try:
        kb = load_kb(args.kb)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"读取知识库失败：{exc}") from exc
    if args.debug:
        debug_examples(kb)
    elif args.query is not None:
        res = answer_question(args.query, kb)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else "") if args.json else print_user_result(res)
    else:
        print("知识库已加载。输入问题开始查询，输入 exit 退出。")
        while True:
            try:
                q = input("你：").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if q.lower() in {"exit", "quit", "退出"}:
                break
            res = answer_question(q, kb)
            print(json.dumps(res, ensure_ascii=False, indent=2)) if args.json else print_user_result(res)


if __name__ == "__main__":
    main()
