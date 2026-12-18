"""Multi-provider LLM & Agent API adapter using only the Python standard library.

Supports OpenAI-compatible models (DeepSeek, Qwen/DashScope, Zhipu GLM, Kimi/Moonshot,
Doubao/Ark, OpenAI, MiniMax, SiliconFlow, Ollama, FastGPT), Anthropic Claude,
Google Gemini, Dify Agent, and Coze Bot.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# Provider presets shown in admin workbench and selectable via OPC_LLM_PROVIDER.
PROVIDER_PRESETS: dict[str, dict[str, str]] = {
    "deepseek": {
        "label": "DeepSeek",
        "protocol": "openai_compat",
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
    },
    "qwen": {
        "label": "通义千问 (DashScope)",
        "protocol": "openai_compat",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-plus",
    },
    "zhipu": {
        "label": "智谱 GLM",
        "protocol": "openai_compat",
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-4-flash",
    },
    "moonshot": {
        "label": "Kimi (Moonshot)",
        "protocol": "openai_compat",
        "base_url": "https://api.moonshot.cn/v1",
        "model": "moonshot-v1-8k",
    },
    "doubao": {
        "label": "豆包 (火山方舟)",
        "protocol": "openai_compat",
        "base_url": "https://ark.cn-beijing.volces.com/api/v3",
        "model": "doubao-1-5-pro-32k-250115",
    },
    "openai": {
        "label": "OpenAI",
        "protocol": "openai_compat",
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
    },
    "gemini": {
        "label": "Google Gemini",
        "protocol": "gemini",
        "base_url": "https://generativelanguage.googleapis.com",
        "model": "gemini-2.0-flash",
    },
    "claude": {
        "label": "Claude (Anthropic)",
        "protocol": "anthropic",
        "base_url": "https://api.anthropic.com",
        "model": "claude-3-5-haiku-latest",
    },
    "dify": {
        "label": "Dify Agent / Chatflow",
        "protocol": "dify",
        "base_url": "https://api.dify.ai/v1",
        "model": "dify-agent",
    },
    "coze": {
        "label": "Coze 扣子 Bot",
        "protocol": "coze",
        "base_url": "https://api.coze.cn",
        "model": "",  # Put Bot ID in model/bot_id field
    },
    "ollama": {
        "label": "Ollama 本地模型",
        "protocol": "openai_compat",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "qwen2.5:7b",
    },
    "custom": {
        "label": "自定义 OpenAI 兼容 / FastGPT / One-API",
        "protocol": "openai_compat",
        "base_url": "",
        "model": "",
    },
}


def config_path_for(db_path: Path) -> Path:
    return db_path.with_name(".opc_llm.json")


def load_llm_config(db_path: Path) -> dict[str, Any]:
    """Load LLM/Agent config: env vars override local .opc_llm.json."""
    cfg: dict[str, Any] = {
        "enabled": False,
        "provider": "deepseek",
        "protocol": "openai_compat",
        "base_url": PROVIDER_PRESETS["deepseek"]["base_url"],
        "model": PROVIDER_PRESETS["deepseek"]["model"],
        "api_key": "",
        "timeout": 15,
    }
    p = config_path_for(db_path)
    if p.exists():
        try:
            saved = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                cfg.update(saved)
        except Exception:
            pass

    # Env vars take precedence for server deployments.
    env_provider = os.environ.get("OPC_LLM_PROVIDER", "").strip().lower()
    if env_provider in PROVIDER_PRESETS:
        preset = PROVIDER_PRESETS[env_provider]
        cfg["provider"] = env_provider
        cfg["protocol"] = preset["protocol"]
        cfg["base_url"] = preset["base_url"]
        cfg["model"] = preset["model"]
    if os.environ.get("OPC_LLM_PROTOCOL", "").strip():
        cfg["protocol"] = os.environ["OPC_LLM_PROTOCOL"].strip()
    if os.environ.get("OPC_LLM_BASE_URL", "").strip():
        cfg["base_url"] = os.environ["OPC_LLM_BASE_URL"].strip()
    if os.environ.get("OPC_LLM_MODEL", "").strip():
        cfg["model"] = os.environ["OPC_LLM_MODEL"].strip()
    if os.environ.get("OPC_LLM_API_KEY", "").strip():
        cfg["api_key"] = os.environ["OPC_LLM_API_KEY"].strip()
        cfg["enabled"] = True
    if os.environ.get("OPC_LLM_ENABLED", "").strip().lower() in {"1", "true", "yes"}:
        cfg["enabled"] = True
    elif os.environ.get("OPC_LLM_ENABLED", "").strip().lower() in {"0", "false", "no"}:
        cfg["enabled"] = False
    return cfg


def validate_base_url(url: str) -> str:
    clean = (url or "").strip().rstrip("/")
    if not clean:
        return ""
    if clean.startswith("https://") or re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?(/|$)", clean):
        return clean
    raise ValueError("Base URL 须以 https:// 开头（本地模型允许 http://127.0.0.1 或 http://localhost）。")


def save_llm_config(db_path: Path, updates: dict[str, Any]) -> dict[str, Any]:
    cur = load_llm_config(db_path)
    provider = str(updates.get("provider", cur["provider"]) or "custom").strip().lower()
    if provider not in PROVIDER_PRESETS:
        raise ValueError("不支持的模型/Agent 平台类型。")
    preset = PROVIDER_PRESETS[provider]
    protocol = str(updates.get("protocol") or preset["protocol"]).strip()
    if protocol not in {"openai_compat", "anthropic", "gemini", "dify", "coze"}:
        raise ValueError("不支持的接口协议。")
    base_url = validate_base_url(str(updates.get("base_url") if updates.get("base_url") is not None else preset["base_url"]))
    model = str(updates.get("model") if updates.get("model") is not None else preset["model"]).strip()
    enabled = bool(updates.get("enabled", cur["enabled"]))
    # Keep existing key if admin left key blank on save.
    raw_key = updates.get("api_key")
    api_key = cur.get("api_key", "") if (raw_key is None or str(raw_key).strip() == "") else str(raw_key).strip()
    if enabled and not base_url:
        raise ValueError("启用外部接口时必须填写 Base URL。")
    if enabled and provider != "ollama" and not api_key:
        raise ValueError("启用外部接口时必须填写 API Key。")
    if enabled and protocol == "coze" and not model:
        raise ValueError("Coze 扣子平台请在模型/Bot ID 栏填写 Bot ID。")

    data = {
        "enabled": enabled,
        "provider": provider,
        "protocol": protocol,
        "base_url": base_url,
        "model": model,
        "api_key": api_key,
        "timeout": max(5, min(60, int(updates.get("timeout", cur.get("timeout", 15))))),
    }
    p = config_path_for(db_path)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return data


def public_llm_config(cfg: dict[str, Any]) -> dict[str, Any]:
    key = cfg.get("api_key") or ""
    masked_key = (key[:4] + "****" + key[-4:]) if len(key) >= 10 else ("****" if key else "")
    return {
        "enabled": bool(cfg.get("enabled")),
        "provider": cfg.get("provider", "deepseek"),
        "protocol": cfg.get("protocol", "openai_compat"),
        "base_url": cfg.get("base_url", ""),
        "model": cfg.get("model", ""),
        "has_api_key": bool(key),
        "api_key_masked": masked_key,
        "timeout": cfg.get("timeout", 15),
        "presets": PROVIDER_PRESETS,
    }


def _http_post_json(url: str, headers: dict[str, str], body: dict[str, Any], timeout: int = 15) -> dict[str, Any]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:260]
        raise RuntimeError(f"上游 API 返回 HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"无法连接上游 API: {exc.reason}") from exc


def call_provider(cfg: dict[str, Any], system_prompt: str, messages: list[dict[str, str]], user_id: str = "opc-user") -> str:
    """Call any supported LLM or Agent platform and return the raw text reply."""
    protocol = cfg.get("protocol", "openai_compat")
    base = (cfg.get("base_url") or "").rstrip("/")
    model = cfg.get("model") or ""
    api_key = cfg.get("api_key") or ""
    timeout = int(cfg.get("timeout") or 15)

    if protocol == "openai_compat":
        url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        payload = {
            "model": model,
            "temperature": 0.2,
            "messages": [{"role": "system", "content": system_prompt}, *messages],
        }
        res = _http_post_json(url, headers, payload, timeout=timeout)
        return (res.get("choices") or [{}])[0].get("message", {}).get("content", "").strip()

    if protocol == "anthropic":
        url = base if base.endswith("/messages") else f"{base}/v1/messages"
        headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01"}
        payload = {
            "model": model,
            "max_tokens": 1024,
            "temperature": 0.2,
            "system": system_prompt,
            "messages": messages,
        }
        res = _http_post_json(url, headers, payload, timeout=timeout)
        blocks = res.get("content") or []
        return "".join(b.get("text", "") for b in blocks if b.get("type") == "text").strip()

    if protocol == "gemini":
        url = f"{base}/v1beta/models/{model}:generateContent?key={api_key}"
        contents = [
            {"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
            for m in messages
        ]
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": contents,
            "generationConfig": {"temperature": 0.2},
        }
        res = _http_post_json(url, {}, payload, timeout=timeout)
        parts = ((res.get("candidates") or [{}])[0].get("content") or {}).get("parts") or []
        return "".join(p.get("text", "") for p in parts).strip()

    if protocol == "dify":
        url = base if base.endswith("/chat-messages") else f"{base}/chat-messages"
        headers = {"Authorization": f"Bearer {api_key}"}
        last_q = messages[-1]["content"] if messages else ""
        payload = {
            "inputs": {"context": system_prompt[:3500]},
            "query": last_q,
            "response_mode": "blocking",
            "user": user_id,
        }
        res = _http_post_json(url, headers, payload, timeout=timeout)
        return str(res.get("answer") or "").strip()

    if protocol == "coze":
        url = base if "/chat" in base else f"{base}/open_api/v2/chat"
        headers = {"Authorization": f"Bearer {api_key}"}
        last_q = messages[-1]["content"] if messages else ""
        payload = {
            "bot_id": model,
            "user": user_id,
            "query": f"{system_prompt}\n\n用户问题：{last_q}",
            "stream": False,
        }
        res = _http_post_json(url, headers, payload, timeout=timeout)
        for msg in res.get("messages") or []:
            if msg.get("type") == "answer" and msg.get("content"):
                return str(msg["content"]).strip()
        return str(res.get("msg") or "").strip()

    raise ValueError(f"未知协议：{protocol}")


def rag_answer(
    cfg: dict[str, Any],
    question: str,
    context_items: list[dict[str, Any]],
    history: list[dict[str, Any]] | None = None,
    user_id: str = "opc-user",
) -> dict[str, Any] | None:
    """Use configured LLM/Agent to generate a strictly grounded answer from retrieved docs."""
    if not cfg.get("enabled") or not context_items:
        return None
    snippets = []
    valid_sids: list[str] = []
    for idx, item in enumerate(context_items[:5], 1):
        sids = [s for s in (item.get("source_ids") or []) if s != "REQ-01"]
        for s in sids:
            if s not in valid_sids:
                valid_sids.append(s)
        snippets.append(
            f"[{idx}] 标题：{item.get('title', '')}｜来源ID：{','.join(sids) or '无'}\n"
            f"内容：{item.get('answer_text') or item.get('content', '')}"
        )

    system_prompt = (
        "你是青岛 OPC 智能咨询助手。必须严格遵守：\n"
        "1. 只能依据下方【参考资料】回答，严禁编造企业合作条件、收费、名额、办理时长或承诺审批/补贴结果。\n"
        "2. 若参考资料不足以回答用户问题，请设置 need_handoff 为 true。\n"
        "3. 请优先返回严格 JSON（不要加 markdown 代码块）：\n"
        '{"answer":"简洁准确的中文答复","used_source_ids":["S01"],"need_handoff":false,"clarification_question":null}\n\n'
        "【参考资料】\n" + "\n\n".join(snippets)
    )

    chat_msgs: list[dict[str, str]] = []
    for m in (history or [])[-4:]:
        role = m.get("role")
        if role in ("user", "assistant") and m.get("content"):
            chat_msgs.append({"role": role, "content": str(m["content"])[:500]})
    chat_msgs.append({"role": "user", "content": question})

    raw = call_provider(cfg, system_prompt, chat_msgs, user_id=user_id)
    if not raw:
        return None

    # Parse JSON if model complied; otherwise treat plain text (e.g. Dify/Coze) gracefully.
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip(), flags=re.I)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict) and parsed.get("answer"):
            used = [s for s in (parsed.get("used_source_ids") or []) if s in valid_sids]
            return {
                "answer": str(parsed["answer"]).strip(),
                "source_ids": used or valid_sids[:2],
                "need_handoff": bool(parsed.get("need_handoff")),
                "clarification_question": parsed.get("clarification_question") or None,
            }
    except json.JSONDecodeError:
        pass
    return {
        "answer": raw,
        "source_ids": valid_sids[:2],
        "need_handoff": False,
        "clarification_question": None,
    }


def test_connection(cfg: dict[str, Any]) -> str:
    reply = call_provider(cfg, "你是一个连通性测试助手，请只回复 OK。", [{"role": "user", "content": "ping"}])
    if not reply:
        raise RuntimeError("接口返回内容为空。")
    return reply[:80]
