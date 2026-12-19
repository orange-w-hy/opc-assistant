#!/usr/bin/env python3
"""Local OPC web Q&A service with admin auth, user isolation, audit logging, and PII masking.

Uses only the Python standard library.
"""
import hmac
import json
import os
import re
import secrets
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from llm import PROVIDER_PRESETS, load_llm_config, public_llm_config, rag_answer, save_llm_config, test_connection, validate_base_url
from retrieval import (
    _source_cards_from_ids,
    answer_question,
    is_explicit_human_request,
    load_kb,
    recommend_scenarios,
    search_kb,
    with_dynamic_docs,
)
from security import (
    LoginRateLimiter,
    contains_pii,
    format_csv,
    hash_password,
    make_client_token,
    mask_pii,
    new_owner_id,
    sha256_hex,
    verify_client_token,
    verify_password,
)
from storage import (
    DB_PATH,
    add_audit_log,
    add_kb_doc,
    add_message,
    add_staff_message,
    count_audit_logs,
    count_conversations,
    count_tickets,
    create_admin_session,
    create_client_session,
    create_client_user,
    create_ticket,
    delete_admin_session,
    delete_client_session,
    delete_conversation,
    delete_kb_doc,
    ensure_conversation,
    feedback_stats,
    get_admin_session,
    get_client_session,
    get_client_user,
    get_conversation_handoff,
    get_conversation_owner,
    get_history,
    get_or_create_secret_key,
    get_ticket,
    list_audit_logs,
    list_conversations,
    list_kb_docs,
    list_tickets,
    list_tickets_by_conversation,
    set_conversation_handoff,
    set_message_feedback,
    ticket_stats,
    update_message_content,
    update_ticket,
)

ROOT = Path(__file__).resolve().parent
KB = load_kb(ROOT / "kb.json")
HTML = (ROOT / "index.html").read_text(encoding="utf-8")
ADMIN_HTML = (ROOT / "admin.html").read_text(encoding="utf-8") if (ROOT / "admin.html").exists() else "<h1>admin.html 缺失</h1>"

PROD_MODE = os.environ.get("OPC_PROD_MODE", "").strip().lower() in {"1", "true", "yes"}
ADMIN_USER = os.environ.get("OPC_ADMIN_USER", "admin").strip() or "admin"
_ENV_ADMIN_PW = os.environ.get("OPC_ADMIN_PASSWORD", "").strip()
ADMIN_PASSWORD_IS_DEFAULT = not _ENV_ADMIN_PW
if PROD_MODE and ADMIN_PASSWORD_IS_DEFAULT:
    raise RuntimeError("生产模式(OPC_PROD_MODE=1)禁止使用临时密码，请设置环境变量 OPC_ADMIN_PASSWORD。")
_RUNTIME_ADMIN_PW = _ENV_ADMIN_PW or secrets.token_urlsafe(12)
ADMIN_PASSWORD_HASH = hash_password(_RUNTIME_ADMIN_PW)
SECRET_KEY = get_or_create_secret_key()
LOGIN_LIMITER = LoginRateLimiter(max_attempts=8, window_sec=300)
CLIENT_LOGIN_LIMITER = LoginRateLimiter(max_attempts=10, window_sec=300)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_\u4e00-\u9fff]{2,20}$")

CLIENT_COOKIE = "opc_client_token"
CLIENT_USER_COOKIE = "opc_user_session"
ADMIN_COOKIE = "opc_admin_session"


def _fmt_owner_tag(owner: str) -> str:
    if not owner:
        return "legacy"
    return owner if owner.startswith("user:") else owner[:10]


def _mask_ticket_row(t, masked=True):
    row = dict(t)
    raw_sum = row.get("summary") or ""
    raw_contact = row.get("contact") or ""
    raw_note = row.get("staff_note") or ""
    row["has_pii"] = contains_pii(raw_sum) or contains_pii(raw_contact) or contains_pii(raw_note)
    if masked:
        row["summary"] = mask_pii(raw_sum)
        row["contact"] = mask_pii(raw_contact)
        row["staff_note"] = mask_pii(raw_note)
    owner = row.pop("owner_id", "") or ""
    row["owner_tag"] = _fmt_owner_tag(owner)
    return row


def _mask_conv_row(c, masked=True):
    row = dict(c)
    raw_sum = row.get("summary") or ""
    row["has_pii"] = contains_pii(raw_sum)
    if masked:
        row["summary"] = mask_pii(raw_sum)
    owner = row.pop("owner_id", "") or ""
    row["owner_tag"] = _fmt_owner_tag(owner)
    return row


def _mask_msg_row(m, masked=True):
    row = dict(m)
    raw_content = row.get("content") or ""
    raw_note = row.get("ticket_staff_note") or ""
    row["has_pii"] = contains_pii(raw_content) or contains_pii(raw_note)
    if masked:
        row["content"] = mask_pii(raw_content)
        if row.get("ticket_staff_note"):
            row["ticket_staff_note"] = mask_pii(raw_note)
    return row


class Handler(BaseHTTPRequestHandler):
    def _client_ip(self):
        addr = getattr(self, "client_address", None)
        return addr[0] if addr else "127.0.0.1"

    def _cookies(self):
        jar = SimpleCookie()
        raw = self.headers.get("Cookie", "") if hasattr(self, "headers") else ""
        if raw:
            try:
                jar.load(raw)
            except Exception:
                pass
        return jar

    def _get_client_session(self):
        jar = self._cookies()
        morsel = jar.get(CLIENT_USER_COOKIE)
        if not morsel or not morsel.value:
            return None
        return get_client_session(sha256_hex(morsel.value))

    def _resolve_client_owner(self):
        user_sess = self._get_client_session()
        if user_sess:
            return f"user:{user_sess['username']}", None
        jar = self._cookies()
        raw_cookie = jar.get(CLIENT_COOKIE)
        if raw_cookie:
            verified = verify_client_token(raw_cookie.value, SECRET_KEY)
            if verified:
                return verified, None
        owner_id = new_owner_id()
        token = make_client_token(owner_id, SECRET_KEY)
        cookie_hdr = f"{CLIENT_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
        return owner_id, cookie_hdr

    def _get_admin_session(self):
        jar = self._cookies()
        morsel = jar.get(ADMIN_COOKIE)
        if not morsel or not morsel.value:
            return None
        return get_admin_session(sha256_hex(morsel.value))

    def _require_admin(self):
        session = self._get_admin_session()
        if not session:
            self._send_json(401, {"error": "请先登录管理员账号。", "auth_required": True})
            return None
        return session

    def _json_payload(self, max_bytes=10000):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            raise ValueError("请求格式不正确，请重试。")
        if length <= 0:
            raise ValueError("请求内容为空，请填写后再提交。")
        if length > max_bytes:
            raise ValueError("提交内容过长，请精简后再试。")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("请求未完整接收，请重试。")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError("请求格式不正确，请检查内容后重试。")
        if not isinstance(payload, dict):
            raise ValueError("请求内容格式不正确，请重试。")
        return payload

    @staticmethod
    def _pagination(query, default_limit=5):
        params = parse_qs(query)
        try:
            limit = int(params.get("limit", [default_limit])[0])
            offset = int(params.get("offset", [0])[0])
        except (TypeError, ValueError):
            raise ValueError("分页参数须为数字。")
        if limit < 1 or offset < 0:
            raise ValueError("分页参数不能为负数，页大小至少为 1。")
        return min(100, limit), offset

    def _json_error(self, status, message, set_cookie=None):
        return self._send_json(status, {"error": message}, set_cookie=set_cookie)

    def _send_json(self, status, obj, set_cookie=None):
        return self._send(
            status,
            json.dumps(obj, ensure_ascii=False),
            "application/json; charset=utf-8",
            set_cookie=set_cookie,
            no_store=True,
        )

    def _send(self, status, body, content_type, set_cookie=None, extra_headers=None, no_store=False):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        if no_store:
            self.send_header("Cache-Control", "no-store")
        if set_cookie:
            if isinstance(set_cookie, (list, tuple)):
                for ck in set_cookie:
                    self.send_header("Set-Cookie", ck)
            else:
                self.send_header("Set-Cookie", set_cookie)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    # ---- GET ----

    def do_GET(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            params = parse_qs(parsed.query)

            if path == "/":
                _, cookie_hdr = self._resolve_client_owner()
                return self._send(200, HTML, "text/html; charset=utf-8", set_cookie=cookie_hdr)
            if path in ("/admin", "/admin/"):
                return self._send(200, ADMIN_HTML, "text/html; charset=utf-8", no_store=True)
            if path == "/health":
                return self._send_json(200, {"ok": True})
            if path == "/api/auth/me":
                sess = self._get_client_session()
                return self._send_json(200, {
                    "authenticated": bool(sess),
                    "username": sess["username"] if sess else None,
                })
            if path == "/api/llm/presets":
                srv = load_llm_config(DB_PATH)
                return self._send_json(200, {
                    "presets": PROVIDER_PRESETS,
                    "server_enabled": bool(srv.get("enabled")),
                    "server_provider": srv.get("provider") if srv.get("enabled") else None,
                    "server_model": srv.get("model") if srv.get("enabled") else None,
                })

            # ---- Admin GET endpoints (require admin session) ----
            if path == "/api/admin/me":
                session = self._require_admin()
                if not session:
                    return
                return self._send_json(200, {
                    "authenticated": True,
                    "username": session["username"],
                    "default_password_warning": ADMIN_PASSWORD_IS_DEFAULT,
                })

            if path == "/api/admin/tickets":
                session = self._require_admin()
                if not session:
                    return
                limit, offset = self._pagination(parsed.query, default_limit=10)
                status = params.get("status", [""])[0].strip() or None
                search = params.get("q", [""])[0].strip() or None
                total = count_tickets(status=status, search=search)
                rows = [_mask_ticket_row(t, masked=True) for t in list_tickets(limit, offset, status=status, search=search)]
                return self._send_json(200, {
                    "tickets": rows,
                    "total": total,
                    "has_more": offset + len(rows) < total,
                    "stats": ticket_stats(),
                    "feedback": feedback_stats(),
                })

            if path == "/api/admin/conversations":
                session = self._require_admin()
                if not session:
                    return
                limit, offset = self._pagination(parsed.query, default_limit=10)
                total = count_conversations()
                rows = [_mask_conv_row(c, masked=True) for c in list_conversations(limit, offset)]
                return self._send_json(200, {
                    "conversations": rows,
                    "total": total,
                    "has_more": offset + len(rows) < total,
                })

            if path == "/api/admin/history":
                session = self._require_admin()
                if not session:
                    return
                cid = params.get("conversation_id", [""])[0].strip()
                if len(cid) > 128:
                    raise ValueError("会话编号格式不正确。")
                unmasked = params.get("unmasked", ["0"])[0].strip() in ("1", "true", "yes")
                raw_msgs = get_history(cid) if cid else []
                raw_tickets = list_tickets_by_conversation(cid) if cid else []
                has_any_pii = any(
                    contains_pii(m.get("content")) or contains_pii(m.get("ticket_staff_note"))
                    for m in raw_msgs
                ) or any(
                    contains_pii(t.get("summary")) or contains_pii(t.get("contact")) or contains_pii(t.get("staff_note"))
                    for t in raw_tickets
                )
                if unmasked and cid:
                    add_audit_log(
                        "admin", session["username"], "view_unmasked_pii", "conversation", cid,
                        {"has_pii": has_any_pii}, self._client_ip(),
                    )
                msgs = [_mask_msg_row(m, masked=not unmasked) for m in raw_msgs]
                tickets = [_mask_ticket_row(t, masked=not unmasked) for t in raw_tickets]
                return self._send_json(200, {
                    "messages": msgs,
                    "tickets": tickets,
                    "handoff_active": get_conversation_handoff(cid) if cid else False,
                    "masked": not unmasked,
                    "has_pii": has_any_pii,
                })

            if path == "/api/admin/kb":
                session = self._require_admin()
                if not session:
                    return
                return self._send_json(200, {
                    "docs": list_kb_docs(),
                    "builtin_count": len(KB.get("items", [])),
                })

            if path == "/api/admin/llm":
                session = self._require_admin()
                if not session:
                    return
                return self._send_json(200, public_llm_config(load_llm_config(DB_PATH)))

            if path == "/api/admin/audit":
                session = self._require_admin()
                if not session:
                    return
                limit, offset = self._pagination(parsed.query, default_limit=15)
                action = params.get("action", [""])[0].strip() or None
                total = count_audit_logs(action=action)
                logs = list_audit_logs(limit, offset, action=action)
                return self._send_json(200, {
                    "logs": logs,
                    "total": total,
                    "has_more": offset + len(logs) < total,
                })

            if path == "/api/admin/export":
                session = self._require_admin()
                if not session:
                    return
                kind = params.get("type", ["tickets"])[0].strip()
                stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                if kind == "tickets":
                    rows = []
                    off = 0
                    while True:
                        batch = list_tickets(200, off)
                        if not batch:
                            break
                        rows.extend(_mask_ticket_row(r, masked=True) for r in batch)
                        off += len(batch)
                    csv_text = format_csv(
                        rows,
                        ["display_number", "status", "reason_code", "summary", "contact", "staff_note", "owner_tag", "created_at", "updated_at", "conversation_id"],
                    )
                    add_audit_log("admin", session["username"], "export_tickets_csv", "export", "tickets", {"count": len(rows), "masked": True}, self._client_ip())
                    filename = f"opc-tickets-masked-{stamp}.csv"
                elif kind == "conversations":
                    rows = []
                    off = 0
                    while True:
                        batch = list_conversations(200, off)
                        if not batch:
                            break
                        rows.extend(_mask_conv_row(r, masked=True) for r in batch)
                        off += len(batch)
                    csv_text = format_csv(
                        rows,
                        ["conversation_id", "owner_tag", "summary", "message_count", "created_at", "updated_at"],
                    )
                    add_audit_log("admin", session["username"], "export_conversations_csv", "export", "conversations", {"count": len(rows), "masked": True}, self._client_ip())
                    filename = f"opc-conversations-masked-{stamp}.csv"
                elif kind == "audit":
                    rows = []
                    off = 0
                    while True:
                        batch = list_audit_logs(200, off)
                        if not batch:
                            break
                        rows.extend(batch)
                        off += len(batch)
                    csv_text = format_csv(
                        rows,
                        ["created_at", "actor_type", "actor_id", "action", "target_type", "target_id", "detail_json", "client_ip"],
                    )
                    add_audit_log("admin", session["username"], "export_audit_csv", "export", "audit", {"count": len(rows)}, self._client_ip())
                    filename = f"opc-audit-{stamp}.csv"
                else:
                    raise ValueError("不支持的导出类型。")
                return self._send(
                    200,
                    csv_text,
                    "text/csv; charset=utf-8",
                    extra_headers={"Content-Disposition": f'attachment; filename="{filename}"'},
                    no_store=True,
                )

            # ---- Public non-PII ticket progress lookup by exact ticket number ----
            if path == "/api/ticket-status":
                dn = params.get("number", [""])[0].strip().upper()
                if not re.fullmatch(r"T-\d{8}-\d{4}", dn):
                    raise ValueError("请输入正确的咨询编号（格式如 T-20261214-0001）。")
                tk = get_ticket(dn)
                if not tk:
                    return self._json_error(404, "未查到该编号对应的咨询记录，请核对编号。")
                return self._send_json(200, {
                    "display_number": tk["display_number"],
                    "status": tk["status"],
                    "created_at": tk["created_at"],
                    "updated_at": tk["updated_at"],
                    "staff_note": mask_pii(tk.get("staff_note") or ""),
                })

            # ---- Client GET endpoints (strictly isolated by signed opc_client_token) ----
            if path == "/api/tickets":
                owner_id, cookie_hdr = self._resolve_client_owner()
                limit, offset = self._pagination(parsed.query)
                total = count_tickets(owner_id=owner_id)
                raw_tickets = list_tickets(limit, offset, owner_id=owner_id)
                client_tickets = []
                for t in raw_tickets:
                    item = {k: v for k, v in t.items() if k not in ("reason_code", "owner_id", "contact")}
                    item["summary"] = mask_pii(item.get("summary") or "")
                    client_tickets.append(item)
                return self._send_json(200, {
                    "tickets": client_tickets,
                    "total": total,
                    "has_more": offset + len(client_tickets) < total,
                }, set_cookie=cookie_hdr)

            if path == "/api/history":
                owner_id, cookie_hdr = self._resolve_client_owner()
                cid = params.get("conversation_id", [""])[0].strip()
                if len(cid) > 128:
                    raise ValueError("会话编号格式不正确。")
                if not cid:
                    return self._send_json(200, {"messages": []}, set_cookie=cookie_hdr)
                conv_owner = get_conversation_owner(cid)
                if conv_owner is None:
                    return self._send_json(200, {"messages": []}, set_cookie=cookie_hdr)
                if conv_owner != owner_id:
                    return self._json_error(403, "无权访问该历史对话。", set_cookie=cookie_hdr)
                msgs = [{k: v for k, v in m.items() if k != "handoff_reason"} for m in get_history(cid)]
                return self._send_json(200, {
                    "messages": msgs,
                    "handoff_active": get_conversation_handoff(cid),
                }, set_cookie=cookie_hdr)

            if path == "/api/conversations":
                owner_id, cookie_hdr = self._resolve_client_owner()
                limit, offset = self._pagination(parsed.query)
                total = count_conversations(owner_id=owner_id)
                conversations = [
                    {k: v for k, v in c.items() if k != "owner_id"}
                    for c in list_conversations(limit, offset, owner_id=owner_id)
                ]
                return self._send_json(200, {
                    "conversations": conversations,
                    "total": total,
                    "has_more": offset + len(conversations) < total,
                }, set_cookie=cookie_hdr)

            return self._send(404, "Not found", "text/plain; charset=utf-8")
        except ValueError as exc:
            return self._json_error(400, str(exc))
        except PermissionError as exc:
            return self._json_error(403, str(exc))
        except Exception:
            self.log_error("GET request failed for %s", self.path)
            return self._json_error(500, "服务暂时出错，请稍后重试。")

    # ---- POST ----

    def do_POST(self):
        path = urlparse(self.path).path

        # ---- Admin auth endpoints ----
        if path == "/api/admin/login":
            ip = self._client_ip()
            if LOGIN_LIMITER.is_blocked(ip):
                return self._json_error(429, "登录失败次数过多，请 5 分钟后再试。")
            try:
                payload = self._json_payload()
                username = payload.get("username", "")
                password = payload.get("password", "")
                if not isinstance(username, str) or not isinstance(password, str):
                    raise ValueError("账号和密码需为文字。")
                username = username.strip()
                user_ok = hmac.compare_digest(username, ADMIN_USER)
                pass_ok = verify_password(password, ADMIN_PASSWORD_HASH)
                if not (user_ok and pass_ok):
                    LOGIN_LIMITER.record_failure(ip)
                    add_audit_log("admin", username or "(empty)", "admin_login_failed", "session", "admin", {"reason": "invalid_credentials"}, ip)
                    return self._json_error(401, "账号或密码错误。")
                LOGIN_LIMITER.reset(ip)
                raw_token = secrets.token_urlsafe(32)
                create_admin_session(sha256_hex(raw_token), username, ttl_hours=12, client_ip=ip)
                add_audit_log("admin", username, "admin_login", "session", "admin", {}, ip)
                cookie_hdr = f"{ADMIN_COOKIE}={raw_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200"
                return self._send_json(200, {
                    "ok": True,
                    "username": username,
                    "default_password_warning": ADMIN_PASSWORD_IS_DEFAULT,
                }, set_cookie=cookie_hdr)
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("admin login failed")
                return self._json_error(500, "登录服务暂时出错，请稍后重试。")

        if path == "/api/admin/logout":
            session = self._get_admin_session()
            if session:
                delete_admin_session(session["token_hash"])
                add_audit_log("admin", session["username"], "admin_logout", "session", "admin", {}, self._client_ip())
            clear_cookie = f"{ADMIN_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            return self._send_json(200, {"ok": True}, set_cookie=clear_cookie)

        # ---- Client account auth endpoints ----
        if path == "/api/auth/register":
            ip = self._client_ip()
            try:
                payload = self._json_payload()
                username = payload.get("username", "")
                password = payload.get("password", "")
                if not isinstance(username, str) or not isinstance(password, str):
                    raise ValueError("用户名和密码需为文字。")
                username = username.strip()
                if not USERNAME_RE.fullmatch(username):
                    raise ValueError("用户名需为 2–20 位中英文、数字或下划线。")
                if len(password) < 6 or len(password) > 64:
                    raise ValueError("密码长度需在 6–64 位之间。")
                user = create_client_user(username, hash_password(password))
                raw_token = secrets.token_urlsafe(32)
                create_client_session(sha256_hex(raw_token), user["user_id"], user["username"], ttl_days=7, client_ip=ip)
                add_audit_log("client", f"user:{user['username']}", "client_register", "account", user["username"], {}, ip)
                cookie_hdr = f"{CLIENT_USER_COOKIE}={raw_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"
                return self._send_json(200, {"ok": True, "username": user["username"]}, set_cookie=cookie_hdr)
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("client register failed")
                return self._json_error(500, "注册暂时失败，请稍后重试。")

        if path == "/api/auth/login":
            ip = self._client_ip()
            if CLIENT_LOGIN_LIMITER.is_blocked(ip):
                return self._json_error(429, "登录失败次数过多，请 5 分钟后再试。")
            try:
                payload = self._json_payload()
                username = payload.get("username", "")
                password = payload.get("password", "")
                if not isinstance(username, str) or not isinstance(password, str):
                    raise ValueError("用户名和密码需为文字。")
                username = username.strip()
                user = get_client_user(username) if username else None
                if not user or not verify_password(password, user["password_hash"]):
                    CLIENT_LOGIN_LIMITER.record_failure(ip)
                    add_audit_log("client", username or "(empty)", "client_login_failed", "account", username or "(empty)", {"reason": "invalid_credentials"}, ip)
                    return self._json_error(401, "用户名或密码错误。")
                CLIENT_LOGIN_LIMITER.reset(ip)
                raw_token = secrets.token_urlsafe(32)
                create_client_session(sha256_hex(raw_token), user["user_id"], user["username"], ttl_days=7, client_ip=ip)
                add_audit_log("client", f"user:{user['username']}", "client_login", "account", user["username"], {}, ip)
                cookie_hdr = f"{CLIENT_USER_COOKIE}={raw_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"
                return self._send_json(200, {"ok": True, "username": user["username"]}, set_cookie=cookie_hdr)
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("client login failed")
                return self._json_error(500, "登录暂时失败，请稍后重试。")

        if path == "/api/auth/logout":
            sess = self._get_client_session()
            if sess:
                delete_client_session(sess["token_hash"])
                add_audit_log("client", f"user:{sess['username']}", "client_logout", "account", sess["username"], {}, self._client_ip())
            # Rotate guest token on logout so next visitor on a shared browser sees a clean slate.
            fresh_guest = make_client_token(new_owner_id(), SECRET_KEY)
            cookies = [
                f"{CLIENT_USER_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
                f"{CLIENT_COOKIE}={fresh_guest}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000",
            ]
            return self._send_json(200, {"ok": True}, set_cookie=cookies)

        # ---- Admin ticket update (both new and legacy path require admin auth) ----
        if path in ("/api/admin/tickets/update", "/api/tickets/update"):
            session = self._require_admin()
            if not session:
                return
            try:
                payload = self._json_payload()
                display_number = payload.get("display_number", "")
                status = payload.get("status")
                staff_note = payload.get("staff_note")
                if not isinstance(display_number, str):
                    raise ValueError("工单号需为文字。")
                if status is not None and not isinstance(status, str):
                    raise ValueError("工单状态需为文字。")
                if staff_note is not None and not isinstance(staff_note, str):
                    raise ValueError("处理备注需为文字。")
                before = get_ticket(display_number)
                if not before:
                    return self._send_json(404, {"ok": False, "error": "工单不存在。"})
                ok = update_ticket(display_number, status=status, staff_note=staff_note)
                if ok:
                    add_audit_log(
                        "admin", session["username"], "ticket_update", "ticket", display_number.strip(),
                        {
                            "old_status": before.get("status"),
                            "new_status": status if (status is not None and status != "") else before.get("status"),
                            "note_updated": staff_note is not None,
                        },
                        self._client_ip(),
                    )
                return self._send_json(200 if ok else 404, {"ok": ok})
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("ticket update request failed")
                return self._json_error(500, "工单更新暂时失败，请稍后重试。")

        # ---- Admin inline contact reveal (audited) ----
        if path == "/api/admin/tickets/reveal-contact":
            session = self._require_admin()
            if not session:
                return
            try:
                payload = self._json_payload()
                dn = payload.get("display_number", "")
                if not isinstance(dn, str) or not dn.strip():
                    raise ValueError("工单号不能为空。")
                tk = get_ticket(dn.strip())
                if not tk:
                    return self._json_error(404, "工单不存在。")
                add_audit_log("admin", session["username"], "reveal_ticket_contact", "ticket", tk["display_number"], {}, self._client_ip())
                return self._send_json(200, {
                    "display_number": tk["display_number"],
                    "contact": tk.get("contact") or "",
                    "summary": tk.get("summary") or "",
                })
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("reveal contact failed")
                return self._json_error(500, "获取联系方式失败。")

        # ---- Admin live staff reply & handoff control ----
        if path == "/api/admin/reply":
            session = self._require_admin()
            if not session:
                return
            try:
                payload = self._json_payload()
                cid = payload.get("conversation_id", "")
                content = payload.get("content", "")
                if not isinstance(cid, str) or not cid.strip() or not isinstance(content, str):
                    raise ValueError("会话编号和回复内容需为文字。")
                msg = add_staff_message(cid.strip(), content, staff_name=session["username"])
                add_audit_log("admin", session["username"], "admin_staff_reply", "conversation", cid.strip(), {"length": len(msg["content"])}, self._client_ip())
                return self._send_json(200, {"ok": True, "message": msg})
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("admin reply failed")
                return self._json_error(500, "发送回复失败，请稍后重试。")

        if path == "/api/admin/handoff/close":
            session = self._require_admin()
            if not session:
                return
            try:
                payload = self._json_payload()
                cid = payload.get("conversation_id", "")
                if not isinstance(cid, str) or not cid.strip():
                    raise ValueError("会话编号不能为空。")
                ok = set_conversation_handoff(cid.strip(), False)
                if ok:
                    add_audit_log("admin", session["username"], "admin_handoff_close", "conversation", cid.strip(), {}, self._client_ip())
                return self._send_json(200 if ok else 404, {"ok": ok})
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("admin handoff close failed")
                return self._json_error(500, "操作失败，请稍后重试。")

        # ---- Admin live KB management ----
        if path == "/api/admin/kb":
            session = self._require_admin()
            if not session:
                return
            try:
                payload = self._json_payload(max_bytes=80000)
                doc = add_kb_doc(
                    payload.get("title", ""),
                    payload.get("content", ""),
                    publisher=payload.get("publisher", ""),
                    published_at=payload.get("published_at", ""),
                    url=payload.get("url", ""),
                )
                add_audit_log("admin", session["username"], "kb_doc_add", "kb_doc", doc["doc_id"], {"title": doc["title"]}, self._client_ip())
                return self._send_json(200, {"ok": True, "doc": doc})
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("kb add failed")
                return self._json_error(500, "保存知识库资料失败。")

        # ---- Admin LLM / Agent config & test ----
        if path == "/api/admin/llm":
            session = self._require_admin()
            if not session:
                return
            try:
                payload = self._json_payload()
                saved = save_llm_config(DB_PATH, payload)
                add_audit_log("admin", session["username"], "llm_config_update", "llm", saved["provider"], {"enabled": saved["enabled"], "protocol": saved["protocol"], "model": saved["model"]}, self._client_ip())
                return self._send_json(200, {"ok": True, "config": public_llm_config(saved)})
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("llm config save failed")
                return self._json_error(500, "保存模型配置失败。")

        if path == "/api/admin/llm/test":
            session = self._require_admin()
            if not session:
                return
            try:
                payload = self._json_payload()
                cur = load_llm_config(DB_PATH)
                test_cfg = {
                    "provider": str(payload.get("provider") or cur["provider"]),
                    "protocol": str(payload.get("protocol") or cur["protocol"]),
                    "base_url": str(payload.get("base_url") or cur["base_url"]).strip().rstrip("/"),
                    "model": str(payload.get("model") if payload.get("model") is not None else cur["model"]).strip(),
                    "api_key": str(payload.get("api_key")).strip() if payload.get("api_key") else cur.get("api_key", ""),
                    "timeout": int(payload.get("timeout") or cur.get("timeout", 15)),
                }
                reply = test_connection(test_cfg)
                return self._send_json(200, {"ok": True, "reply": reply})
            except Exception as exc:
                return self._json_error(400, str(exc))

        # ---- Client LLM / Agent connection test ----
        if path == "/api/llm/test":
            try:
                payload = self._json_payload()
                provider = str(payload.get("provider") or "custom").strip().lower()
                preset = PROVIDER_PRESETS.get(provider, PROVIDER_PRESETS["custom"])
                protocol = str(payload.get("protocol") or preset["protocol"]).strip()
                if protocol not in {"openai_compat", "anthropic", "gemini", "dify", "coze"}:
                    raise ValueError("不支持的接口协议。")
                base_url = validate_base_url(str(payload.get("base_url") or preset["base_url"]))
                model = str(payload.get("model") if payload.get("model") is not None else preset["model"]).strip()
                api_key = str(payload.get("api_key") or "").strip()
                if not base_url:
                    raise ValueError("请填写 Base URL。")
                if provider != "ollama" and not api_key:
                    raise ValueError("请填写 API Key。")
                if protocol == "coze" and not model:
                    raise ValueError("Coze 平台请填写 Bot ID。")
                reply = test_connection({
                    "provider": provider, "protocol": protocol, "base_url": base_url,
                    "model": model, "api_key": api_key, "timeout": 15,
                })
                return self._send_json(200, {"ok": True, "reply": reply})
            except Exception as exc:
                return self._json_error(400, str(exc))

        # ---- Client end live handoff ----
        if path == "/api/handoff/end":
            owner_id, cookie_hdr = self._resolve_client_owner()
            try:
                payload = self._json_payload()
                cid = payload.get("conversation_id", "")
                if not isinstance(cid, str) or not cid.strip():
                    raise ValueError("会话编号不能为空。")
                conv_owner = get_conversation_owner(cid.strip())
                if conv_owner is not None and conv_owner != owner_id:
                    return self._json_error(403, "无权操作该会话。", set_cookie=cookie_hdr)
                set_conversation_handoff(cid.strip(), False)
                return self._send_json(200, {"ok": True, "handoff_active": False}, set_cookie=cookie_hdr)
            except ValueError as exc:
                return self._json_error(400, str(exc), set_cookie=cookie_hdr)

        # ---- Client POST endpoints ----
        if path == "/api/recommend":
            try:
                payload = self._json_payload()
                allowed = {"role", "industry", "capability", "direction"}
                profile = {}
                for key in allowed:
                    value = payload.get(key, "")
                    if not isinstance(value, str):
                        raise ValueError("推荐信息需填写为文字。")
                    profile[key] = value.strip()
                if any(len(v) > 120 for v in profile.values()):
                    raise ValueError("每项最多输入 120 个字符。")
                if not (profile["industry"] or profile["capability"] or profile["direction"]):
                    raise ValueError("请至少填写行业、能力/产品或合作方向中的一项。")
                result = recommend_scenarios(profile, KB)
                return self._send_json(200, result)
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("recommend request failed")
                return self._json_error(500, "匹配服务暂时出错，请稍后重试。")

        if path == "/api/feedback":
            owner_id, cookie_hdr = self._resolve_client_owner()
            try:
                payload = self._json_payload()
                message_id = payload.get("message_id", "")
                fb = payload.get("feedback", "")
                if not isinstance(message_id, str) or not isinstance(fb, str):
                    raise ValueError("反馈参数需为文字。")
                ok = set_message_feedback(message_id, fb, owner_id=owner_id)
                return self._send_json(200 if ok else 404, {"ok": ok}, set_cookie=cookie_hdr)
            except PermissionError as exc:
                return self._json_error(403, str(exc), set_cookie=cookie_hdr)
            except ValueError as exc:
                return self._json_error(400, str(exc), set_cookie=cookie_hdr)
            except Exception:
                self.log_error("feedback request failed")
                return self._json_error(500, "反馈提交失败，请稍后重试。", set_cookie=cookie_hdr)

        if path != "/api/ask":
            return self._json_error(404, "Not found")

        owner_id, cookie_hdr = self._resolve_client_owner()
        try:
            payload = self._json_payload()
            raw_question = payload.get("question", "")
            if not isinstance(raw_question, str):
                raise ValueError("问题需填写为文字。")
            question = raw_question.strip()
            if not question:
                raise ValueError("请先输入问题。")
            if len(question) > 1000:
                raise ValueError("问题最多输入 1000 个字符。")
            supplied_cid = payload.get("conversation_id")
            if supplied_cid is not None and (not isinstance(supplied_cid, str) or len(supplied_cid) > 128):
                raise ValueError("会话编号格式不正确，请开启新对话后重试。")
            raw_contact = payload.get("contact", "")
            if raw_contact is None:
                raw_contact = ""
            if not isinstance(raw_contact, str):
                raise ValueError("联系方式需填写为文字。")
            contact = raw_contact.strip()
            if len(contact) > 60:
                raise ValueError("联系方式最多输入 60 个字符。")
            cid = ensure_conversation(supplied_cid, owner_id=owner_id)
            previous_messages = get_history(cid)
            # If live human chat is active, deliver user message directly to staff without bot interruption.
            if get_conversation_handoff(cid):
                user_mid = add_message(cid, "user", question)
                return self._send_json(200, {
                    "answer": None, "kb_item_ids": [], "source_ids": [], "sources": [],
                    "answerable": True, "route": "staff_wait", "clarification_question": None,
                    "conversation_id": cid, "message_id": user_mid, "ticket": None, "handoff_active": True,
                }, set_cookie=cookie_hdr)
            active_kb = with_dynamic_docs(KB, list_kb_docs())
            previous_assistant = next((m for m in reversed(previous_messages) if m.get("role") == "assistant"), None)
            previous_clarification = (previous_assistant or {}).get("clarification_question")
            previous_user = next((m.get("content", "") for m in reversed(previous_messages) if m.get("role") == "user"), "")
            prior_user_text = "\n".join(m.get("content", "") for m in previous_messages if m.get("role") == "user")
            normalized_reply = re.sub(r"[\s，。.!！?？、,；;：:~～]+", "", question).lower()
            add_message(cid, "user", question)
            original_question = question
            is_human_request = is_explicit_human_request(question, active_kb)
            acknowledgements = {"ok", "okay", "好的", "好", "嗯", "嗯嗯", "嗯好", "行", "行吧", "好嘞", "可以", "明白", "明白了", "知道了", "收到", "清楚了", "谢谢", "好谢谢", "好的谢谢", "ok谢谢", "yes"}
            if is_human_request:
                result = answer_question(question, active_kb)
            elif previous_clarification and normalized_reply in acknowledgements:
                result = {"answer": "好呀，我接着帮你。", "kb_item_ids": [], "source_ids": [], "sources": [], "answerable": False, "route": "clarify", "handoff_reason": None, "clarification_question": previous_clarification}
            elif normalized_reply in acknowledgements:
                result = {"answer": "好呀，有需要接着了解办理流程、材料或合作方向，随时问我。", "kb_item_ids": [], "source_ids": [], "sources": [], "answerable": True, "route": "answer", "handoff_reason": None, "clarification_question": None}
            elif previous_assistant and any(term in question for term in ("重复刚才", "重复一下", "再说一遍", "刚才的办理步骤", "刚才那几步")):
                try:
                    prior_sources = json.loads(previous_assistant.get("sources_json") or "[]")
                    prior_source_ids = json.loads(previous_assistant.get("source_ids_json") or "[]")
                    prior_kb_ids = json.loads(previous_assistant.get("kb_item_ids_json") or "[]")
                except (TypeError, json.JSONDecodeError):
                    prior_sources, prior_source_ids, prior_kb_ids = [], [], []
                prior_route = previous_assistant.get("route") or "answer"
                result = {"answer": previous_assistant.get("content", ""), "kb_item_ids": prior_kb_ids, "source_ids": prior_source_ids, "sources": prior_sources, "answerable": prior_route != "handoff", "route": "answer" if prior_route == "handoff" else prior_route, "handoff_reason": None, "clarification_question": previous_assistant.get("clarification_question")}
            elif any(term in question for term in ("按这个身份推荐", "按这个身份帮我推荐", "产业方推荐")):
                role_context = prior_user_text + " " + question
                if any(term in role_context for term in ("产业方", "产业合作方", "产业合作")):
                    result = answer_question("我做人工智能，能匹配哪些需求？", active_kb)
                    result["answer"] = "按你前面说的产业合作方身份，建议先梳理要解决的产业问题，再依据高新区公开场景清单发布或对接需求，寻找适配的技术团队。公开资料支持的是场景需求与服务团队的对接方向，不代表楼山网络已受理或保证匹配。"
                    result["route"] = "recommend"
                    result["clarification_question"] = "你希望对接哪类技术服务商，或想解决什么具体问题？"
                elif any(term in role_context for term in ("技术服务方", "技术服务商")):
                    result = answer_question("我是软件服务商，想找制造业客户。", active_kb)
                else:
                    result = {"answer": "可以，我先按你的情况帮你找方向。", "kb_item_ids": [], "source_ids": [], "sources": [], "answerable": False, "route": "clarify", "handoff_reason": None, "clarification_question": "你前面提到的身份我没在这段对话里找到。你是产业合作方、园区，还是技术服务方？也可以告诉我所属行业或能提供的能力。"}
            elif previous_clarification and previous_user and len(question) <= 24:
                choice = question.lower()
                refers_to_registration = any(term in previous_clarification for term in ("登记", "注册", "主体"))
                refers_to_cooperation = any(term in previous_clarification for term in ("合作", "园区", "入驻"))
                is_specific_new_question = any(term in choice for term in ("材料", "资料", "费用", "收费", "电话", "地址", "名额", "条件", "流程", "多久", "时间", "线上", "线下", "场景", "什么", "哪些", "怎么", "如何", "在哪"))
                if refers_to_registration and refers_to_cooperation and any(term in choice for term in ("第一个", "第1个", "第一项", "第1项")):
                    question = "办理 OPC 企业登记的第一步怎么做？"
                elif refers_to_registration and refers_to_cooperation and any(term in choice for term in ("第二个", "第2个", "第二项", "第2项")):
                    question = "企业或园区合作的第一步怎么做？"
                elif not is_specific_new_question and refers_to_registration and any(term in choice for term in ("登记", "注册", "开公司", "开办企业", "主体")):
                    question = "办理 OPC 企业登记的第一步怎么做？"
                elif not is_specific_new_question and refers_to_cooperation and any(term in choice for term in ("合作", "园区", "入驻", "对接", "服务商")):
                    question = "企业或园区合作的第一步怎么做？"
                result = answer_question(question, active_kb)
            else:
                result = answer_question(question, active_kb)
            # Optional LLM / Agent RAG enhancement: client-selected API takes precedence over server default.
            llm_cfg = load_llm_config(DB_PATH)
            raw_llm = payload.get("llm")
            if isinstance(raw_llm, dict) and raw_llm.get("enabled"):
                c_prov = str(raw_llm.get("provider") or "custom").strip().lower()
                c_preset = PROVIDER_PRESETS.get(c_prov, PROVIDER_PRESETS["custom"])
                c_proto = str(raw_llm.get("protocol") or c_preset["protocol"]).strip()
                c_url = validate_base_url(str(raw_llm.get("base_url") or c_preset["base_url"]))
                c_model = str(raw_llm.get("model") if raw_llm.get("model") is not None else c_preset["model"]).strip()
                c_key = str(raw_llm.get("api_key") or "").strip()
                if c_proto in {"openai_compat", "anthropic", "gemini", "dify", "coze"} and c_url and (c_prov == "ollama" or c_key):
                    llm_cfg = {
                        "enabled": True, "provider": c_prov, "protocol": c_proto,
                        "base_url": c_url, "model": c_model, "api_key": c_key, "timeout": 15,
                    }
            llm_provider_used = None
            if (llm_cfg.get("enabled")
                    and result.get("route") in ("answer", "recommend", "clarify")
                    and not result.get("is_chitchat")
                    and not is_human_request
                    and normalized_reply not in acknowledgements):
                try:
                    ctx_rows = [r["item"] for r in search_kb(question, active_kb, top_k=5)]
                    for kid in result.get("kb_item_ids") or []:
                        found = next((x for x in active_kb.get("items", []) if x.get("id") == kid), None)
                        if found and found not in ctx_rows:
                            ctx_rows.insert(0, found)
                    llm_out = rag_answer(llm_cfg, question, ctx_rows, history=previous_messages, user_id=owner_id)
                    if llm_out:
                        llm_provider_used = llm_cfg.get("provider")
                        if llm_out.get("need_handoff"):
                            result = {"answer": llm_out["answer"], "kb_item_ids": [], "source_ids": [], "sources": [], "answerable": False, "route": "handoff", "handoff_reason": "unsupported_or_conflict", "clarification_question": None}
                        else:
                            sids = llm_out.get("source_ids") or result.get("source_ids") or []
                            result["answer"] = llm_out["answer"]
                            result["source_ids"] = sids
                            result["sources"] = _source_cards_from_ids(sids, active_kb)
                            if llm_out.get("clarification_question"):
                                result["clarification_question"] = llm_out["clarification_question"]
                            if result.get("route") == "clarify" and sids:
                                result["route"] = "answer"
                                result["answerable"] = True
                except Exception as exc:
                    self.log_error("LLM RAG fallback to local retrieval: %s", exc)
            if (previous_assistant and previous_assistant.get("route") == "clarify"
                    and result.get("route") == "clarify"
                    and not result.get("is_chitchat")
                    and not any(term in question.lower() for term in ("opc", "登记", "材料", "合作", "企业", "场景", "申请", "园区", "服务", "流程"))):
                result = {"answer": "我还是没能听明白你的问题，先不继续猜了。我帮你转给工作人员核实。", "kb_item_ids": [], "source_ids": [], "sources": [], "answerable": False, "route": "handoff", "handoff_reason": "unsupported_or_conflict", "clarification_question": None}
            assistant_mid = add_message(cid, "assistant", result.get("answer", ""), result)
            ticket = None
            if result.get("route") == "handoff":
                ticket = create_ticket(cid, assistant_mid, result.get("handoff_reason"), original_question, contact=contact)
                if PROD_MODE:
                    tail = f"已生成待跟进记录，编号是 {ticket['display_number']}，工作人员将按流程通过您留下的方式或本对话框直接跟进。"
                else:
                    tail = f"我已把它记为待跟进记录，编号是 {ticket['display_number']}。提醒一下：这只是保存在本机的演示记录，工作人员还没有收到。"
                result["answer"] = f"{result.get('answer', '这件事我先帮你记下来。')}\n{tail}"
                update_message_content(assistant_mid, result["answer"])
            public = {k: result.get(k) for k in (
                "answer", "kb_item_ids", "source_ids", "sources", "answerable",
                "route", "clarification_question",
            )}
            public.update({
                "conversation_id": cid,
                "message_id": assistant_mid,
                "ticket": ({"display_number": ticket["display_number"], "status": ticket["status"]} if ticket else None),
                "handoff_active": False,
                "llm_provider": llm_provider_used,
            })
            return self._send_json(200, public, set_cookie=cookie_hdr)
        except PermissionError as exc:
            return self._json_error(403, str(exc), set_cookie=cookie_hdr)
        except ValueError as exc:
            return self._json_error(400, str(exc), set_cookie=cookie_hdr)
        except Exception:
            self.log_error("ask request failed")
            return self._json_error(500, "问答服务暂时出错，请稍后重试；需要确认的事项可改为人工咨询。", set_cookie=cookie_hdr)

    # ---- DELETE ----

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path == "/api/admin/kb":
            session = self._require_admin()
            if not session:
                return
            try:
                payload = self._json_payload()
                did = payload.get("doc_id", "")
                if not isinstance(did, str) or not did.strip():
                    raise ValueError("资料编号不能为空。")
                ok = delete_kb_doc(did.strip())
                if not ok:
                    return self._json_error(404, "资料不存在或已删除。")
                add_audit_log("admin", session["username"], "kb_doc_delete", "kb_doc", did.strip(), {}, self._client_ip())
                return self._send_json(200, {"ok": True})
            except ValueError as exc:
                return self._json_error(400, str(exc))
            except Exception:
                self.log_error("kb delete failed")
                return self._json_error(500, "删除资料失败。")
        if path != "/api/conversations":
            return self._json_error(404, "未找到要删除的记录。")
        owner_id, cookie_hdr = self._resolve_client_owner()
        try:
            payload = self._json_payload()
            cid = payload.get("conversation_id")
            if not isinstance(cid, str) or not cid.strip() or len(cid) > 128:
                raise ValueError("会话编号格式不正确。")
            cid_clean = cid.strip()
            result = delete_conversation(cid_clean, owner_id=owner_id)
            if not result["deleted"]:
                return self._json_error(404, "这段历史对话已不存在或已经删除。", set_cookie=cookie_hdr)
            add_audit_log(
                "client", owner_id[:12], "client_delete_conversation", "conversation", cid_clean,
                {"deleted_tickets": result["deleted_tickets"]}, self._client_ip(),
            )
            return self._send_json(200, result, set_cookie=cookie_hdr)
        except PermissionError as exc:
            return self._json_error(403, str(exc), set_cookie=cookie_hdr)
        except ValueError as exc:
            return self._json_error(400, str(exc), set_cookie=cookie_hdr)
        except Exception:
            self.log_error("conversation delete request failed")
            return self._json_error(500, "删除失败，请稍后重试。", set_cookie=cookie_hdr)

    def log_message(self, fmt, *args):
        print("[web] " + (fmt % args))


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"OPC 咨询助手已启动：http://{host}:{port}")
    print(f"内部工作台：http://{host}:{port}/admin （默认管理员账号：{ADMIN_USER}）")
    if ADMIN_PASSWORD_IS_DEFAULT:
        print(f"提示：未设置 OPC_ADMIN_PASSWORD，已为本次本地运行生成临时密码：{_RUNTIME_ADMIN_PW}")
        print("生产部署请设置环境变量 OPC_PROD_MODE=1、OPC_ADMIN_PASSWORD 和 OPC_SECRET_KEY。")
    print("按 Ctrl+C 停止。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止。")
