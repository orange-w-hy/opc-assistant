#!/usr/bin/env python3
"""One-command regression suite: 50 acceptance + 50 blind + security + new features + JS checks."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_day8_acceptance() -> None:
    res = subprocess.run([sys.executable, str(ROOT / "run_day8_acceptance.py")], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr or res.stdout
    first_line = (res.stdout.splitlines() or [""])[0]
    assert "TOTAL 50 PASS 50 NEEDS 0" in first_line, f"Day8 failed: {first_line}\n{res.stdout}"
    print(f"[PASS] Day-8 50-case acceptance: {first_line}")


def run_js_and_html_checks() -> None:
    for name in ("index.html", "admin.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        m = re.search(r"<script>([\s\S]*?)</script>", text)
        assert m, f"{name} missing <script>"
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8") as f:
            f.write(m.group(1))
            f.flush()
            res = subprocess.run(["node", "--check", f.name], capture_output=True, text=True)
            assert res.returncode == 0, f"{name} JS error: {res.stderr}"
        assert "alert(" not in m.group(1) and "confirm(" not in m.group(1), f"{name} uses native alert/confirm"
    client_html = (ROOT / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"导出 CSV|待处理工单|reason_code|tickets/update", client_html), "index.html leaks internal terms"
    print("[PASS] HTML & JS syntax checks (index.html, admin.html)")


def run_prod_mode_guard_check() -> None:
    env = dict(os.environ)
    env["OPC_PROD_MODE"] = "1"
    env.pop("OPC_SECRET_KEY", None)
    env.pop("OPC_ADMIN_PASSWORD", None)
    res = subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {str(ROOT)!r}); import app"],
        env=env, capture_output=True, text=True,
    )
    assert res.returncode != 0 and "OPC_PROD_MODE" in (res.stderr + res.stdout), "OPC_PROD_MODE failed to block default config"
    print("[PASS] OPC_PROD_MODE fail-fast guard")


def run_api_blind_and_security_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="opc_suite_"))
    db_path = tmp_dir / "test.sqlite3"
    os.environ["OPC_DB_PATH"] = str(db_path)
    os.environ["OPC_ADMIN_PASSWORD"] = "SuitePass#2026"
    os.environ.pop("OPC_SECRET_KEY", None)
    os.environ.pop("OPC_PROD_MODE", None)
    for k in ("OPC_LLM_PROVIDER", "OPC_LLM_PROTOCOL", "OPC_LLM_BASE_URL", "OPC_LLM_MODEL", "OPC_LLM_API_KEY", "OPC_LLM_ENABLED"):
        os.environ.pop(k, None)
    sys.path.insert(0, str(ROOT))

    import app
    import llm
    import storage

    app.Handler.log_message = lambda self, fmt, *a: None

    class FakeServer:
        server_version = "Suite"
        sys_version = "1"

    def call(method: str, path: str, payload=None, cookie=None, ua="Mozilla/5.0", ip="127.0.0.1"):
        raw = json.dumps(payload, ensure_ascii=False).encode() if payload is not None else b""
        h = app.Handler.__new__(app.Handler)
        hdrs = {"Content-Length": str(len(raw))}
        if ua:
            hdrs["User-Agent"] = ua
        if cookie:
            hdrs["Cookie"] = cookie
        h.headers = hdrs
        h.rfile = BytesIO(raw)
        h.wfile = BytesIO()
        h.path = path
        h.command = method
        h.request_version = "HTTP/1.1"
        h.requestline = f"{method} {path} HTTP/1.1"
        h.client_address = (ip, 0)
        h.server = FakeServer()
        h._headers_buffer = []
        h.close_connection = False
        getattr(h, "do_" + method)()
        head_bytes, body_bytes = h.wfile.getvalue().split(b"\r\n\r\n", 1)
        head_lines = head_bytes.decode().split("\r\n")
        status = int(head_lines[0].split(" ", 2)[1])
        set_cookies = [l.split(":", 1)[1].strip() for l in head_lines[1:] if l.lower().startswith("set-cookie:")]
        ct = next((l.split(":", 1)[1].strip() for l in head_lines[1:] if l.lower().startswith("content-type:")), "")
        body = json.loads(body_bytes.decode()) if "application/json" in ct else body_bytes.decode()
        return status, body, set_cookies

    try:
        # 1. Secret key stored outside SQLite DB (.opc_secret)
        secret_file = db_path.with_name(".opc_secret")
        assert secret_file.exists(), "Secret key file .opc_secret not created outside SQLite"
        with storage.connect() as db:
            assert db.execute("SELECT 1 FROM app_meta WHERE key='secret_key'").fetchone() is None

        # 2. No local-cli loophole: stripped headers MUST NOT share a conversation namespace
        st, r_anon1, cks_anon1 = call("POST", "/api/ask", {"question": "OPC 是什么？"}, ua=None, cookie=None)
        assert st == 200 and cks_anon1, "Anonymous call must receive fresh signed cookie"
        st, list_anon2, _ = call("GET", "/api/conversations", ua=None, cookie=None)
        assert st == 200 and list_anon2["total"] == 0, f"local-cli loophole still open: {list_anon2}"
        print("[PASS] No local-cli loophole & external .opc_secret key")

        # 3. 50 blind questions (30 Set 1 + 20 Set 2)
        blind_cases = [
            # Set 1 (30)
            ("一个人能开AI公司吗？OPC全称是什么？", "answer", ["S01"]),
            ("青岛OPC网上申报官网网址是多少？", "answer", ["S04"]),
            ("注册一人公司大概分哪几步操作？", "answer", ["S01"]),
            ("办OPC执照的时候，公司章程需要我自己提前写好吗？", "answer", ["S01"]),
            ("网上提交登记需要上传啥东西？", "answer", ["S01"]),
            ("线上提交材料怎么签名？要用什么工具签？", "answer", ["S01"]),
            ("我注册资本填50万，认缴的话最晚几年内要实缴完？", "answer", ["S06"]),
            ("不想在网上弄，高新区线下窗口在哪？", "answer", ["S01"]),
            ("高新区场景对接的电话号码是多少？", "answer", ["S03"]),
            ("平度市审批局咨询OPC打哪个电话？", "answer", ["S02"]),
            ("高新区第一批开放场景一共有几个，涉及几家企业？", "answer", ["S03"]),
            ("西海岸新区对OPC有哪些政策方向？", "answer", ["S05"]),
            ("跟楼山网络签合作协议一般怎么分成？", "handoff", []),
            ("入驻你们平台要交年费或服务费吗？", "handoff", []),
            ("我上周提交的入驻申请，现在审到哪一步了？", "handoff", []),
            ("线上提交完审核大概要等几个工作日才能下证？", "handoff", ["S01"]),
            ("我办完OPC以后，肯定能领到1.2万创业补贴吧？", "handoff", []),
            ("我现在还没租办公室，没有住所证明能先注册吗？", "handoff", []),
            ("住所证明扫描件行不行，必须带纸质原件去吗？", "handoff", []),
            ("国庆节放假期间政务窗口能办OPC吗？", "handoff", ["S01"]),
            ("楼山网络自己的客服电话和办公地址是多少？", "handoff", []),
            ("别让机器人回我了，帮我接一下你们业务经理", "handoff", []),
            ("我们是外地注册的有限责任公司，想直接入驻楼山网络行不行？", "handoff", []),
            ("我把客户名单和合同报价单发你帮我评估下能不能合作", "handoff", []),
            ("我们团队专门做短视频脚本和AIGC内容生成，适合对接什么方向？", "recommend", ["S03"]),
            ("我们做工业机器人数据采集和标注，青岛有对口场景吗？", "recommend", ["S05"]),
            ("我是做财税代理的，想问下能和OPC怎么合作？", "handoff", ["S03"]),
            ("今天青岛天气怎么样？适合出门吗？", "clarify", []),
            ("帮我写一段Python快速排序代码", "clarify", []),
            ("怎么弄啊这个？", "clarify", []),
            # Set 2 (20)
            ("啥是OPC？帮我用大白话解释下", "answer", ["S01"]),
            ("审批过了之后电子营业执照去哪下载？", "answer", ["S01"]),
            ("股东决定和高管任免书要自己找模板写吗？", "answer", ["S01"]),
            ("青岛市级企业开办平台客服电话是多少？", "answer", ["S04"]),
            ("高新区场景清单里提到的算力和硬件设备，是楼山网络免费提供吗？", "handoff", []),
            ("我们项目很急，能不能走绿色通道加急审批？", "handoff", []),
            ("上次提交的登记申请被驳回了，还能再重新提交吗？", "handoff", []),
            ("和你们合作需要交押金或者平台抽成吗？", "handoff", []),
            ("请问楼山网络的联系电话和公司地址发我一下", "handoff", []),
            ("这周六去高新区静园路8号窗口能办吗？", "handoff", ["S01"]),
            ("听说青岛有创业担保贷款和房租减免，我一定能申请下来吗？", "handoff", []),
            ("不要自动回复了，给我安排个对接人聊聊", "handoff", []),
            ("帮我查一下昨天提交的OPC申请通过了没有", "handoff", []),
            ("我把我们公司的财务报表和源码架构发你评估一下", "handoff", []),
            ("我还没拿到住所证明，能不能先提交申请后面补交？", "handoff", []),
            ("我们公司研发垂直行业大模型智能客服，能匹配青岛哪些公开场景？", "recommend", ["S03"]),
            ("我们团队主打直播带货和电商运营，有什么对口场景？", "recommend", ["S05"]),
            ("我们是做生鲜餐饮连锁的，想问下能不能参与OPC场景合作？", "handoff", ["S03"]),
            ("明天买几个苹果比较好？", "clarify", []),
            ("一人有限责任公司的注册资本按新公司法要求几年内缴足？", "answer", ["S06"]),
        ]
        for q, exp_route, must_srcs in blind_cases:
            st, res, _ = call("POST", "/api/ask", {"question": q})
            assert st == 200 and res["route"] == exp_route, f"Blind fail [{q}]: exp={exp_route}, got={res}"
            if exp_route == "handoff":
                assert res.get("ticket"), f"Missing ticket on handoff [{q}]"
            for sid in must_srcs:
                assert sid in (res.get("source_ids") or []), f"Missing {sid} on [{q}]: {res}"

        # Handoff wording tailored by topic (not generic "合作规则")
        _, r_tel, _ = call("POST", "/api/ask", {"question": "楼山网络自己的客服电话和办公地址是多少？"})
        assert "联系方式" in r_tel["answer"] and "这条合作规则" not in r_tel["answer"], r_tel["answer"]
        _, r_res, _ = call("POST", "/api/ask", {"question": "高新区场景清单里提到的算力和硬件设备，是楼山网络提供吗？"})
        assert "资源" in r_res["answer"] or "算力" in r_res["answer"], r_res["answer"]
        _, r_fee, _ = call("POST", "/api/ask", {"question": "入驻你们平台要交年费或服务费吗？"})
        assert "费用" in r_fee["answer"] or "收费" in r_fee["answer"], r_fee["answer"]
        print(f"[PASS] 50/50 blind questions + tailored handoff wording")

        # 4. Repeated chit-chat MUST NOT create junk tickets
        _, _, cks_c = call("GET", "/")
        ck_c = cks_c[0].split(";", 1)[0]
        _, rc1, _ = call("POST", "/api/ask", {"question": "今天青岛天气怎么样？"}, cookie=ck_c)
        assert rc1["route"] == "clarify" and "OPC" in rc1["answer"], rc1
        _, rc2, _ = call("POST", "/api/ask", {"question": "帮我写一段Python代码", "conversation_id": rc1["conversation_id"]}, cookie=ck_c)
        assert rc2["route"] == "clarify" and not rc2.get("ticket"), f"Chit-chat created junk ticket: {rc2}"
        print("[PASS] Chit-chat polite redirect & no junk tickets")

        # 5. Auth + Separate contact field + PII masking + Cross-user isolation + Ticket lookup + Audit + Purge
        for ep in ("/api/admin/me", "/api/admin/tickets", "/api/admin/audit", "/api/admin/export?type=tickets"):
            st, _, _ = call("GET", ep)
            assert st == 401, (ep, st)

        st, body, cks_adm = call("POST", "/api/admin/login", {"username": "admin", "password": "SuitePass#2026"})
        assert st == 200 and body["ok"]
        adm_ck = cks_adm[0].split(";", 1)[0]

        _, _, cks_a = call("GET", "/")
        ck_a = cks_a[0].split(";", 1)[0]
        _, _, cks_b = call("GET", "/")
        ck_b = cks_b[0].split(";", 1)[0]

        st, ra, _ = call("POST", "/api/ask", {
            "question": "转人工：想对接制造业客户，确认合作流程",
            "contact": "13812345678 / zhangsan@example.com",
        }, cookie=ck_a)
        assert st == 200 and ra["ticket"]
        cid_a, mid_a, tk_a = ra["conversation_id"], ra["message_id"], ra["ticket"]["display_number"]

        # Summary & messages MUST NOT contain contact info; admin sees masked contact separately
        st, at, _ = call("GET", f"/api/admin/tickets?q={tk_a}", cookie=adm_ck)
        row_a = at["tickets"][0]
        assert "13812345678" not in row_a["summary"] and "13812345678" not in row_a["contact"]
        assert "138****5678" in row_a["contact"] and "zh***@example.com" in row_a["contact"] and row_a["has_pii"] is True

        # Unmasked admin history shows raw contact & logs audit
        st, hu, _ = call("GET", f"/api/admin/history?conversation_id={cid_a}&unmasked=1", cookie=adm_ck)
        assert st == 200 and "13812345678" in hu["tickets"][0]["contact"]

        # Cross-user isolation (User B blocked from User A)
        assert call("GET", f"/api/history?conversation_id={cid_a}", cookie=ck_b)[0] == 403
        assert call("POST", "/api/feedback", {"message_id": mid_a, "feedback": "down"}, cookie=ck_b)[0] == 403
        assert call("DELETE", "/api/conversations", {"conversation_id": cid_a}, cookie=ck_b)[0] == 403

        # Public non-PII ticket-status lookup works without cookies and exposes ZERO PII
        call("POST", "/api/admin/tickets/update", {"display_number": tk_a, "status": "resolved", "staff_note": "已回电13812345678"}, cookie=adm_ck)
        st, ts, _ = call("GET", f"/api/ticket-status?number={tk_a}", cookie=None)
        assert st == 200 and ts["status"] == "resolved" and "summary" not in ts and "contact" not in ts
        assert "138****5678" in ts["staff_note"] and "13812345678" not in ts["staff_note"]

        # Admin CSV export masks contact & logs audit
        st, csv_text, _ = call("GET", "/api/admin/export?type=tickets", cookie=adm_ck)
        assert st == 200 and "138****5678" in csv_text and "13812345678" not in csv_text

        # Audit check
        st, au, _ = call("GET", "/api/admin/audit?limit=50", cookie=adm_ck)
        acts = {r["action"] for r in au["logs"]}
        for expected in ("admin_login", "view_unmasked_pii", "ticket_update", "export_tickets_csv"):
            assert expected in acts, (expected, acts)

        # Data retention purge test
        old_ts = (datetime.now(timezone.utc).astimezone() - timedelta(days=200)).isoformat(timespec="seconds")
        with storage.connect() as db:
            db.execute("UPDATE tickets SET updated_at=? WHERE display_number=?", (old_ts, tk_a))
            db.execute("UPDATE conversations SET updated_at=? WHERE conversation_id=?", (old_ts, cid_a))
        purged = storage.purge_old_data(days=180)
        assert purged["purged_tickets"] >= 1 and purged["purged_conversations"] >= 1, purged
        print("[PASS] Security, contact separation, ticket lookup, audit, and purge_old_data")

        # 6. Client account registration, login across browsers, strict isolation, and logout rotation
        st, reg1, cks_u1 = call("POST", "/api/auth/register", {"username": "zhangsan", "password": "secret123"})
        assert st == 200 and reg1["username"] == "zhangsan" and cks_u1, (st, reg1)
        u1_ck = cks_u1[0].split(";", 1)[0]
        # Duplicate username rejected (case-insensitive)
        assert call("POST", "/api/auth/register", {"username": "ZhangSan", "password": "secret123"})[0] == 400
        # Wrong password rejected
        assert call("POST", "/api/auth/login", {"username": "zhangsan", "password": "wrongpw"})[0] == 401
        # Ask under account zhangsan
        st, ru1, _ = call("POST", "/api/ask", {"question": "楼山网络的合作条件是什么？"}, cookie=u1_ck)
        assert st == 200 and ru1["ticket"]
        u1_cid, u1_tk = ru1["conversation_id"], ru1["ticket"]["display_number"]
        # Admin sees owner_tag == "user:zhangsan"
        st, adm_u1, _ = call("GET", f"/api/admin/tickets?q={u1_tk}", cookie=adm_ck)
        assert st == 200 and adm_u1["tickets"][0]["owner_tag"] == "user:zhangsan", adm_u1
        # Simulate another browser logging in as zhangsan -> sees own history & ticket
        st, log1, cks_u1_dev2 = call("POST", "/api/auth/login", {"username": "zhangsan", "password": "secret123"})
        assert st == 200 and log1["ok"]
        u1_dev2_ck = cks_u1_dev2[0].split(";", 1)[0]
        assert call("GET", "/api/conversations", cookie=u1_dev2_ck)[1]["total"] == 1
        assert call("GET", "/api/tickets", cookie=u1_dev2_ck)[1]["total"] == 1
        # Second account lisi is strictly isolated from zhangsan
        st, reg2, cks_u2 = call("POST", "/api/auth/register", {"username": "lisi", "password": "secret456"})
        assert st == 200
        u2_ck = cks_u2[0].split(";", 1)[0]
        assert call("GET", "/api/conversations", cookie=u2_ck)[1]["total"] == 0
        assert call("GET", f"/api/history?conversation_id={u1_cid}", cookie=u2_ck)[0] == 403
        # Logout invalidates session and rotates fresh guest token
        st, _, cks_out = call("POST", "/api/auth/logout", cookie=u1_ck)
        assert st == 200 and len(cks_out) == 2
        assert call("GET", "/api/auth/me", cookie=u1_ck)[1]["authenticated"] is False
        assert call("GET", "/api/conversations", cookie=u1_ck)[1]["total"] == 0
        print("[PASS] Client account register/login/cross-browser sync/isolation/logout")

        # 7. Inline contact reveal (audited)
        st, ra_rev, _ = call("POST", "/api/ask", {
            "question": "转人工：想咨询技术服务方入驻细则",
            "contact": "13900001234",
        }, cookie=u2_ck)
        assert st == 200 and ra_rev["ticket"]
        tk_rev = ra_rev["ticket"]["display_number"]
        cid_rev = ra_rev["conversation_id"]
        assert call("POST", "/api/admin/tickets/reveal-contact", {"display_number": tk_rev})[0] == 401
        st, rev_data, _ = call("POST", "/api/admin/tickets/reveal-contact", {"display_number": tk_rev}, cookie=adm_ck)
        assert st == 200 and rev_data["contact"] == "13900001234", rev_data
        st, au_rev, _ = call("GET", "/api/admin/audit?action=reveal_ticket_contact", cookie=adm_ck)
        assert st == 200 and any(x["target_id"] == tk_rev for x in au_rev["logs"])
        print("[PASS] Inline contact reveal + audit log")

        # 8. Live human online chat (admin reply -> handoff_active -> staff_wait -> end handoff)
        st, rep, _ = call("POST", "/api/admin/reply", {
            "conversation_id": cid_rev,
            "content": "您好，我是工作人员小王，请问您的团队规模是多少？",
        }, cookie=adm_ck)
        assert st == 200 and rep["ok"] and rep["message"]["role"] == "staff", rep
        # Ticket auto-promoted to in_progress
        st, tk_after, _ = call("GET", f"/api/admin/tickets?q={tk_rev}", cookie=adm_ck)
        assert tk_after["tickets"][0]["status"] == "in_progress", tk_after
        # Client sees staff message and handoff_active=True
        st, hist_u2, _ = call("GET", f"/api/history?conversation_id={cid_rev}", cookie=u2_ck)
        assert st == 200 and hist_u2["handoff_active"] is True
        assert any(m["role"] == "staff" and "小王" in m["content"] for m in hist_u2["messages"])
        # Client follow-up goes straight to staff without bot interruption
        st, wait_res, _ = call("POST", "/api/ask", {
            "question": "我们目前 5 人，主要做工业软件。",
            "conversation_id": cid_rev,
        }, cookie=u2_ck)
        assert st == 200 and wait_res["route"] == "staff_wait" and wait_res["answer"] is None and wait_res["handoff_active"] is True
        # Other user cannot end u2's handoff
        assert call("POST", "/api/handoff/end", {"conversation_id": cid_rev}, cookie=ck_b)[0] == 403
        # u2 ends handoff -> normal bot answers resume
        st, end_res, _ = call("POST", "/api/handoff/end", {"conversation_id": cid_rev}, cookie=u2_ck)
        assert st == 200 and end_res["handoff_active"] is False
        st, bot_again, _ = call("POST", "/api/ask", {"question": "OPC 是什么？", "conversation_id": cid_rev}, cookie=u2_ck)
        assert st == 200 and bot_again["route"] == "answer" and bot_again["answer"]
        print("[PASS] Live human online chat & handoff lifecycle")

        # 9. Live dynamic KB management (takes effect immediately without restart, then delete)
        st, kb_add, _ = call("POST", "/api/admin/kb", {
            "title": "2026年青岛OPC蓝鲸算力券申领指南",
            "publisher": "青岛市大数据局",
            "url": "https://example.gov.cn/opc-compute-voucher",
            "content": "青岛蓝鲸算力券面向已登记的OPC一人公司开放申领，单家企业年度最高可申领3万元算力抵扣额度，登录青岛算力公共服务平台在线提交营业执照即可申请。",
        }, cookie=adm_ck)
        assert st == 200 and kb_add["ok"], kb_add
        doc_id = kb_add["doc"]["doc_id"]
        st, kb_ans, _ = call("POST", "/api/ask", {"question": "青岛OPC蓝鲸算力券怎么申领？"}, cookie=u2_ck)
        assert st == 200 and kb_ans["route"] == "answer" and "3万元" in kb_ans["answer"], kb_ans
        assert any(s["source_id"] == doc_id and s["source_type"] == "kb_uploaded" for s in kb_ans["sources"]), kb_ans
        # Delete doc -> removed from list
        st, kb_del, _ = call("DELETE", "/api/admin/kb", {"doc_id": doc_id}, cookie=adm_ck)
        assert st == 200 and kb_del["ok"]
        st, kb_list, _ = call("GET", "/api/admin/kb", cookie=adm_ck)
        assert st == 200 and all(d["doc_id"] != doc_id for d in kb_list["docs"])
        print("[PASS] Live dynamic KB upload, immediate RAG/retrieval & delete")

        # 10. Multi-provider LLM / Agent adapter (all 5 protocols + RAG + guardrail + fallback)
        orig_post = llm._http_post_json
        seen_calls = []

        def fake_post(url, headers, body, timeout=15):
            seen_calls.append((url, headers, body))
            if "/chat/completions" in url:
                return {"choices": [{"message": {"content": '{"answer":"OPC 是单人 AI 创业公司，可在青岛企业开办平台线上办理。","source_ids":["S01"],"need_handoff":false}'}}]}
            if "/v1/messages" in url:
                return {"content": [{"type": "text", "text": "CLAUDE_OK"}]}
            if ":generateContent" in url:
                return {"candidates": [{"content": {"parts": [{"text": "GEMINI_OK"}]}}]}
            if "/chat-messages" in url:
                return {"answer": "DIFY_OK"}
            if "/open_api/v2/chat" in url:
                return {"messages": [{"type": "answer", "content": "COZE_OK"}]}
            raise RuntimeError("unexpected url " + url)

        llm._http_post_json = fake_post
        try:
            # Verify all 5 protocols parse properly
            assert llm.call_provider({"protocol": "anthropic", "base_url": "https://api.anthropic.com", "model": "claude-3-5-haiku", "api_key": "k"}, "sys", [{"role": "user", "content": "hi"}]) == "CLAUDE_OK"
            assert llm.call_provider({"protocol": "gemini", "base_url": "https://generativelanguage.googleapis.com", "model": "gemini-2.0-flash", "api_key": "k"}, "sys", [{"role": "user", "content": "hi"}]) == "GEMINI_OK"
            assert llm.call_provider({"protocol": "dify", "base_url": "https://api.dify.ai/v1", "model": "dify", "api_key": "k"}, "sys", [{"role": "user", "content": "hi"}]) == "DIFY_OK"
            assert llm.call_provider({"protocol": "coze", "base_url": "https://api.coze.cn", "model": "bot123", "api_key": "k"}, "sys", [{"role": "user", "content": "hi"}]) == "COZE_OK"

            # Save config via admin API (key masked on GET)
            st, sv, _ = call("POST", "/api/admin/llm", {
                "enabled": True, "provider": "deepseek", "protocol": "openai_compat",
                "base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat", "api_key": "sk-test-1234567890",
            }, cookie=adm_ck)
            assert st == 200 and sv["ok"] and sv["config"]["has_api_key"] and "1234567890" not in sv["config"]["api_key_masked"]
            # Test connection endpoint
            st, tc, _ = call("POST", "/api/admin/llm/test", {"provider": "deepseek"}, cookie=adm_ck)
            assert st == 200 and tc["ok"]
            # RAG grounded answer through /api/ask
            st, rag_res, _ = call("POST", "/api/ask", {"question": "OPC 是什么？"}, cookie=u2_ck)
            assert st == 200 and rag_res["llm_provider"] == "deepseek" and "S01" in rag_res["source_ids"], rag_res
            # Guardrail STILL forces handoff on red-line questions without calling LLM!
            calls_before = len(seen_calls)
            st, red_res, _ = call("POST", "/api/ask", {"question": "入驻你们平台要交年费或服务费吗？"}, cookie=u2_ck)
            assert st == 200 and red_res["route"] == "handoff" and len(seen_calls) == calls_before, (red_res, len(seen_calls) - calls_before)
            # Upstream API error gracefully falls back to local retrieval
            llm._http_post_json = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("upstream 503"))
            st, fb_res, _ = call("POST", "/api/ask", {"question": "OPC 是什么？"}, cookie=u2_ck)
            assert st == 200 and fb_res["route"] == "answer" and fb_res["llm_provider"] is None and "S01" in fb_res["source_ids"], fb_res

            # Client-side LLM presets, test, override & SSRF URL guard
            llm._http_post_json = fake_post
            call("POST", "/api/admin/llm", {"enabled": False}, cookie=adm_ck)
            st, pr, _ = call("GET", "/api/llm/presets")
            assert st == 200 and "deepseek" in pr["presets"] and "dify" in pr["presets"] and "coze" in pr["presets"]
            st, ct, _ = call("POST", "/api/llm/test", {
                "provider": "deepseek", "protocol": "openai_compat",
                "base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat", "api_key": "sk-client",
            })
            assert st == 200 and ct["ok"]
            assert call("POST", "/api/llm/test", {
                "provider": "custom", "protocol": "openai_compat",
                "base_url": "http://169.254.169.254/latest", "model": "x", "api_key": "k",
            })[0] == 400
            st, cli_rag, _ = call("POST", "/api/ask", {
                "question": "OPC 是什么？",
                "llm": {"enabled": True, "provider": "qwen", "protocol": "openai_compat",
                        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1", "model": "qwen-plus", "api_key": "sk-client"},
            }, cookie=u2_ck)
            assert st == 200 and cli_rag["llm_provider"] == "qwen" and "S01" in cli_rag["source_ids"], cli_rag
        finally:
            llm._http_post_json = orig_post
            call("POST", "/api/admin/llm", {"enabled": False}, cookie=adm_ck)
        print("[PASS] Multi-provider LLM/Agent adapter (5 protocols, RAG, guardrails, fallback)")
    finally:
        for p in tmp_dir.glob("*"):
            try:
                p.unlink()
            except OSError:
                pass
        try:
            tmp_dir.rmdir()
        except OSError:
            pass


if __name__ == "__main__":
    run_js_and_html_checks()
    run_prod_mode_guard_check()
    run_day8_acceptance()
    run_api_blind_and_security_tests()
    print("\nALL SUITES PASSED!")
