"""SQLite session history and local handoff tickets for the OPC demo."""
import json, os, secrets, sqlite3, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

DB_PATH = Path(os.environ.get('OPC_DB_PATH', Path(__file__).with_name('opcdemo.sqlite3')))

def now(): return datetime.now(timezone.utc).astimezone().isoformat(timespec='seconds')
def connect():
    db=sqlite3.connect(DB_PATH, timeout=10.0); db.row_factory=sqlite3.Row; db.execute('PRAGMA foreign_keys=ON'); return db

def init_db():
    with connect() as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.executescript('''
        CREATE TABLE IF NOT EXISTS app_meta(
          key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS conversations(
          conversation_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL DEFAULT '',
          handoff_active INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'open', channel TEXT NOT NULL DEFAULT 'web');
        CREATE TABLE IF NOT EXISTS messages(
          message_id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
          created_at TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('user','assistant','staff')),
          content TEXT NOT NULL, route TEXT, kb_item_ids_json TEXT NOT NULL DEFAULT '[]',
          source_ids_json TEXT NOT NULL DEFAULT '[]', handoff_reason TEXT, sources_json TEXT NOT NULL DEFAULT '[]', clarification_question TEXT, feedback TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS kb_docs(
          doc_id TEXT PRIMARY KEY, title TEXT NOT NULL,
          publisher TEXT NOT NULL DEFAULT '', published_at TEXT NOT NULL DEFAULT '',
          url TEXT NOT NULL DEFAULT '', content TEXT NOT NULL,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS tickets(
          ticket_id TEXT PRIMARY KEY, display_number TEXT UNIQUE NOT NULL,
          conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
          trigger_message_id TEXT REFERENCES messages(message_id), created_at TEXT NOT NULL,
          reason_code TEXT NOT NULL, summary TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','in_progress','resolved','closed')),
          contact TEXT NOT NULL DEFAULT '',
          staff_note TEXT NOT NULL DEFAULT '',
          updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS admin_sessions(
          token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
          created_at TEXT NOT NULL, expires_at TEXT NOT NULL, client_ip TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS client_users(
          user_id TEXT PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE NOT NULL,
          password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS client_sessions(
          token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES client_users(user_id),
          username TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
          client_ip TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS audit_logs(
          audit_id TEXT PRIMARY KEY, created_at TEXT NOT NULL,
          actor_type TEXT NOT NULL, actor_id TEXT NOT NULL,
          action TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL,
          detail_json TEXT NOT NULL DEFAULT '{}', client_ip TEXT NOT NULL DEFAULT '');
        CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status, created_at);
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
        ''')
        ccols={r['name'] for r in db.execute('PRAGMA table_info(conversations)')}
        if 'owner_id' not in ccols: db.execute("ALTER TABLE conversations ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''")
        if 'handoff_active' not in ccols: db.execute('ALTER TABLE conversations ADD COLUMN handoff_active INTEGER NOT NULL DEFAULT 0')
        db.execute('CREATE INDEX IF NOT EXISTS idx_conversations_owner ON conversations(owner_id, updated_at)')
        cols={r['name'] for r in db.execute('PRAGMA table_info(messages)')}
        if 'sources_json' not in cols: db.execute("ALTER TABLE messages ADD COLUMN sources_json TEXT NOT NULL DEFAULT '[]'")
        if 'clarification_question' not in cols: db.execute('ALTER TABLE messages ADD COLUMN clarification_question TEXT')
        if 'feedback' not in cols: db.execute("ALTER TABLE messages ADD COLUMN feedback TEXT NOT NULL DEFAULT ''")
        # Upgrade legacy messages table CHECK constraint to allow role='staff' without data loss.
        msg_ddl=(db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='messages'").fetchone() or [''])[0] or ''
        if "'staff'" not in msg_ddl:
            db.execute('PRAGMA foreign_keys=OFF')
            db.executescript('''
            DROP TABLE IF EXISTS messages_new;
            CREATE TABLE messages_new(
              message_id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
              created_at TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('user','assistant','staff')),
              content TEXT NOT NULL, route TEXT, kb_item_ids_json TEXT NOT NULL DEFAULT '[]',
              source_ids_json TEXT NOT NULL DEFAULT '[]', handoff_reason TEXT, sources_json TEXT NOT NULL DEFAULT '[]',
              clarification_question TEXT, feedback TEXT NOT NULL DEFAULT '');
            INSERT INTO messages_new(message_id,conversation_id,created_at,role,content,route,kb_item_ids_json,source_ids_json,handoff_reason,sources_json,clarification_question,feedback)
              SELECT message_id,conversation_id,created_at,role,content,route,
                     COALESCE(kb_item_ids_json,'[]'),COALESCE(source_ids_json,'[]'),handoff_reason,
                     COALESCE(sources_json,'[]'),clarification_question,COALESCE(feedback,'') FROM messages;
            DROP TABLE messages;
            ALTER TABLE messages_new RENAME TO messages;
            CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id, created_at);
            ''')
            db.execute('PRAGMA foreign_keys=ON')
        tcols={r['name'] for r in db.execute('PRAGMA table_info(tickets)')}
        if 'contact' not in tcols: db.execute("ALTER TABLE tickets ADD COLUMN contact TEXT NOT NULL DEFAULT ''")
        if 'staff_note' not in tcols: db.execute("ALTER TABLE tickets ADD COLUMN staff_note TEXT NOT NULL DEFAULT ''")

def get_or_create_secret_key():
    env_key=os.environ.get('OPC_SECRET_KEY','').strip()
    if env_key: return env_key
    if os.environ.get('OPC_PROD_MODE','').strip() in {'1','true','yes'}:
        raise RuntimeError('生产模式(OPC_PROD_MODE=1)必须设置环境变量 OPC_SECRET_KEY')
    # Keep signing key outside SQLite so a leaked DB file cannot forge session tokens.
    key_file=DB_PATH.with_name('.opc_secret')
    if key_file.exists():
        val=key_file.read_text(encoding='utf-8').strip()
        if val: return val
    generated=secrets.token_hex(32)
    try:
        fd=os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(generated)
        return generated
    except FileExistsError:
        return key_file.read_text(encoding='utf-8').strip() or generated

def ensure_conversation(conversation_id=None, owner_id=None):
    cid=conversation_id if conversation_id else str(uuid.uuid4())
    t=now()
    with connect() as db:
        row=db.execute('SELECT owner_id FROM conversations WHERE conversation_id=?',(cid,)).fetchone()
        if row is not None:
            if owner_id is not None and row['owner_id'] != owner_id:
                raise PermissionError('无权访问该会话，请开启新对话后重试。')
        else:
            db.execute('INSERT INTO conversations(conversation_id,owner_id,created_at,updated_at) VALUES(?,?,?,?)',(cid,owner_id or '',t,t))
    return cid

def get_conversation_owner(cid):
    with connect() as db:
        row=db.execute('SELECT owner_id FROM conversations WHERE conversation_id=?',(cid,)).fetchone()
    return row['owner_id'] if row is not None else None

def get_conversation_handoff(cid):
    with connect() as db:
        row=db.execute('SELECT handoff_active FROM conversations WHERE conversation_id=?',(cid,)).fetchone()
    return bool(row['handoff_active']) if row is not None else False

def set_conversation_handoff(cid, active):
    with connect() as db:
        cur=db.execute('UPDATE conversations SET handoff_active=?, updated_at=? WHERE conversation_id=?', (1 if active else 0, now(), cid))
        return cur.rowcount>0

def add_staff_message(cid, content, staff_name=''):
    text=(content or '').strip()
    if not text: raise ValueError('回复内容不能为空。')
    if len(text)>2000: raise ValueError('人工回复最多 2000 字。')
    mid=str(uuid.uuid4()); t=now()
    with connect() as db:
        if not db.execute('SELECT 1 FROM conversations WHERE conversation_id=?',(cid,)).fetchone():
            raise ValueError('会话不存在。')
        db.execute('''INSERT INTO messages(message_id,conversation_id,created_at,role,content,route,kb_item_ids_json,source_ids_json,handoff_reason,sources_json,clarification_question)
          VALUES(?,?,?,?,?,'staff_reply','[]','[]',NULL,'[]',NULL)''', (mid,cid,t,'staff',text))
        db.execute('UPDATE conversations SET handoff_active=1, updated_at=? WHERE conversation_id=?',(t,cid))
        db.execute("UPDATE tickets SET status='in_progress', updated_at=? WHERE conversation_id=? AND status='pending'",(t,cid))
    return {'message_id': mid, 'created_at': t, 'role': 'staff', 'content': text, 'staff_name': staff_name}

# ---- Dynamic KB docs (live editable from admin workbench, no restart needed) ----

def list_kb_docs():
    with connect() as db:
        rows=db.execute('SELECT doc_id,title,publisher,published_at,url,content,created_at,updated_at FROM kb_docs ORDER BY updated_at DESC, rowid DESC').fetchall()
    return [dict(r) for r in rows]

def add_kb_doc(title, content, publisher='', published_at='', url=''):
    title=(title or '').strip(); content=(content or '').strip()
    publisher=(publisher or '').strip(); published_at=(published_at or '').strip(); url=(url or '').strip()
    if not title or len(title)>120: raise ValueError('资料标题需为 1–120 字。')
    if not content or len(content)>20000: raise ValueError('资料正文需为 1–20000 字。')
    if url and not (url.startswith('http://') or url.startswith('https://')):
        raise ValueError('原文链接需以 http:// 或 https:// 开头。')
    did='DOC-' + uuid.uuid4().hex[:6].upper()
    t=now()
    with connect() as db:
        db.execute('INSERT INTO kb_docs(doc_id,title,publisher,published_at,url,content,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)',
          (did,title,publisher or '工作台录入',published_at or t[:10],url,content,t,t))
    return {'doc_id': did, 'title': title, 'publisher': publisher or '工作台录入', 'published_at': published_at or t[:10], 'url': url, 'content': content, 'created_at': t, 'updated_at': t}

def delete_kb_doc(doc_id):
    did=(doc_id or '').strip()
    if not did: raise ValueError('资料编号不能为空。')
    with connect() as db:
        cur=db.execute('DELETE FROM kb_docs WHERE doc_id=?',(did,))
        return cur.rowcount>0

def add_message(cid, role, content, result=None):
    mid=str(uuid.uuid4()); t=now(); result=result or {}
    with connect() as db:
        db.execute('INSERT INTO messages(message_id,conversation_id,created_at,role,content,route,kb_item_ids_json,source_ids_json,handoff_reason,sources_json,clarification_question) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
          (mid,cid,t,role,content,result.get('route'),json.dumps(result.get('kb_item_ids',[]),ensure_ascii=False),json.dumps(result.get('source_ids',[]),ensure_ascii=False),result.get('handoff_reason'),json.dumps(result.get('sources',[]),ensure_ascii=False),result.get('clarification_question')))
        db.execute('UPDATE conversations SET updated_at=? WHERE conversation_id=?',(t,cid))
    return mid

def update_message_content(message_id, content):
    with connect() as db: db.execute('UPDATE messages SET content=? WHERE message_id=?',(content,message_id))

def create_ticket(cid, trigger_message_id, reason, summary, contact=''):
    tid=str(uuid.uuid4()); t=now()
    prefix=f"T-{datetime.now().astimezone():%Y%m%d}-"
    contact=(contact or '').strip()
    with connect() as db:
        # Idempotent per triggering assistant message.
        row=db.execute('SELECT * FROM tickets WHERE trigger_message_id=?',(trigger_message_id,)).fetchone()
        if row: return dict(row)
        # Use MAX(display_number) for today's prefix instead of COUNT(*)+1 so deleting
        # an earlier conversation/ticket never causes UNIQUE constraint collisions.
        for _ in range(5):
            last=db.execute('SELECT MAX(display_number) FROM tickets WHERE display_number LIKE ?',(prefix+'%',)).fetchone()[0]
            try:
                seq=int(last.rsplit('-',1)[1])+1 if last else 1
            except (ValueError,IndexError):
                seq=1
            display=f"{prefix}{seq:04d}"
            try:
                db.execute('INSERT INTO tickets(ticket_id,display_number,conversation_id,trigger_message_id,created_at,reason_code,summary,status,contact,staff_note,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                  (tid,display,cid,trigger_message_id,t,reason or 'unsupported_or_conflict',summary,'pending',contact,'',t))
                return dict(db.execute('SELECT * FROM tickets WHERE ticket_id=?',(tid,)).fetchone())
            except sqlite3.IntegrityError:
                row=db.execute('SELECT * FROM tickets WHERE trigger_message_id=?',(trigger_message_id,)).fetchone()
                if row: return dict(row)
        raise RuntimeError('无法生成唯一工单编号，请稍后重试。')

def get_history(cid):
    with connect() as db:
        rows=db.execute('''SELECT m.message_id,m.created_at,m.role,m.content,m.route,
          m.kb_item_ids_json,m.source_ids_json,m.handoff_reason,m.sources_json,m.clarification_question,m.feedback,
          t.display_number AS ticket_display_number,t.status AS ticket_status,t.staff_note AS ticket_staff_note
          FROM messages m
          LEFT JOIN tickets t ON t.trigger_message_id=m.message_id
          WHERE m.conversation_id=? ORDER BY m.created_at, m.rowid''',(cid,)).fetchall()
    return [dict(r) for r in rows]

def set_message_feedback(message_id, feedback, owner_id=None):
    mid=(message_id or '').strip()
    if not mid: raise ValueError('消息编号不能为空')
    if feedback not in {'', 'up', 'down'}: raise ValueError('无效的反馈类型')
    with connect() as db:
        if owner_id is not None:
            row=db.execute('''SELECT c.owner_id FROM messages m JOIN conversations c ON c.conversation_id=m.conversation_id
              WHERE m.message_id=? AND m.role='assistant' ''',(mid,)).fetchone()
            if not row: return False
            if row['owner_id'] != owner_id:
                raise PermissionError('无权评价该消息。')
        cur=db.execute("UPDATE messages SET feedback=? WHERE message_id=? AND role='assistant'", (feedback, mid))
        return cur.rowcount>0

def feedback_stats():
    out={'up':0,'down':0}
    with connect() as db:
        for row in db.execute("SELECT feedback, COUNT(*) AS cnt FROM messages WHERE role='assistant' AND feedback IN ('up','down') GROUP BY feedback").fetchall():
            out[row['feedback']]=row['cnt']
    return out

def list_tickets_by_conversation(cid):
    with connect() as db:
        rows=db.execute('SELECT display_number,conversation_id,created_at,reason_code,summary,status,contact,staff_note,updated_at FROM tickets WHERE conversation_id=? ORDER BY created_at DESC, rowid DESC',(cid,)).fetchall()
    return [dict(r) for r in rows]

def delete_conversation(cid, owner_id=None):
    """Delete one local conversation and its linked local tickets atomically."""
    with connect() as db:
        row=db.execute('SELECT owner_id FROM conversations WHERE conversation_id=?',(cid,)).fetchone()
        if not row:
            return {"deleted":False,"deleted_tickets":0}
        if owner_id is not None and row['owner_id'] != owner_id:
            raise PermissionError('无权删除该历史对话。')
        ticket_count=db.execute('SELECT COUNT(*) FROM tickets WHERE conversation_id=?',(cid,)).fetchone()[0]
        db.execute('DELETE FROM tickets WHERE conversation_id=?',(cid,))
        db.execute('DELETE FROM messages WHERE conversation_id=?',(cid,))
        db.execute('DELETE FROM conversations WHERE conversation_id=?',(cid,))
        return {"deleted":True,"deleted_tickets":ticket_count}

def list_conversations(limit=5, offset=0, owner_id=None):
    where_owner = ' AND c.owner_id=?' if owner_id is not None else ''
    params = ([owner_id] if owner_id is not None else []) + [limit, offset]
    with connect() as db:
        rows=db.execute(f'''SELECT c.conversation_id,c.owner_id,c.created_at,c.updated_at,
          (SELECT content FROM messages m WHERE m.conversation_id=c.conversation_id AND m.role='user' ORDER BY m.created_at,m.rowid LIMIT 1) AS summary,
          (SELECT COUNT(*) FROM messages m WHERE m.conversation_id=c.conversation_id) AS message_count
          FROM conversations c WHERE EXISTS (SELECT 1 FROM messages m WHERE m.conversation_id=c.conversation_id){where_owner}
          ORDER BY c.updated_at DESC, c.rowid DESC LIMIT ? OFFSET ?''', params).fetchall()
    return [dict(r) for r in rows]

def count_conversations(owner_id=None):
    where_owner = ' AND c.owner_id=?' if owner_id is not None else ''
    params = [owner_id] if owner_id is not None else []
    with connect() as db:
        return db.execute(f"SELECT COUNT(*) FROM conversations c WHERE EXISTS (SELECT 1 FROM messages m WHERE m.conversation_id=c.conversation_id){where_owner}", params).fetchone()[0]

VALID_TICKET_STATUSES = {'pending','in_progress','resolved','closed'}

def _ticket_where(status=None, search=None, owner_id=None):
    clauses=[]; params=[]
    if owner_id is not None:
        clauses.append('c.owner_id=?'); params.append(owner_id)
    if status:
        if status not in VALID_TICKET_STATUSES: raise ValueError('无效工单状态')
        clauses.append('t.status=?'); params.append(status)
    if search:
        kw=f'%{search.strip()}%'
        clauses.append('(t.display_number LIKE ? OR t.summary LIKE ? OR t.staff_note LIKE ? OR t.contact LIKE ?)')
        params.extend([kw, kw, kw, kw])
    return (' WHERE ' + ' AND '.join(clauses) if clauses else ''), params

def list_tickets(limit=5, offset=0, status=None, search=None, owner_id=None):
    where, params = _ticket_where(status, search, owner_id)
    with connect() as db:
        rows=db.execute(f'''SELECT t.display_number,t.conversation_id,c.owner_id,t.created_at,t.reason_code,t.summary,t.status,t.contact,t.staff_note,t.updated_at
          FROM tickets t JOIN conversations c ON c.conversation_id=t.conversation_id{where}
          ORDER BY t.created_at DESC, t.rowid DESC LIMIT ? OFFSET ?''',(*params,limit,offset)).fetchall()
    return [dict(r) for r in rows]

def count_tickets(status=None, search=None, owner_id=None):
    where, params = _ticket_where(status, search, owner_id)
    with connect() as db:
        return db.execute(f'SELECT COUNT(*) FROM tickets t JOIN conversations c ON c.conversation_id=t.conversation_id{where}', params).fetchone()[0]

def get_ticket(display_number):
    dn=(display_number or '').strip()
    if not dn: return None
    with connect() as db:
        row=db.execute('SELECT display_number,conversation_id,created_at,reason_code,summary,status,contact,staff_note,updated_at FROM tickets WHERE display_number=?',(dn,)).fetchone()
    return dict(row) if row else None

def ticket_stats():
    counts={'total':0,'pending':0,'in_progress':0,'resolved':0,'closed':0}
    with connect() as db:
        for row in db.execute('SELECT status, COUNT(*) AS cnt FROM tickets GROUP BY status').fetchall():
            st=row['status']; cnt=row['cnt']
            if st in counts: counts[st]=cnt
            counts['total']+=cnt
    return counts

def update_ticket(display_number, status=None, staff_note=None):
    dn=(display_number or '').strip()
    if not dn: raise ValueError('工单号不能为空')
    sets=[]; params=[]
    if status is not None and status != '':
        if status not in VALID_TICKET_STATUSES: raise ValueError('无效工单状态')
        sets.append('status=?'); params.append(status)
    if staff_note is not None:
        if not isinstance(staff_note, str): raise ValueError('处理备注需为文字')
        note=staff_note.strip()
        if len(note)>500: raise ValueError('处理备注最多 500 字')
        sets.append('staff_note=?'); params.append(note)
    if not sets: raise ValueError('请提供要更新的状态或备注')
    sets.append('updated_at=?'); params.append(now()); params.append(dn)
    with connect() as db:
        cur=db.execute(f"UPDATE tickets SET {','.join(sets)} WHERE display_number=?", params)
        return cur.rowcount>0

# ---- Admin sessions ----

def create_admin_session(token_hash, username, ttl_hours=12, client_ip=''):
    created=datetime.now(timezone.utc).astimezone()
    expires=created+timedelta(hours=ttl_hours)
    with connect() as db:
        db.execute('DELETE FROM admin_sessions WHERE expires_at<=?',(created.isoformat(timespec='seconds'),))
        db.execute('INSERT INTO admin_sessions(token_hash,username,created_at,expires_at,client_ip) VALUES(?,?,?,?,?)',
          (token_hash,username,created.isoformat(timespec='seconds'),expires.isoformat(timespec='seconds'),client_ip or ''))

def get_admin_session(token_hash):
    if not token_hash: return None
    with connect() as db:
        row=db.execute('SELECT token_hash,username,created_at,expires_at,client_ip FROM admin_sessions WHERE token_hash=?',(token_hash,)).fetchone()
        if not row: return None
        try:
            exp=datetime.fromisoformat(row['expires_at'])
            if exp <= datetime.now(timezone.utc).astimezone():
                db.execute('DELETE FROM admin_sessions WHERE token_hash=?',(token_hash,))
                return None
        except ValueError:
            return None
        return dict(row)

def delete_admin_session(token_hash):
    if not token_hash: return
    with connect() as db:
        db.execute('DELETE FROM admin_sessions WHERE token_hash=?',(token_hash,))

# ---- Client users & sessions ----

def create_client_user(username, password_hash):
    uid=str(uuid.uuid4()); t=now()
    with connect() as db:
        try:
            db.execute('INSERT INTO client_users(user_id,username,password_hash,created_at) VALUES(?,?,?,?)',
              (uid,username,password_hash,t))
        except sqlite3.IntegrityError:
            raise ValueError('该用户名已被注册，请换一个或直接登录。')
    return {'user_id': uid, 'username': username, 'created_at': t}

def get_client_user(username):
    with connect() as db:
        row=db.execute('SELECT user_id,username,password_hash,created_at FROM client_users WHERE username=?',(username,)).fetchone()
    return dict(row) if row else None

def create_client_session(token_hash, user_id, username, ttl_days=7, client_ip=''):
    created=datetime.now(timezone.utc).astimezone()
    expires=created+timedelta(days=ttl_days)
    with connect() as db:
        db.execute('DELETE FROM client_sessions WHERE expires_at<=?',(created.isoformat(timespec='seconds'),))
        db.execute('INSERT INTO client_sessions(token_hash,user_id,username,created_at,expires_at,client_ip) VALUES(?,?,?,?,?,?)',
          (token_hash,user_id,username,created.isoformat(timespec='seconds'),expires.isoformat(timespec='seconds'),client_ip or ''))

def get_client_session(token_hash):
    if not token_hash: return None
    with connect() as db:
        row=db.execute('SELECT token_hash,user_id,username,created_at,expires_at,client_ip FROM client_sessions WHERE token_hash=?',(token_hash,)).fetchone()
        if not row: return None
        try:
            exp=datetime.fromisoformat(row['expires_at'])
            if exp <= datetime.now(timezone.utc).astimezone():
                db.execute('DELETE FROM client_sessions WHERE token_hash=?',(token_hash,))
                return None
        except ValueError:
            return None
        return dict(row)

def delete_client_session(token_hash):
    if not token_hash: return
    with connect() as db:
        db.execute('DELETE FROM client_sessions WHERE token_hash=?',(token_hash,))

# ---- Audit logs ----

def add_audit_log(actor_type, actor_id, action, target_type, target_id, detail=None, client_ip=''):
    aid=str(uuid.uuid4()); t=now()
    detail_str=json.dumps(detail or {}, ensure_ascii=False)
    with connect() as db:
        db.execute('''INSERT INTO audit_logs(audit_id,created_at,actor_type,actor_id,action,target_type,target_id,detail_json,client_ip)
          VALUES(?,?,?,?,?,?,?,?,?)''',(aid,t,actor_type,actor_id,action,target_type,str(target_id or ''),detail_str,client_ip or ''))
    return aid

def list_audit_logs(limit=20, offset=0, action=None):
    where=' WHERE action=?' if action else ''
    params=([action] if action else []) + [limit, offset]
    with connect() as db:
        rows=db.execute(f'''SELECT audit_id,created_at,actor_type,actor_id,action,target_type,target_id,detail_json,client_ip
          FROM audit_logs{where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?''', params).fetchall()
    return [dict(r) for r in rows]

def count_audit_logs(action=None):
    where=' WHERE action=?' if action else ''
    params=[action] if action else []
    with connect() as db:
        return db.execute(f'SELECT COUNT(*) FROM audit_logs{where}', params).fetchone()[0]

def purge_old_data(days=180):
    """Delete resolved/closed tickets and inactive conversations older than `days`."""
    if days < 1: raise ValueError('保留天数须至少为 1 天')
    cutoff=(datetime.now(timezone.utc).astimezone()-timedelta(days=days)).isoformat(timespec='seconds')
    with connect() as db:
        tk_cur=db.execute("DELETE FROM tickets WHERE status IN ('resolved','closed') AND updated_at < ?", (cutoff,))
        old_cids=[r[0] for r in db.execute(
            "SELECT c.conversation_id FROM conversations c WHERE c.updated_at < ? "
            "AND NOT EXISTS (SELECT 1 FROM tickets t WHERE t.conversation_id=c.conversation_id)",
            (cutoff,),
        ).fetchall()]
        for cid in old_cids:
            db.execute('DELETE FROM messages WHERE conversation_id=?', (cid,))
            db.execute('DELETE FROM conversations WHERE conversation_id=?', (cid,))
        db.execute('DELETE FROM admin_sessions WHERE expires_at < ?', (cutoff,))
        db.execute('DELETE FROM client_sessions WHERE expires_at < ?', (cutoff,))
        return {'purged_tickets': tk_cur.rowcount, 'purged_conversations': len(old_cids), 'cutoff': cutoff}

init_db()

if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser(description='OPC SQLite 数据维护工具')
    p.add_argument('--purge-days', type=int, default=180, help='清理早于 N 天的已结工单与历史会话（默认 180）')
    args = p.parse_args()
    print(json.dumps(purge_old_data(args.purge_days), ensure_ascii=False))
