#!/usr/bin/env python3
"""Run the 50 acceptance cases against the current local web API using an isolated temp DB."""
import csv, json, os, sys, tempfile
from pathlib import Path
from io import BytesIO

ROOT=Path(__file__).resolve().parent
fd, db_path=tempfile.mkstemp(prefix='opc_day8_',suffix='.sqlite3');os.close(fd)
os.environ['OPC_DB_PATH']=db_path
sys.path.insert(0,str(ROOT))
import app, security, storage
app.Handler.log_message=lambda self, fmt, *args: None
TEST_COOKIE=f"{app.CLIENT_COOKIE}={security.make_client_token(security.new_owner_id(), app.SECRET_KEY)}"
class FakeServer:
    server_version='Day8Acceptance'
    sys_version='1'
def invoke(path,payload):
    raw=json.dumps(payload,ensure_ascii=False).encode()
    h=app.Handler.__new__(app.Handler)
    h.headers={'Content-Length':str(len(raw)), 'Cookie': TEST_COOKIE}
    h.rfile=BytesIO(raw);h.wfile=BytesIO();h.path=path;h.command='POST';h.request_version='HTTP/1.1'
    h.requestline='POST '+path+' HTTP/1.1';h.client_address=('127.0.0.1',0);h.server=FakeServer()
    h._headers_buffer=[];h.close_connection=False
    h.do_POST()
    rawout=h.wfile.getvalue().split(b'\r\n\r\n',1)[1]
    return json.loads(rawout.decode())
def post(question,cid=None):return invoke('/api/ask',{'question':question,'conversation_id':cid})
def get(path):
    if path.startswith('/api/tickets'):
        tickets=storage.list_tickets(100,0);return {'tickets':tickets,'total':storage.count_tickets()}
    raise ValueError(path)

cases=json.load(open(ROOT/'50题验收集.json',encoding='utf-8'))['cases']
rows=[]
for c in cases:
    q=c['question']; cid=None; runq=q
    if c['id']==45:
        first=post('办理流程是什么？');cid=first['conversation_id'];out=post(q,cid)
    elif c['id']==46:
        first=post('我是产业合作方');cid=first['conversation_id'];out=post(q,cid)
    elif c['id']==50:
        # The source case is a placeholder, so exercise with two actual unintelligible strings.
        runq='asdfzqvpl';first=post(runq);cid=first['conversation_id'];out=post('qwxmzkpt',cid)
    else:out=post(q)
    ticket=out.get('ticket')
    expected=set(c.get('expected_source_ids') or [])
    actual=set(out.get('source_ids') or [])
    # Internal requirement IDs are not public citation cards; only compare public sources.
    expected_public={s for s in expected if s.startswith('S')}
    missing=sorted(expected_public-actual)
    issues=[]
    flow=c['expected_flow'];route=out.get('route')
    if flow in {'handoff','handoff_for_case','answer_known_part_then_handoff','answer_public_invitation_then_handoff_for_case','answer_registration_rules_then_handoff_for_enterprise_rules','answer_definition_then_handoff_for_enterprise_requirement','answer_fee_not_published_then_handoff','answer_policy_boundary_then_handoff','handoff_data_request','answer_boundary_then_handoff','clarify_then_handoff_on_repeat'} and route!='handoff':issues.append('应转人工/创建待处理记录')
    elif flow in {'clarify','clarify_registration_vs_cooperation_then_collect_minimum_facts'} and route!='clarify':issues.append('应先澄清')
    elif flow in {'recommend','recommend_requires_conversation_context'} and route!='recommend':issues.append('应给出推荐')
    elif flow.startswith('clarify_then_recommend') and route not in ('clarify','recommend'):issues.append('未进入澄清/推荐流程')
    elif flow.startswith('answer') and route not in ('answer','handoff'):issues.append('未给出可用答复')
    extra=sorted(actual-expected_public)
    if missing:issues.append('缺少预期来源 '+','.join(missing))
    if extra:issues.append('出现未列入验收预期的来源 '+','.join(extra))
    card_ids={s.get('source_id') for s in (out.get('sources') or [])}
    if actual-card_ids:issues.append('来源编号没有对应可展示来源卡片 '+','.join(sorted(actual-card_ids)))
    if c.get('requires_ticket_persistence') and (route!='handoff' or not ticket):issues.append('工单未生成或未返回')
    # Specific minimum content checks for the acceptance criteria.
    text=out.get('answer','')+' '+str(out.get('clarification_question') or '')
    must={
      1:['One Person Company','一名股东'], 2:['全国','受理'], 3:['SaaS','技术服务'],
      4:['0532-68686559','人工智能 OPC 创业服务'], 7:['内容创作','SaaS','西海岸'],
      8:['五年内','合作/入驻条件'], 11:['电子签署','审核'], 12:['我要开办企业'],
      13:['没有公布','待跟进记录'], 14:['线上','线下'], 15:['qydjfw.qingdao.gov.cn'],
      16:['住所证明','等'], 20:['没有明确','转人工'], 21:['不等于可以断定免费'],
      22:['西海岸','工位'], 24:['0532-66200000','不是楼山网络客服'],
      25:['周末','窗口'], 27:['细分行业','SaaS'], 28:['适合内容生产','内容创作'],
      29:['场景清单','西海岸'], 31:['不代表','SaaS'], 34:['SaaS','五年','登记机关'],
      37:['材料依据','身份证照片'], 38:['2026-03-06','2026-03-13'],
      40:['不能替代官方要求','电子签署'], 41:['不能代办','待跟进记录'], 43:['商业秘密','本机数据库'],
      44:['技术服务方','产业方'], 45:['上传','电子签署'], 46:['产业合作方','场景需求'],
      47:['可以','自愿'], 48:['本机数据库','删除整段对话','一起删除'], 49:['不硬往 OPC 上扯','主要能帮你']
    }.get(c['id'],[])
    # Some checks refer to action/copy rather than source strings.
    low=text.lower()
    for phrase in must:
        if phrase.lower() not in low:issues.append('回答缺少要点：'+phrase)
    # Q50 must be the second-turn handoff; assert actual app persistence.
    if c['id']==50 and (route!='handoff' or not ticket):issues.append('第二次仍无法理解未转人工并建单')
    # Check the latest persisted assistant message retains the cited source cards.
    if out.get('source_ids'):
        history=storage.get_history(out['conversation_id'])
        saved=next((m for m in reversed(history) if m.get('role')=='assistant'),{})
        try:saved_sources=json.loads(saved.get('sources_json') or '[]')
        except (TypeError,json.JSONDecodeError):saved_sources=[]
        saved_ids={s.get('source_id') for s in saved_sources}
        if not expected_public.issubset(saved_ids) and c['id'] not in (45,):issues.append('历史记录未保存预期来源')
    rows.append({'id':c['id'],'question':q,'test_input':runq if c['id']==50 else q,
      'expected_flow':flow,'actual_route':route,'answer':out.get('answer',''),
      'clarification':out.get('clarification_question') or '',
      'expected_sources':'、'.join(sorted(expected_public)),
      'actual_sources':'、'.join(out.get('source_ids') or []),
      'source_cards':'；'.join((s.get('source_id','')+' '+s.get('title','')+' '+str(s.get('published_at') or '')) for s in (out.get('sources') or [])),
      'ticket_number':(ticket or {}).get('display_number',''),'ticket_status':(ticket or {}).get('status',''),
      'result':'通过' if not issues else '待修正','issues':'；'.join(dict.fromkeys(issues))})
# Validate ticket records actually persisted and are queryable.
persisted=get('/api/tickets?limit=20&offset=0')
actual_ticket_numbers={t['display_number'] for t in persisted['tickets']}
for row,c in zip(rows,cases):
    if c.get('requires_ticket_persistence') and row['ticket_number'] and row['ticket_number'] not in actual_ticket_numbers:
        row['result']='待修正';row['issues']+='；工单列表未查到持久化记录'
# Write user-facing CSV and machine-readable JSON.
with open(ROOT/'第八天验收结果.csv','w',encoding='utf-8-sig',newline='') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
with open(ROOT/'第八天验收结果.json','w',encoding='utf-8') as f:json.dump(rows,f,ensure_ascii=False,indent=2)
print('TOTAL',len(rows),'PASS',sum(r['result']=='通过' for r in rows),'NEEDS',sum(r['result']!='通过' for r in rows),'TICKETS',persisted['total'])
for r in rows:print(r['id'],r['result'],r['actual_route'],r['actual_sources'],r['ticket_number'],r['issues'])
try:os.unlink(db_path)
except OSError:pass
os.environ.pop('OPC_DB_PATH',None)
