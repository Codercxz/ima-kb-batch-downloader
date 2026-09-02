import json, os
from mitmproxy import http
HERE=os.path.dirname(__file__)
AUTH_DIR=os.path.join(os.environ.get('LOCALAPPDATA',os.path.expanduser('~')),'IMAKnowledgeDownloader')
os.makedirs(AUTH_DIR,exist_ok=True)
OUT=os.path.join(AUTH_DIR,'ima_auth.json')
def request(flow:http.HTTPFlow):
    host=(flow.request.pretty_host or '').casefold()
    if host!='ima.qq.com' and not host.endswith('.ima.qq.com'):return
    h=flow.request.headers
    if h.get('x-ima-cookie') and h.get('x-ima-bkn'):
        keep={'Accept':'application/json','Content-Type':'application/json','from_browser_ima':'1','x-ima-cookie':h['x-ima-cookie'],'x-ima-bkn':h['x-ima-bkn']}
        flow.metadata['ima_auth_candidate']=keep
def response(flow:http.HTTPFlow):
    keep=flow.metadata.get('ima_auth_candidate')
    if not keep or not flow.response:return
    try:data=json.loads(flow.response.get_text(strict=False) or '{}')
    except Exception:return
    if data.get('code')!=0:return
    temp=OUT+'.tmp'
    with open(temp,'w',encoding='utf-8') as f:
        json.dump(keep,f,ensure_ascii=False,indent=2)
        f.flush();os.fsync(f.fileno())
    os.replace(temp,OUT)
