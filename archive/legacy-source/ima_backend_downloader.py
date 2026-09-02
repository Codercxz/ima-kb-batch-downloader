import hashlib, json, os, queue, re, subprocess, sys, threading, time
from pathlib import Path
from urllib.parse import urlparse
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import requests
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED

BASE = "https://ima.qq.com/cgi-bin/"
HERE = Path(sys.executable).resolve().parent if getattr(sys, 'frozen', False) else Path(__file__).resolve().parent
AUTH_DIR = Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'IMAKnowledgeDownloader'
AUTH_DIR.mkdir(parents=True, exist_ok=True)
AUTH_FILE = AUTH_DIR / 'ima_auth.json'
LEGACY_AUTH_FILE = HERE / 'ima_auth.json'
IMA_EXE = Path(os.environ.get("LOCALAPPDATA", "")) / "ima.copilot/Application/ima.copilot.exe"

def safe_name(s):
    s = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', str(s or '未命名')).strip('. ')
    return s[:180] or '未命名'

class ImaApi:
    def __init__(self, headers):
        self.headers = dict(headers); self.s = requests.Session(); self.s.headers.update(headers)
    def post(self, path, body, session=None):
        client = session or self.s
        r = client.post(BASE + path, json=body, timeout=30); r.raise_for_status(); r.encoding = 'utf-8'
        data = r.json()
        if data.get('code', 0) != 0: raise RuntimeError(data.get('msg') or f"IMA错误 {data.get('code')}")
        return data
    def bases(self):
        body={"params":[{"type":1001,"cursor":"","limit":50},{"type":1002,"cursor":"","limit":50},{"type":1004,"cursor":"","limit":50},{"type":1005,"cursor":"","limit":50}]}
        data=self.post('knowledge_tab_reader/get_knowledge_base_list',body)
        out=[]
        for result in data.get('results',[]): out += result.get('knowledge_base_list',[])
        return out
    def children(self,kb,folder):
        client = requests.Session(); client.headers.update(self.headers)
        cursor=''
        while True:
            body={"sort_type":0,"need_default_cover":True,"knowledge_base_id":kb,"folder_id":folder,"cursor":cursor,"limit":50,"version":"","ext_info":{}}
            d=self.post('knowledge_tab_reader/get_knowledge_list',body,client)
            for x in d.get('knowledge_list', d.get('list', [])): yield x
            cursor=d.get('next_cursor','')
            if d.get('is_end') is True or not cursor: break
    def media_url(self,kb,item):
        d=self.post('file_manager/get_media',{"knowledge_base_id":kb,"media_id":item['media_id'],"scene":1})
        return d.get('jump_url') or (d.get('jump_url_info') or {}).get('url') or d.get('url')

class App(tk.Tk):
    def __init__(self):
        super().__init__(); self.title('IMA知识库后台批量下载器 v3.3.0'); self.geometry('1080x740')
        self.api=None; self.nodes={}; self.pause=threading.Event(); self.cancel=threading.Event(); self.events=queue.Queue()
        self.dest=tk.StringVar(value=str(Path.home()/'Downloads'/'IMA批量下载'))
        bar=ttk.Frame(self,padding=8); bar.pack(fill='x')
        for text,cmd in [('连接已登录 IMA',self.connect),('扫描所选知识库',self.scan),('全选',lambda:self.mark_all(True)),('清空',lambda:self.mark_all(False)),('下载所选',self.download),('暂停/继续',self.toggle_pause),('取消',self.do_cancel)]: ttk.Button(bar,text=text,command=cmd).pack(side='left',padx=3)
        options=ttk.Frame(self,padding=(8,0,8,6)); options.pack(fill='x')
        ttk.Label(options,text='保存目录：').pack(side='left'); ttk.Entry(options,textvariable=self.dest).pack(side='left',fill='x',expand=True,padx=(0,5)); ttk.Button(options,text='选择目录',command=self.pick).pack(side='left')
        ttk.Label(options,text='并发下载：').pack(side='left',padx=(12,4)); self.concurrency=tk.StringVar(value='4')
        ttk.Combobox(options,textvariable=self.concurrency,values=('1','2','3','4','6','8'),state='readonly',width=4).pack(side='left'); ttk.Label(options,text='线程').pack(side='left',padx=(3,0))
        pane=ttk.Panedwindow(self,orient='horizontal'); pane.pack(fill='both',expand=True,padx=8,pady=4)
        left=ttk.Frame(pane); right=ttk.Frame(pane); pane.add(left,weight=1); pane.add(right,weight=3)
        self.kbs=tk.Listbox(left,exportselection=False); self.kbs.pack(fill='both',expand=True)
        self.tree=ttk.Treeview(right,columns=('kind','size','state'),show='tree headings'); self.tree.heading('#0',text='目录/文件'); self.tree.heading('kind',text='类型'); self.tree.heading('size',text='大小'); self.tree.heading('state',text='状态'); self.tree.column('#0',width=520); self.tree.pack(fill='both',expand=True)
        self.tree.bind('<Button-1>',self.click_tree)
        self.tree.bind('<<TreeviewOpen>>',self.open_folder)
        progress_box=ttk.Frame(self,padding=(8,4)); progress_box.pack(fill='x')
        self.progress_value=tk.DoubleVar(value=0); self.progress_text=tk.StringVar(value='尚未开始下载')
        ttk.Progressbar(progress_box,variable=self.progress_value,maximum=100).pack(side='left',fill='x',expand=True)
        ttk.Label(progress_box,textvariable=self.progress_text,width=46,anchor='w').pack(side='left',padx=(8,0))
        self.status=tk.StringVar(value='请先连接 IMA'); ttk.Label(self,textvariable=self.status,padding=6).pack(fill='x')
        self.after(100,self.pump)
    def work(self,fn): threading.Thread(target=lambda: self.guard(fn),daemon=True).start()
    def guard(self,fn):
        try: fn()
        except Exception as e: self.events.put(('error',str(e)))
    def pick(self):
        p=filedialog.askdirectory(); self.dest.set(p or self.dest.get())
    def connect(self): self.work(self._connect)
    def _connect(self):
        if not AUTH_FILE.exists() and LEGACY_AUTH_FILE.exists():
            AUTH_FILE.write_bytes(LEGACY_AUTH_FILE.read_bytes())
        if not AUTH_FILE.exists(): self._capture_local_auth()
        h=json.loads(AUTH_FILE.read_text('utf-8')); self.api=ImaApi(h)
        try:bases=self.api.bases()
        except Exception:
            AUTH_FILE.unlink(missing_ok=True); self._capture_local_auth()
            h=json.loads(AUTH_FILE.read_text('utf-8')); self.api=ImaApi(h); bases=self.api.bases()
        self.bases_data=bases
        self.events.put(('bases',bases))
    def _capture_local_auth(self):
        mitm=HERE/'runtime'/'Scripts'/'mitmdump.exe'; addon=HERE/'auth_capture.py'; conf=HERE/'proxyconf-local'
        if not mitm.exists() or not addon.exists(): raise RuntimeError('连接组件不完整，请完整解压 ZIP 后再运行，不能直接在压缩包内启动。')
        if not IMA_EXE.exists(): raise RuntimeError(f'未找到 IMA 客户端：{IMA_EXE}')
        self.events.put(('status','正在自动获取本机 IMA 登录状态…'))
        flags=getattr(subprocess,'CREATE_NO_WINDOW',0)
        def launch_ima_background(extra_args=()):
            startup=None
            if os.name=='nt':
                startup=subprocess.STARTUPINFO(); startup.dwFlags|=subprocess.STARTF_USESHOWWINDOW; startup.wShowWindow=7
            return subprocess.Popen([str(IMA_EXE),'--start-minimized',*extra_args],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,startupinfo=startup)
        subprocess.run(['taskkill','/F','/IM','mitmdump.exe'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=flags)
        proxy=subprocess.Popen([str(mitm),'--listen-host','127.0.0.1','--listen-port','8899','--set',f'confdir={conf}','-s',str(addon)],cwd=str(HERE),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=flags)
        try:
            time.sleep(1.5)
            subprocess.run(['taskkill','/F','/IM','ima.copilot.exe'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=flags)
            launch_ima_background(('--proxy-server=http://127.0.0.1:8899','--ignore-certificate-errors','--disable-quic'))
            for sec in range(35):
                if AUTH_FILE.exists() and AUTH_FILE.stat().st_size>100: break
                self.events.put(('status',f'正在等待 IMA 登录状态… {sec+1}/35 秒'))
                time.sleep(1)
            if not AUTH_FILE.exists(): raise RuntimeError('未能自动获取 IMA 登录状态。请确认 IMA 客户端已经登录，然后重试。')
        finally:
            try:proxy.terminate();proxy.wait(timeout=5)
            except Exception:
                try:proxy.kill()
                except Exception:pass
            subprocess.run(['taskkill','/F','/IM','ima.copilot.exe'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=flags)
            launch_ima_background()
    def scan(self):
        if not self.api: return messagebox.showinfo('提示','请先连接 IMA')
        sel=self.kbs.curselection()
        if not sel:return messagebox.showinfo('提示','请选择一个知识库')
        self.tree.delete(*self.tree.get_children()); self.nodes={}; self.dirs={'': ''}; self.file_rows={}; self.all_selected=False
        self.work(lambda:self._scan(self.bases_data[sel[0]]))
    def _scan(self,b):
        self.cancel.clear(); kb=str(b.get('knowledge_base_id') or b.get('base_id') or b.get('id')); found=[]; pending={}
        def fetch(job):
            fid,path=job
            return job,list(self.api.children(kb,fid))
        with ThreadPoolExecutor(max_workers=5,thread_name_prefix='ima-full-scan') as pool:
            root=(kb,''); pending[pool.submit(fetch,root)]=root
            while pending and not self.cancel.is_set():
                done,_=wait(tuple(pending),return_when=FIRST_COMPLETED)
                for fut in done:
                    pending.pop(fut,None); (fid,path),items=fut.result(); batch=self.records(items,path,kb); found.extend(batch)
                    for kind,parent,title,item,_ in batch:
                        if kind=='folder':
                            fi=item.get('folder_info') or {}; child_id=fi.get('folder_id') or item.get('media_id'); child_path=parent.rstrip('/')+'/'+safe_name(title); child=(child_id,child_path)
                            pending[pool.submit(fetch,child)]=child
                    self.events.put(('scan_batch',batch))
                    self.events.put(('status',f'完整扫描：已发现 {len(found)} 项，待扫描文件夹 {len(pending)}'))
        self.events.put(('scan',found))
    def records(self,items,path,kb):
        out=[]
        for x in items:
            fi=x.get('folder_info') or {}; title=x.get('title') or fi.get('name') or fi.get('folder_name') or x.get('name'); fid=fi.get('folder_id')
            out.append(('folder' if fid or str(x.get('media_id','')).startswith('folder_') else 'file',path,title,x,kb))
        return out
    def open_folder(self,event=None):
        row=self.tree.focus(); n=self.nodes.get(row)
        if not n or n['kind']!='folder' or n.get('loaded'): return
        n['loaded']=True; self.work(lambda:self._load_folder(row,n))
    def _load_folder(self,row,n):
        self.events.put(('status',f'正在读取：{n["title"]}'))
        items=list(self.api.children(n['kb'],n['folder_id']))
        self.events.put(('folder_batch',(row,self.records(items,n['path'],n['kb']))))
    def click_tree(self,e):
        row=self.tree.identify_row(e.y)
        element=self.tree.identify('element',e.x,e.y)
        if row and self.tree.identify('region',e.x,e.y)=='tree' and 'indicator' not in element:
            n=self.nodes.get(row)
            if not n:return
            n['checked']=not n.get('checked',False); self.paint(row)
            if n['kind']=='folder':
                if n['checked']:
                    self.set_checked_prefix(n['path'],True)
                    self.status.set(f'正在选择整个文件夹：{n["title"]}')
                    if not n.get('loaded'):self.work(lambda:self._select_whole_folder(row,n))
                    else:self.sync_ancestors(n['path'])
                else:
                    self.all_selected=False; self.set_checked_prefix(n['path'],False); self.sync_ancestors(n['path'])
            else:
                if not n['checked']:self.all_selected=False
                self.sync_ancestors(n['path'])
    def paint(self,row):
        n=self.nodes[row]; self.tree.item(row,text=('☑ ' if n.get('checked') else '☐ ')+n['title'])
    def mark_all(self,v):
        self.all_selected=v
        for row,n in self.nodes.items():
            n['checked']=v; self.paint(row)
    def set_checked_prefix(self,prefix,value):
        prefix=prefix.rstrip('/')
        for row,n in self.nodes.items():
            path=n['path'].rstrip('/')
            if path==prefix or path.startswith(prefix+'/'):
                n['checked']=value; self.paint(row)
    def sync_ancestors(self,changed_path):
        changed_path=changed_path.rstrip('/')
        folders=[(row,n) for row,n in self.nodes.items() if n['kind']=='folder' and (changed_path==n['path'].rstrip('/') or changed_path.startswith(n['path'].rstrip('/')+'/'))]
        folders.sort(key=lambda x:x[1]['path'].count('/'),reverse=True)
        files=[n for n in self.nodes.values() if n['kind']=='file']
        for row,n in folders:
            prefix=n['path'].rstrip('/'); descendants=[f for f in files if f['path'].rstrip('/')==prefix or f['path'].rstrip('/').startswith(prefix+'/')]
            n['checked']=bool(descendants) and all(f.get('checked') for f in descendants); self.paint(row)
    def inherited_checked(self,path):
        if getattr(self,'all_selected',False):return True
        path=path.rstrip('/')
        return any(n['kind']=='folder' and n.get('checked') and (path==n['path'].rstrip('/') or path.startswith(n['path'].rstrip('/')+'/')) for n in self.nodes.values())
    def _select_whole_folder(self,row,n):
        kb=n['kb']; found=[]; pending={}
        def fetch(job):
            fid,path=job
            return job,list(self.api.children(kb,fid))
        with ThreadPoolExecutor(max_workers=5,thread_name_prefix='ima-folder-select') as pool:
            job=(n['folder_id'],n['path']); pending[pool.submit(fetch,job)]=job
            while pending and n.get('checked') and not self.cancel.is_set():
                done,_=wait(tuple(pending),return_when=FIRST_COMPLETED)
                for fut in done:
                    pending.pop(fut,None); (fid,path),items=fut.result(); batch=self.records(items,path,kb); found.extend(batch)
                    for kind,parent,title,item,_ in batch:
                        if kind=='folder':
                            fi=item.get('folder_info') or {}; child_id=fi.get('folder_id') or item.get('media_id'); child_path=parent.rstrip('/')+'/'+safe_name(title); child=(child_id,child_path)
                            pending[pool.submit(fetch,child)]=child
                    self.events.put(('scan_batch',batch)); self.events.put(('status',f'正在选择整个文件夹：已发现 {sum(x[0]=="file" for x in found)} 个文件'))
        self.events.put(('select_mark',(n['path'],n.get('checked',False))))
    def toggle_pause(self):
        if self.pause.is_set(): self.pause.clear(); self.status.set('继续下载')
        else:self.pause.set(); self.status.set('已暂停')
    def do_cancel(self): self.cancel.set(); self.pause.clear(); self.status.set('正在取消…')
    def download(self):
        jobs=[n for n in self.nodes.values() if n['kind']=='file' and n.get('checked')]
        if jobs:
            self.progress_value.set(0); self.progress_text.set(f'准备下载 0/{len(jobs)}')
            workers=int(self.concurrency.get()); self.work(lambda:self._download(jobs,workers))
    def _download(self,jobs,workers=4):
        self.cancel.clear(); base=Path(self.dest.get()); base.mkdir(parents=True,exist_ok=True); lock=threading.Lock()
        manifest_path=AUTH_DIR/'download_checksums.json'; manifest_lock=threading.Lock()
        try:manifest=json.loads(manifest_path.read_text('utf-8')) if manifest_path.exists() else {}
        except Exception:manifest={}
        totals={i:int(n['item'].get('file_size') or 0) for i,n in enumerate(jobs)}; received={i:0 for i in range(len(jobs))}; state={'active':0,'completed':0,'failed':0}
        def emit(index,name,force=False):
            known_total=sum(totals.values()); known_received=sum(min(received[i],totals[i]) if totals[i] else received[i] for i in received)
            overall=(known_received/known_total*100) if known_total else ((state['completed']+state['failed'])/len(jobs)*100)
            self.events.put(('progress_multi',(overall,state['completed'],state['failed'],len(jobs),state['active'],name,received[index],totals[index])))
        def one(index,n):
            if self.cancel.is_set():return False
            with lock:state['active']+=1;emit(index,n['title'])
            client=ImaApi(self.api.headers); last_emit=0; expected=totals[index]
            relative_folder=Path(*[safe_name(part) for part in n['path'].strip('/').split('/') if part]); target=base/relative_folder/safe_name(n['title']); target.parent.mkdir(parents=True,exist_ok=True); temp_target=target.with_name(target.name+'.part')
            is_pdf=target.suffix.lower()=='.pdf' or (n['item'].get('media_type_info') or {}).get('name')=='PDF'
            target_key=str(target.resolve()).replace('\\','/')
            def verify(path,known_md5=''):
                if not path.exists():raise RuntimeError('文件不存在')
                if expected and path.stat().st_size!=expected:raise RuntimeError(f'文件大小不符：{path.stat().st_size}/{expected}')
                if is_pdf:
                    with open(path,'rb') as f:header=f.read(5)
                    if header!=b'%PDF-':raise RuntimeError('PDF 文件头校验失败')
                digest=hashlib.md5()
                with open(path,'rb') as f:
                    for block in iter(lambda:f.read(4*1024*1024),b''):digest.update(block)
                actual=digest.hexdigest().lower()
                if known_md5 and actual!=known_md5.lower():raise RuntimeError('MD5 校验失败')
                return actual
            def save_checksum(digest):
                with manifest_lock:
                    manifest[target_key]={'md5':digest,'size':target.stat().st_size,'updated':int(time.time())}
                    temp_manifest=manifest_path.with_suffix('.json.tmp');temp_manifest.write_text(json.dumps(manifest,ensure_ascii=False,indent=2),'utf-8');os.replace(temp_manifest,manifest_path)
            success=False;final_error=None
            try:
                try:
                    known=(manifest.get(target_key) or {}).get('md5','')
                    if target.exists():
                        digest=verify(target,known);received[index]=expected or target.stat().st_size;save_checksum(digest);self.events.put(('row',(n['row'],'已存在，校验通过')));success=True
                except Exception:pass
                for attempt,delay in enumerate((0,1,3,8)):
                    if success:break
                    if delay:
                        self.events.put(('row',(n['row'],f'重试 {attempt}/3，等待 {delay} 秒')))
                        for _ in range(delay*5):
                            if self.cancel.is_set():raise InterruptedError('已取消')
                            time.sleep(.2)
                    while self.pause.is_set() and not self.cancel.is_set():time.sleep(.2)
                    if self.cancel.is_set():raise InterruptedError('已取消')
                    try:
                        offset=temp_target.stat().st_size if temp_target.exists() else 0
                        if expected and offset>expected:temp_target.unlink(missing_ok=True);offset=0
                        received[index]=offset;self.events.put(('row',(n['row'],f'续传 {offset/1048576:.1f} MB' if offset else '下载中')))
                        url=client.media_url(n['kb'],n['item'])
                        if not url:raise RuntimeError('无法获取下载链接')
                        headers={'Range':f'bytes={offset}-'} if offset else {}
                        with client.s.get(url,headers=headers,stream=True,timeout=90) as r:
                            if r.status_code==416 and expected and offset==expected:pass
                            else:
                                r.raise_for_status();append=bool(offset and r.status_code==206)
                                if not append:offset=0;received[index]=0
                                if not expected:
                                    content_range=r.headers.get('content-range',''); totals[index]=int(content_range.rsplit('/',1)[-1]) if '/' in content_range else int(r.headers.get('content-length') or 0);expected=totals[index]
                                with open(temp_target,'ab' if append else 'wb') as f:
                                    for chunk in r.iter_content(1024*1024):
                                        while self.pause.is_set() and not self.cancel.is_set():time.sleep(.2)
                                        if self.cancel.is_set():raise InterruptedError('已取消')
                                        if chunk:
                                            f.write(chunk);received[index]+=len(chunk);now=time.monotonic()
                                            if now-last_emit>=.15:
                                                with lock:emit(index,n['title']);last_emit=now
                        digest=verify(temp_target);os.replace(temp_target,target);save_checksum(digest);success=True;self.events.put(('row',(n['row'],'完成并校验通过')))
                    except InterruptedError:raise
                    except Exception as e:
                        final_error=e
                        if '校验失败' in str(e) or '文件大小不符' in str(e):temp_target.unlink(missing_ok=True);received[index]=0
                return success
            except InterruptedError as e:final_error=e
            finally:
                with lock:
                    state['active']=max(0,state['active']-1)
                    if success:state['completed']+=1
                    elif not self.cancel.is_set():state['failed']+=1
                    emit(index,n['title'],True)
                if not success:self.events.put(('row',(n['row'],'已取消，断点已保留' if self.cancel.is_set() else f'失败：{final_error}')))
        with ThreadPoolExecutor(max_workers=max(1,min(8,workers)),thread_name_prefix='ima-download') as pool:
            futures=[pool.submit(one,i,n) for i,n in enumerate(jobs)]
            for future in futures:future.result()
        self.events.put(('status','已取消' if self.cancel.is_set() else f'下载完成：成功 {state["completed"]}，失败 {state["failed"]}'))
        self.events.put(('progress_done',(self.cancel.is_set(),len(jobs),state['completed'],state['failed'])))
    def pump(self):
        try:
            while True:
                typ,data=self.events.get_nowait()
                if typ=='error': messagebox.showerror('错误',data); self.status.set(data)
                elif typ=='status':self.status.set(data)
                elif typ=='bases':
                    self.kbs.delete(0,'end')
                    for b in data:self.kbs.insert('end',b.get('title') or b.get('name') or (b.get('basic_info') or {}).get('name') or b.get('knowledge_base_name') or str(b.get('id')))
                    self.status.set(f'已连接，共 {len(data)} 个知识库')
                elif typ=='scan':
                    self.status.set(f'扫描完成：{sum(n["kind"]=="file" for n in self.nodes.values())} 个文件')
                elif typ=='scan_batch':
                    if not hasattr(self,'dirs'): self.dirs={'': ''}
                    dirs=self.dirs
                    if data:
                        batch_path=data[0][1]
                        parent_row=dirs.get(batch_path)
                        parent_node=self.nodes.get(parent_row) if parent_row else None
                        if parent_node and not parent_node.get('loaded'):
                            for child in self.tree.get_children(parent_row): self.tree.delete(child)
                            parent_node['loaded']=True
                    for kind,path,title,item,kb in data:
                        parent=''; cur=''
                        for part in filter(None,path.split('/')):
                            cur+='/'+part
                            if cur not in dirs: dirs[cur]=self.tree.insert(parent,'end',text='☐ '+part,values=('文件夹','','')); parent=dirs[cur]
                            else:parent=dirs[cur]
                        if kind == 'folder':
                            full = path.rstrip('/') + '/' + safe_name(title)
                            if full not in dirs:
                                checked=self.inherited_checked(full)
                                row=self.tree.insert(parent,'end',text=('☑ ' if checked else '☐ ')+safe_name(title),values=('文件夹','','')); dirs[full]=row
                                self.tree.insert(row,'end',text='正在等待展开…')
                                fi=item.get('folder_info') or {}; self.nodes[row]={'row':row,'kind':'folder','path':full,'title':title,'item':item,'kb':kb,'folder_id':fi.get('folder_id') or item.get('media_id'),'checked':checked,'loaded':False}
                            continue
                        file_key=str(item.get('media_id') or (path,title))
                        if file_key in self.file_rows: continue
                        checked=self.inherited_checked(path)
                        row=self.tree.insert(parent,'end',text=('☑ ' if checked else '☐ ')+safe_name(title),values=(item.get('media_type_info',{}).get('name','文件'),item.get('file_size',''),''))
                        self.file_rows[file_key]=row
                        self.nodes[row]={'row':row,'kind':kind,'path':path,'title':title,'item':item,'kb':kb,'checked':checked}
                elif typ=='folder_batch':
                    parent,batch=data
                    for child in self.tree.get_children(parent): self.tree.delete(child)
                    self.events.put(('scan_batch',batch))
                    n=self.nodes.get(parent)
                    if n and n.get('checked'):self.events.put(('select_mark',(n['path'],True)))
                    self.events.put(('status',f'已读取 {len(batch)} 项'))
                elif typ=='select_mark':
                    prefix,value=data; self.set_checked_prefix(prefix,value); self.sync_ancestors(prefix)
                    count=sum(1 for n in self.nodes.values() if n['kind']=='file' and n.get('checked'))
                    self.status.set(f'已选择 {count} 个文件')
                elif typ=='row':self.tree.set(data[0],'state',data[1])
                elif typ=='progress':
                    overall,index,total_count,current,name,received,total_bytes=data
                    self.progress_value.set(overall)
                    size_text=f'{received/1048576:.1f}/{total_bytes/1048576:.1f} MB' if total_bytes else f'{received/1048576:.1f} MB'
                    self.progress_text.set(f'{index}/{total_count}  当前 {current:.1f}%  {size_text}  {name}')
                elif typ=='progress_multi':
                    overall,completed,failed,total_count,active,name,received_bytes,total_bytes=data
                    self.progress_value.set(overall)
                    size_text=f'{received_bytes/1048576:.1f}/{total_bytes/1048576:.1f} MB' if total_bytes else f'{received_bytes/1048576:.1f} MB'
                    self.progress_text.set(f'完成 {completed}/{total_count}  并发 {active}  总进度 {overall:.1f}%  {size_text}  {name}')
                elif typ=='progress_done':
                    cancelled,total_count,completed,failed=data
                    if not cancelled:self.progress_value.set(100)
                    self.progress_text.set(f'已取消，已完成 {completed}/{total_count}' if cancelled else f'全部结束：成功 {completed}，失败 {failed}')
        except queue.Empty:pass
        self.after(100,self.pump)

def packaged_self_test():
    result = {'ok': False, 'steps': []}
    try:
        api = ImaApi(json.loads(AUTH_FILE.read_text('utf-8')))
        bases = api.bases(); result['steps'].append(f'knowledge_bases={len(bases)}')
        kb = '7442602265681522'; folder = 'folder_7484398299537118'
        files = list(api.children(kb, folder)); result['steps'].append(f'7.19_files={len(files)}')
        item = files[0]; url = api.media_url(kb, item); result['steps'].append('media_url=ok')
        out = HERE / 'self_test_download' / safe_name(item.get('title')); out.parent.mkdir(exist_ok=True)
        with api.s.get(url, stream=True, timeout=60) as r:
            r.raise_for_status()
            with open(out, 'wb') as f:
                for chunk in r.iter_content(1024 * 512):
                    if chunk: f.write(chunk)
        result.update(ok=out.read_bytes()[:5] == b'%PDF-', file=str(out), size=out.stat().st_size)
    except Exception as e: result['error'] = repr(e)
    (HERE / 'self_test_result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), 'utf-8')

def packaged_connect_test():
    result={'ok':False}
    try:
        AUTH_FILE.unlink(missing_ok=True)
        app=App.__new__(App); app.events=queue.Queue(); app._capture_local_auth()
        api=ImaApi(json.loads(AUTH_FILE.read_text('utf-8'))); bases=api.bases()
        result={'ok':True,'knowledge_bases':len(bases),'auth_size':AUTH_FILE.stat().st_size}
    except Exception as e:result['error']=repr(e)
    (HERE/'connect_test_result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),'utf-8')

def packaged_full_flow_test():
    result={'ok':False,'steps':[]}
    try:
        AUTH_FILE.unlink(missing_ok=True)
        app=App.__new__(App);app.events=queue.Queue();app.cancel=threading.Event();app.pause=threading.Event();app._capture_local_auth();result['steps'].append('auto_login=ok')
        app.api=ImaApi(json.loads(AUTH_FILE.read_text('utf-8')));bases=app.api.bases();result['steps'].append(f'knowledge_bases={len(bases)}')
        started=time.time();app._scan({'id':'7442602265681522'});records=[]
        while not app.events.empty():
            typ,data=app.events.get()
            if typ=='scan_batch':records.extend(data)
        files=[x for x in records if x[0]=='file'];folders=[x for x in records if x[0]=='folder'];targets=[x for x in files if x[1].endswith('/7.19')]
        result['steps'] += [f'full_scan_seconds={time.time()-started:.2f}',f'files={len(files)}',f'folders={len(folders)}',f'7.19_files={len(targets)}']
        class DummyTree:
            def item(self,*args,**kwargs):pass
        check=App.__new__(App);check.tree=DummyTree();check.all_selected=False;check.nodes={}
        for i,(kind,path,title,item,kb) in enumerate(records):
            node_path=path.rstrip('/')+'/'+safe_name(title) if kind=='folder' else path
            check.nodes[str(i)]={'kind':kind,'path':node_path,'title':title,'checked':False}
        july='/2026年国际顶级投行研报/7月';check.set_checked_prefix(july,True)
        if not all(n.get('checked') for n in check.nodes.values() if n['path'].rstrip('/')==july or n['path'].startswith(july+'/')):raise RuntimeError('folder select propagation failed')
        victim=next(n for n in check.nodes.values() if n['kind']=='file' and n['path'].endswith('/7.19'));victim['checked']=False;check.sync_ancestors(victim['path'])
        july_node=next(n for n in check.nodes.values() if n['kind']=='folder' and n['path']==july);day_node=next(n for n in check.nodes.values() if n['kind']=='folder' and n['path'].endswith('/7.19'))
        if july_node['checked'] or day_node['checked']:raise RuntimeError('ancestor uncheck propagation failed')
        result['steps'].append('folder_checkbox_hierarchy=ok')
        kind,path,title,item,kb=targets[0]
        class Dest:
            def get(self):return str(HERE/'full_flow_download')
        app.dest=Dest();app._download([{'row':'test','kind':'file','checked':True,'kb':kb,'item':item,'title':title,'path':path}])
        target=HERE/'full_flow_download'/Path(*[safe_name(x) for x in path.strip('/').split('/')])/safe_name(title)
        result.update(ok=target.exists() and target.read_bytes()[:5]==b'%PDF-',file=str(target),size=target.stat().st_size if target.exists() else 0)
    except Exception as e:result['error']=repr(e)
    (HERE/'full_flow_test_result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),'utf-8')

if __name__=='__main__':
    if '--full-flow-test' in sys.argv: packaged_full_flow_test()
    elif '--connect-test' in sys.argv: packaged_connect_test()
    elif '--self-test' in sys.argv: packaged_self_test()
    else: App().mainloop()
