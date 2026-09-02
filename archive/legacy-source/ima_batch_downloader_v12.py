import asyncio
import base64
import hashlib
import json
import os
import queue
import re
import subprocess
import threading
import time
import tkinter as tk
import urllib.parse
import urllib.request
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from mitmproxy import http, options
from mitmproxy.tools.dump import DumpMaster
from pywinauto import Desktop, mouse


IMA_EXE = os.path.expandvars(r"%LOCALAPPDATA%\ima.copilot\Application\ima.copilot.exe")
PROXY_PORT = 8899
FILE_EXTS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".txt", ".md")


def safe_name(name):
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip().rstrip(".")
    return name[:180] or "未命名"


class CaptureAddon:
    def __init__(self):
        self.lock = threading.Lock()
        self.urls = []

    def response(self, flow: http.HTTPFlow):
        url = flow.request.pretty_url
        ctype = flow.response.headers.get("content-type", "").lower()
        if "res-skb.ima.qq.com" not in url or not ("application/pdf" in ctype or ".pdf?" in url.lower()):
            return
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        title = urllib.parse.unquote((q.get("media_title") or q.get("media_title[]") or [""])[0])
        with self.lock:
            self.urls.append({"time": time.time(), "url": url, "title": title, "content_type": ctype})

    def find(self, title, since):
        normalized = title.strip()
        with self.lock:
            candidates = [x for x in self.urls if x["time"] >= since]
        exact = [x for x in candidates if x["title"] == normalized]
        return (exact or candidates)[-1] if (exact or candidates) else None


class ProxyServer:
    def __init__(self, workdir):
        self.workdir = Path(workdir)
        self.confdir = self.workdir / "proxyconf-v12"
        self.confdir.mkdir(parents=True, exist_ok=True)
        self.addon = CaptureAddon()
        self.master = None
        self.thread = None

    async def _run(self):
        opts = options.Options(listen_host="127.0.0.1", listen_port=PROXY_PORT, confdir=str(self.confdir))
        self.master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        self.master.addons.add(self.addon)
        await self.master.run()

    def start(self):
        if self.thread and self.thread.is_alive():
            return self.spki_hash()
        self.thread = threading.Thread(target=lambda: asyncio.run(self._run()), daemon=True)
        self.thread.start()
        cert = self.confdir / "mitmproxy-ca-cert.cer"
        for _ in range(60):
            if cert.exists(): return self.spki_hash()
            time.sleep(.1)
        raise RuntimeError("本地代理证书生成失败")

    def spki_hash(self):
        data = (self.confdir / "mitmproxy-ca-cert.cer").read_bytes()
        cert = x509.load_pem_x509_certificate(data)
        spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(hashlib.sha256(spki).digest()).decode()


class ImaUI:
    def __init__(self, logger):
        self.logger = logger

    def window(self):
        for w in Desktop(backend="uia").windows():
            try:
                if any(e.window_text() == "ima://allknowledge/" for e in w.descendants(control_type="Edit")):
                    return w
            except Exception:
                pass
        raise RuntimeError("未找到 IMA 知识库窗口。请在 IMA 中打开目标知识库。")

    def breadcrumbs(self, w=None):
        w = w or self.window()
        items = []
        for x in w.descendants(control_type="ListItem"):
            try:
                r = x.rectangle(); name = x.window_text().strip()
                if name and 350 <= r.top <= 420:
                    items.append((r.left, name))
            except Exception: pass
        return [x[1] for x in sorted(items)]

    def _entry_groups(self, w=None):
        w = w or self.window(); result = []
        for g in w.descendants(control_type="Group"):
            try:
                r = g.rectangle()
                if r.left < 1100 or r.top < 390 or r.width() < 250 or r.height() < 35: continue
                texts = [x.window_text().strip() for x in g.children() if x.element_info.control_type == "Text" and x.window_text().strip()]
                if not texts or texts[0] in ("没有更多内容了", "基于当前文件夹提问"): continue
                is_folder = "项" in texts
                is_file = any(texts[0].lower().endswith(ext) for ext in FILE_EXTS) or any(t.upper() in ("PDF","DOC","DOCX","XLS","XLSX","PPT","PPTX") for t in texts[1:])
                if is_folder or is_file:
                    result.append({"name": texts[0], "folder": is_folder, "texts": texts, "rect": (r.left,r.top,r.right,r.bottom)})
            except Exception: pass
        return result

    def scan_visible_all(self, cancel):
        found = {}; stable = 0; last_tail = None
        for _ in range(80):
            if cancel.is_set(): break
            w = self.window(); entries = self._entry_groups(w)
            before = len(found)
            for e in entries: found[(e["folder"],e["name"])] = {"name":e["name"],"folder":e["folder"]}
            tail = tuple((e["folder"],e["name"]) for e in entries[-3:])
            stable = stable + 1 if len(found)==before and tail==last_tail else 0
            if stable >= 2: break
            last_tail = tail
            if entries:
                w.set_focus()
                r = entries[0]["rect"]
                x = (r[0] + r[2]) // 2
                y = min(760, max(480, (r[1] + r[3]) // 2))
                mouse.move(coords=(x, y)); mouse.scroll(coords=(x, y), wheel_dist=-12)
                time.sleep(.45)
        return list(found.values())

    def click_entry(self, name):
        for _ in range(3):
            w = self.window()
            for e in self._entry_groups(w):
                if e["name"] == name:
                    l,t,r,b=e["rect"]; mouse.click(coords=((l+r)//2,(t+b)//2)); return True
            mouse.scroll(coords=(1500,700), wheel_dist=20); time.sleep(.5)
        return False

    def wait_path_depth(self, depth, timeout=8):
        end=time.time()+timeout
        while time.time()<end:
            try:
                if len(self.breadcrumbs()) >= depth: return True
            except Exception: pass
            time.sleep(.2)
        return False

    def go_parent(self):
        w=self.window(); crumbs=[]
        for x in w.descendants(control_type="ListItem"):
            try:
                r=x.rectangle(); n=x.window_text().strip()
                if n and 350<=r.top<=420: crumbs.append((r.left,x))
            except: pass
        crumbs=sorted(crumbs,key=lambda z:z[0])
        if len(crumbs)<2: return False
        crumbs[-2][1].click_input(); time.sleep(.8); return True

    def scan_tree(self, cancel, max_depth=6):
        start_depth=len(self.breadcrumbs())
        def rec(path, depth):
            entries=self.scan_visible_all(cancel); nodes=[]
            for e in entries:
                if cancel.is_set(): break
                node={"name":e["name"],"folder":e["folder"],"path":list(path),"children":[]}
                if e["folder"] and depth<max_depth:
                    if self.click_entry(e["name"]) and self.wait_path_depth(start_depth+depth+1):
                        time.sleep(.5); node["children"]=rec(path+[e["name"]],depth+1); self.go_parent()
                nodes.append(node)
            return nodes
        return rec([],0)


class App:
    def __init__(self, root):
        self.root=root; root.title("IMA 知识库批量下载器 v1.2"); root.geometry("920x650")
        self.events=queue.Queue(); self.cancel_event=threading.Event(); self.pause_event=threading.Event(); self.nodes={}
        self.proxy=ProxyServer(Path(__file__).resolve().parent); self.uia=ImaUI(self.write); self.downloading=False
        self._ui(); root.after(100,self.pump)

    def _ui(self):
        top=ttk.Frame(self.root,padding=10); top.pack(fill="x")
        self.dest=tk.StringVar(value=str(Path.home()/"Downloads"/"IMA批量下载")); ttk.Label(top,text="下载目录：").pack(side="left")
        ttk.Entry(top,textvariable=self.dest,width=65).pack(side="left",fill="x",expand=True,padx=6); ttk.Button(top,text="选择",command=self.choose).pack(side="left")
        bar=ttk.Frame(self.root,padding=(10,0,10,8)); bar.pack(fill="x")
        for text,cmd in [("1. 连接已登录 IMA",self.connect),("2. 扫描当前文件夹",self.scan),("全选",lambda:self.select_all(True)),("清空",lambda:self.select_all(False)),("3. 下载所选",self.download)]: ttk.Button(bar,text=text,command=cmd).pack(side="left",padx=(0,6))
        self.pause_btn=ttk.Button(bar,text="暂停",command=self.pause); self.pause_btn.pack(side="left",padx=(0,6)); ttk.Button(bar,text="取消",command=self.cancel).pack(side="left")
        self.status=tk.StringVar(value="请先连接 IMA，然后在客户端打开要扫描的知识库或文件夹。")
        ttk.Label(self.root,textvariable=self.status,padding=(10,3)).pack(fill="x")
        paned=ttk.Panedwindow(self.root,orient="vertical"); paned.pack(fill="both",expand=True,padx=10,pady=(0,10))
        fr=ttk.Frame(paned); self.tree=ttk.Treeview(fr,columns=("type","path","status"),show="tree headings")
        for col,title,width in [("#0","选择 / 名称",360),("type","类型",70),("path","目录",320),("status","状态",100)]: self.tree.heading(col,text=title); self.tree.column(col,width=width)
        sb=ttk.Scrollbar(fr,command=self.tree.yview); self.tree.configure(yscrollcommand=sb.set); self.tree.pack(side="left",fill="both",expand=True); sb.pack(side="right",fill="y")
        self.tree.bind("<Button-1>",self.tree_click); paned.add(fr,weight=4); self.log=tk.Text(paned,height=8,font=("Consolas",9)); paned.add(self.log,weight=1)

    def choose(self):
        p=filedialog.askdirectory(initialdir=self.dest.get()); self.dest.set(p or self.dest.get())
    def write(self,s): self.events.put(("log",str(s)))
    def stat(self,s): self.events.put(("status",s))
    def work(self,fn): threading.Thread(target=self.guard,args=(fn,),daemon=True).start()
    def guard(self,fn):
        try: fn()
        except Exception as e: self.events.put(("error",str(e))); self.stat("操作失败")
    def pump(self):
        try:
            while True:
                k,v=self.events.get_nowait()
                if k=="log": self.log.insert("end",v+"\n"); self.log.see("end")
                elif k=="status": self.status.set(v)
                elif k=="error": messagebox.showerror("错误",v)
                elif k=="tree": self.fill_tree(v)
                elif k=="item":
                    iid,s=v
                    if self.tree.exists(iid): self.tree.set(iid,"status",s)
        except queue.Empty: pass
        self.root.after(100,self.pump)

    def connect(self):
        if messagebox.askokcancel("连接 IMA","需要重启 IMA 一次并让它仅通过 127.0.0.1 本地代理访问网络。登录状态会保留，不安装系统根证书。是否继续？"): self.work(self._connect)
    def _connect(self):
        self.stat("启动本地代理…"); spki=self.proxy.start(); subprocess.run(["taskkill","/IM","ima.copilot.exe","/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(2)
        subprocess.Popen([IMA_EXE,f"--proxy-server=http://127.0.0.1:{PROXY_PORT}",f"--ignore-certificate-errors-spki-list={spki}","--disable-quic"])
        time.sleep(7); self.stat("已连接。请在 IMA 中打开目标知识库或文件夹，然后扫描。")
    def scan(self): self.cancel_event.clear(); self.work(self._scan)
    def _scan(self):
        self.stat("正在递归扫描，请勿操作 IMA…"); tree=self.uia.scan_tree(self.cancel_event); self.events.put(("tree",tree)); count=len(self.flatten(tree)); self.stat(f"扫描完成，共 {count} 个文件。")
    def flatten(self,nodes):
        out=[]
        for n in nodes: out.extend(self.flatten(n["children"])) if n["folder"] else out.append(n)
        return out
    def fill_tree(self,nodes):
        for x in self.tree.get_children(""): self.tree.delete(x)
        self.nodes={}
        def add(parent,items):
            for n in items:
                iid=self.tree.insert(parent,"end",text="☐ "+n["name"],values=("文件夹" if n["folder"] else "文件"," / ".join(n["path"]) or "当前目录","待选择"))
                self.nodes[iid]={"iid":iid,"node":n,"selected":False}; add(iid,n["children"])
        add("",nodes)
    def tree_click(self,e):
        iid=self.tree.identify_row(e.y)
        if iid and self.tree.identify_region(e.x,e.y)=="tree": self.set_rec(iid,not self.nodes[iid]["selected"])
    def set_rec(self,iid,val):
        self.nodes[iid]["selected"]=val; self.tree.item(iid,text=("☑ " if val else "☐ ")+self.nodes[iid]["node"]["name"])
        for c in self.tree.get_children(iid): self.set_rec(c,val)
    def select_all(self,val):
        for x in self.tree.get_children(""): self.set_rec(x,val)
    def pause(self):
        if self.pause_event.is_set(): self.pause_event.clear(); self.pause_btn.configure(text="暂停"); self.stat("继续下载")
        else: self.pause_event.set(); self.pause_btn.configure(text="继续"); self.stat("队列已暂停")
    def cancel(self): self.cancel_event.set(); self.pause_event.clear(); self.stat("正在取消…")
    def download(self): self.cancel_event.clear(); self.work(self._download)
    def _navigate(self,path):
        for folder in path:
            if not self.uia.click_entry(folder): raise RuntimeError("无法进入文件夹："+folder)
            time.sleep(.8)
    def _download(self):
        selected=[m for m in self.nodes.values() if m["selected"] and not m["node"]["folder"]]
        if not selected: raise RuntimeError("没有选择文件")
        root_depth=len(self.uia.breadcrumbs()); base=Path(self.dest.get()); base.mkdir(parents=True,exist_ok=True); self.downloading=True
        for idx,m in enumerate(selected,1):
            while self.pause_event.is_set() and not self.cancel_event.is_set(): time.sleep(.2)
            if self.cancel_event.is_set(): break
            n=m["node"]; self.events.put(("item",(m["iid"],"下载中"))); self.stat(f"[{idx}/{len(selected)}] {n['name']}")
            try:
                while len(self.uia.breadcrumbs())>root_depth: self.uia.go_parent()
                self._navigate(n["path"]); since=time.time(); before={w.handle for w in Desktop(backend="uia").windows()}
                if not self.uia.click_entry(n["name"]): raise RuntimeError("未找到文件")
                hit=None
                for _ in range(50):
                    hit=self.proxy.addon.find(n["name"],since)
                    if hit: break
                    time.sleep(.2)
                if not hit: raise RuntimeError("没有捕获到下载地址")
                folder=base.joinpath(*[safe_name(x) for x in n["path"]]); folder.mkdir(parents=True,exist_ok=True); final=folder/safe_name(n["name"]); part=Path(str(final)+".part")
                req=urllib.request.Request(hit["url"],headers={"User-Agent":"Mozilla/5.0 IMA Batch Downloader"})
                with urllib.request.urlopen(req,timeout=60) as resp, open(part,"wb") as f:
                    while True:
                        if self.cancel_event.is_set(): raise RuntimeError("已取消")
                        chunk=resp.read(1024*512)
                        if not chunk: break
                        f.write(chunk)
                if final.suffix.lower()==".pdf" and part.read_bytes()[:5]!=b"%PDF-": raise RuntimeError("文件校验失败")
                os.replace(part,final); self.events.put(("item",(m["iid"],"完成"))); self.write(f"完成：{final}")
                for w in Desktop(backend="uia").windows():
                    if w.handle not in before and "ima.copilot" in w.window_text():
                        try: w.close()
                        except: pass
            except Exception as e: self.events.put(("item",(m["iid"],"失败"))); self.write(f"失败：{n['name']} - {e}")
        self.downloading=False; self.stat("已取消" if self.cancel_event.is_set() else "下载队列完成")


if __name__ == "__main__":
    root=tk.Tk(); App(root); root.mainloop()
