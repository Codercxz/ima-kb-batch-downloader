import json
import os
import queue
import subprocess
import threading
import time
import urllib.request
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import websocket


IMA_EXE = os.path.expandvars(r"%LOCALAPPDATA%\ima.copilot\Application\ima.copilot.exe")
DEBUG_PORT = 9237


class CDP:
    def __init__(self, url):
        self.ws = websocket.create_connection(url, timeout=15, origin=f"http://127.0.0.1:{DEBUG_PORT}")
        self.seq = 0

    def call(self, method, params=None):
        self.seq += 1
        ident = self.seq
        self.ws.send(json.dumps({"id": ident, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == ident:
                if "error" in msg:
                    raise RuntimeError(msg["error"].get("message", str(msg["error"])))
                return msg.get("result", {})

    def evaluate(self, expression, await_promise=True):
        out = self.call("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": await_promise,
            "userGesture": True,
        })
        value = out.get("result", {}).get("value")
        if out.get("exceptionDetails"):
            raise RuntimeError(out["exceptionDetails"].get("text", "页面脚本执行失败"))
        return value

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


def fetch_json(path):
    with urllib.request.urlopen(f"http://127.0.0.1:{DEBUG_PORT}{path}", timeout=3) as resp:
        return json.loads(resp.read().decode("utf-8"))


SCAN_JS = r"""
(() => {
  const clean = s => (s || '').replace(/\s+/g, ' ').trim();
  const visible = el => {
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    return r.width > 80 && r.height > 20 && r.bottom > 0 && r.top < innerHeight && st.display !== 'none' && st.visibility !== 'hidden';
  };
  let nodes = [...document.querySelectorAll('[data-index]')].filter(visible);
  if (!nodes.length) {
    nodes = [...document.querySelectorAll('li, [role=row], [role=listitem]')].filter(visible);
  }
  const items = [];
  const seen = new Set();
  for (const el of nodes) {
    const text = clean(el.innerText);
    if (!text || text.length > 500 || seen.has(text)) continue;
    if (/新建|上传|知识库介绍|暂无内容/.test(text)) continue;
    seen.add(text);
    const r = el.getBoundingClientRect();
    const html = (el.innerHTML || '').toLowerCase();
    const isFolder = /folder|文件夹|目录/.test(html + ' ' + text) && !/\.pdf|\.docx?|\.xlsx?|\.pptx?|\.zip|\.txt|\.md/i.test(text);
    items.push({text: text.split('\n')[0].trim(), fullText:text, isFolder, tag: el.tagName, cls: el.className || ''});
  }
  const buttons = [...document.querySelectorAll('button,[role=button],[aria-label],[title]')].filter(visible).map(el => ({
    text: clean(el.innerText), aria: el.getAttribute('aria-label') || '', title: el.getAttribute('title') || ''
  })).filter(x => /下载|关闭|更多/.test(x.text + x.aria + x.title));
  return {url: location.href, title: document.title, items: items.slice(0, 200), buttons: buttons.slice(0, 80)};
})()
"""

CLICK_ITEM_JS = r"""
(name => {
  const clean = s => (s || '').replace(/\s+/g, ' ').trim();
  const visible = el => { const r=el.getBoundingClientRect(),s=getComputedStyle(el); return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden'; };
  let nodes=[...document.querySelectorAll('[data-index]')].filter(visible);
  if(!nodes.length) nodes=[...document.querySelectorAll('li,[role=row],[role=listitem]')].filter(visible);
  const el=nodes.find(x => clean(x.innerText).split(' ')[0]===name || clean(x.innerText).startsWith(name));
  if(!el) return false;
  el.scrollIntoView({block:'center'});
  el.dispatchEvent(new MouseEvent('click',{bubbles:true,cancelable:true,view:window}));
  return true;
})
"""

DOWNLOAD_JS = r"""
(() => {
  const clean=s=>(s||'').replace(/\s+/g,' ').trim();
  const visible=el=>{const r=el.getBoundingClientRect(),s=getComputedStyle(el);return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden'};
  const buttons=[...document.querySelectorAll('button,[role=button],[aria-label],[title]')].filter(visible);
  const label=el=>clean(el.innerText)+' '+(el.getAttribute('aria-label')||'')+' '+(el.getAttribute('title')||'');
  let btn=buttons.find(el=>/(^|\s)下载(文件|原文件)?($|\s)|保存到本地|另存为/.test(label(el)));
  if(!btn){const more=buttons.find(el=>/更多/.test(label(el)));if(more){more.click();return 'opened-more';}}
  if(!btn)return 'not-found'; btn.click(); return 'clicked';
})()
"""


BATCH_JS = r"""
(async () => {
  const delay = ms => new Promise(r => setTimeout(r, ms));
  const clean = s => (s || '').replace(/\s+/g, ' ').trim();
  const visible = el => {
    const r = el.getBoundingClientRect(), st = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && r.bottom > 0 && r.top < innerHeight && st.display !== 'none' && st.visibility !== 'hidden';
  };
  const click = el => { el.scrollIntoView({block:'center'}); el.dispatchEvent(new MouseEvent('click',{bubbles:true,cancelable:true,view:window})); };
  const findButton = re => [...document.querySelectorAll('button,[role=button],[aria-label],[title]')].find(el => visible(el) && re.test(clean(el.innerText)+' '+(el.getAttribute('aria-label')||'')+' '+(el.getAttribute('title')||'')));
  let nodes = [...document.querySelectorAll('[data-index]')].filter(visible);
  if (!nodes.length) nodes = [...document.querySelectorAll('li,[role=row],[role=listitem]')].filter(visible);
  const rows = [], seen = new Set();
  for (const el of nodes) {
    const text = clean(el.innerText);
    if (!text || text.length > 500 || seen.has(text) || /新建|上传|知识库介绍|暂无内容/.test(text)) continue;
    seen.add(text); rows.push({el,text});
  }
  const log = [];
  for (const row of rows) {
    try {
      click(row.el); await delay(1300);
      let download = findButton(/(^|\s)下载(文件|原文件)?($|\s)|保存到本地|另存为/);
      if (!download) {
        const more = findButton(/更多/);
        if (more) { click(more); await delay(350); download = findButton(/下载|保存到本地|另存为/); }
      }
      if (!download) { log.push({name:row.text,status:'未找到下载按钮'}); }
      else { click(download); await delay(800); log.push({name:row.text,status:'已触发下载'}); }
      const close = findButton(/关闭|返回/);
      if (close) click(close); else document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',code:'Escape',bubbles:true}));
      await delay(650);
    } catch (e) { log.push({name:row.text,status:'失败: '+e.message}); }
  }
  return {count: rows.length, log};
})()
"""


class App:
    def __init__(self, root):
        self.root = root
        self.root.title("IMA 知识库批量下载器")
        self.root.geometry("780x560")
        self.events = queue.Queue()
        self.cdp = None
        self.target = None
        self.nodes = {}
        self.pause_event = threading.Event()
        self.cancel_event = threading.Event()
        self.downloading = False
        self.build_ui()
        self.root.after(100, self.pump)

    def build_ui(self):
        top = ttk.Frame(self.root, padding=12)
        top.pack(fill="x")
        ttk.Label(top, text="下载目录：").grid(row=0, column=0, sticky="w")
        self.dest = tk.StringVar(value=os.path.join(os.path.expanduser("~"), "Downloads", "IMA批量下载"))
        ttk.Entry(top, textvariable=self.dest, width=70).grid(row=0, column=1, padx=6, sticky="ew")
        ttk.Button(top, text="选择", command=self.choose_dest).grid(row=0, column=2)
        top.columnconfigure(1, weight=1)
        bar = ttk.Frame(self.root, padding=(12, 0, 12, 8))
        bar.pack(fill="x")
        ttk.Button(bar, text="1. 重启并连接 IMA", command=self.connect).pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="2. 扫描文件夹", command=self.scan).pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="全选", command=lambda:self.select_all(True)).pack(side="left", padx=(0, 5))
        ttk.Button(bar, text="清空", command=lambda:self.select_all(False)).pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="3. 下载所选", command=self.batch).pack(side="left", padx=(0, 8))
        self.pause_btn = ttk.Button(bar, text="暂停", command=self.toggle_pause)
        self.pause_btn.pack(side="left", padx=(0, 5))
        ttk.Button(bar, text="取消", command=self.cancel).pack(side="left")
        self.status = tk.StringVar(value="请先在 IMA 客户端打开目标知识库，然后点击“重启并连接 IMA”。")
        ttk.Label(self.root, textvariable=self.status, padding=(12, 4)).pack(fill="x")
        paned = ttk.Panedwindow(self.root, orient="vertical")
        paned.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        tree_frame = ttk.Frame(paned)
        self.tree = ttk.Treeview(tree_frame, columns=("kind","path","status"), show="tree headings")
        self.tree.heading("#0", text="选择 / 名称")
        self.tree.heading("kind", text="类型"); self.tree.heading("path", text="目录"); self.tree.heading("status", text="状态")
        self.tree.column("#0", width=280); self.tree.column("kind", width=70); self.tree.column("path", width=260); self.tree.column("status", width=100)
        ybar=ttk.Scrollbar(tree_frame,orient="vertical",command=self.tree.yview); self.tree.configure(yscrollcommand=ybar.set)
        self.tree.pack(side="left",fill="both",expand=True); ybar.pack(side="right",fill="y")
        self.tree.bind("<Button-1>", self.on_tree_click)
        paned.add(tree_frame, weight=3)
        self.log = tk.Text(paned, wrap="word", height=9, font=("Consolas", 9))
        paned.add(self.log, weight=1)

    def choose_dest(self):
        path = filedialog.askdirectory(initialdir=self.dest.get())
        if path: self.dest.set(path)

    def write(self, text):
        self.events.put(("log", text))

    def set_status(self, text):
        self.events.put(("status", text))

    def pump(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == "log":
                    self.log.insert("end", value + "\n"); self.log.see("end")
                elif kind == "status": self.status.set(value)
                elif kind == "error": messagebox.showerror("错误", value)
                elif kind == "tree": self.populate_tree(value)
                elif kind == "item_status":
                    iid,status=value
                    if self.tree.exists(iid): self.tree.set(iid,"status",status)
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    def populate_tree(self, tree_data):
        for iid in self.tree.get_children(""): self.tree.delete(iid)
        self.nodes.clear()
        def add(parent, nodes):
            for node in nodes:
                kind="文件夹" if node.get("folder") else "文件"
                path=" / ".join(node.get("path",[])) or "根目录"
                iid=self.tree.insert(parent,"end",text="☐ "+node["name"],values=(kind,path,"待选择"),open=False)
                self.nodes[iid]={"iid":iid,"node":node,"selected":False}
                add(iid,node.get("children",[]))
        add("",tree_data)

    def worker(self, fn):
        threading.Thread(target=self._guard, args=(fn,), daemon=True).start()

    def _guard(self, fn):
        try: fn()
        except Exception as e:
            self.events.put(("error", str(e))); self.set_status("操作失败，请查看错误。")

    def connect(self):
        if not messagebox.askokcancel("重启 IMA", "程序需要关闭并重启 IMA 客户端，以启用仅限本机的自动化接口。\n\n请先保存 IMA 中未完成的编辑。是否继续？"):
            return
        self.worker(self._connect)

    def _connect(self):
        self.set_status("正在重启 IMA…")
        subprocess.run(["taskkill", "/IM", "ima.copilot.exe", "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
        if not os.path.exists(IMA_EXE): raise FileNotFoundError("未找到 IMA 客户端：" + IMA_EXE)
        os.makedirs(self.dest.get(), exist_ok=True)
        subprocess.Popen([IMA_EXE, f"--remote-debugging-port={DEBUG_PORT}", "--remote-allow-origins=*"], cwd=os.path.dirname(IMA_EXE))
        targets = None
        for _ in range(30):
            try:
                targets = fetch_json("/json")
                if targets: break
            except Exception: pass
            time.sleep(1)
        if not targets: raise RuntimeError("IMA 调试接口未启动。请退出 IMA 后重试。")
        candidates = [x for x in targets if x.get("type") == "page" and ("allknowledge" in x.get("url", "") or "nkohmbng" in x.get("url", ""))]
        if not candidates: candidates = [x for x in targets if x.get("type") == "page"]
        if not candidates: raise RuntimeError("没有找到 IMA 页面。")
        self.target = candidates[0]
        self.cdp = CDP(self.target["webSocketDebuggerUrl"])
        self.cdp.call("Page.enable")
        self.cdp.call("Runtime.enable")
        self.cdp.call("Browser.setDownloadBehavior", {"behavior":"allow", "downloadPath":os.path.abspath(self.dest.get()), "eventsEnabled":True})
        self.write("已连接：" + self.target.get("title", "IMA"))
        self.write("页面：" + self.target.get("url", ""))
        self.set_status("连接成功。请确认 IMA 已打开目标知识库，然后点击“扫描”。")

    def scan(self):
        self.worker(self._scan)

    def _scan(self):
        if not self.cdp: raise RuntimeError("请先重启并连接 IMA。")
        self.set_status("正在递归扫描文件夹，请不要操作 IMA…")
        self.cancel_event.clear(); root_url=self.cdp.evaluate("location.href")
        tree=self._scan_folder(root_url, [], 0)
        self.events.put(("tree", tree))
        files=self._flatten(tree)
        self.write(f"扫描完成：{len(files)} 个文件。")
        self.set_status(f"扫描完成，共发现 {len(files)} 个文件。请勾选后下载。")

    def _scan_folder(self, url, path, depth):
        if self.cancel_event.is_set() or depth>6: return []
        self.cdp.evaluate("location.href="+json.dumps(url)); time.sleep(1.2)
        data=self.cdp.evaluate(SCAN_JS) or {}; result=[]
        for item in data.get("items",[]):
            name=item.get("text","").strip()
            if not name: continue
            node={"name":name,"path":list(path),"parentUrl":url,"folder":bool(item.get("isFolder")),"children":[]}
            if node["folder"]:
                clicked=self.cdp.evaluate(CLICK_ITEM_JS+"("+json.dumps(name,ensure_ascii=False)+")")
                if clicked:
                    time.sleep(1.1); child_url=self.cdp.evaluate("location.href")
                    if child_url!=url:
                        node["children"]=self._scan_folder(child_url,path+[name],depth+1)
                    else: node["folder"]=False
            result.append(node)
        return result

    def _flatten(self, nodes):
        out=[]
        for n in nodes:
            if n.get("folder"): out.extend(self._flatten(n.get("children",[])))
            else: out.append(n)
        return out

    def batch(self):
        if not messagebox.askokcancel("开始下载", "将逐个打开当前知识库中已加载的条目并触发下载。下载文件会保存到所选目录。是否开始？"):
            return
        self.worker(self._batch)

    def _batch(self):
        if not self.cdp: raise RuntimeError("请先重启并连接 IMA。")
        selected=[v for v in self.nodes.values() if v.get("selected") and not v["node"].get("folder")]
        if not selected: raise RuntimeError("请先扫描并至少选择一个文件。")
        self.pause_event.clear(); self.cancel_event.clear(); self.downloading=True
        total=len(selected); self.set_status(f"准备下载 {total} 个文件…")
        for idx,meta in enumerate(selected,1):
            while self.pause_event.is_set() and not self.cancel_event.is_set(): time.sleep(.2)
            if self.cancel_event.is_set(): break
            n=meta["node"]; self.events.put(("item_status",(meta["iid"],"下载中")))
            try:
                self.cdp.evaluate("location.href="+json.dumps(n["parentUrl"])); time.sleep(1.1)
                if not self.cdp.evaluate(CLICK_ITEM_JS+"("+json.dumps(n["name"],ensure_ascii=False)+")"): raise RuntimeError("列表中未找到")
                time.sleep(1.2); state=self.cdp.evaluate(DOWNLOAD_JS)
                if state=="opened-more": time.sleep(.4); state=self.cdp.evaluate(DOWNLOAD_JS)
                if state!="clicked": raise RuntimeError("未找到下载按钮")
                self.events.put(("item_status",(meta["iid"],"已触发"))); self.write(f"[{idx}/{total}] {n['name']}：已触发下载")
                time.sleep(.7)
            except Exception as e:
                self.events.put(("item_status",(meta["iid"],"失败"))); self.write(f"[{idx}/{total}] {n['name']}：失败 - {e}")
        self.downloading=False
        if self.cancel_event.is_set(): self.set_status("下载队列已取消。")
        else: self.set_status(f"下载队列完成，共处理 {total} 个文件。")

    def on_tree_click(self, event):
        iid=self.tree.identify_row(event.y); region=self.tree.identify_region(event.x,event.y)
        if iid and region=="tree": self.toggle_node(iid)

    def toggle_node(self, iid, value=None):
        meta=self.nodes.get(iid)
        if not meta:return
        value=(not meta["selected"]) if value is None else value
        self._set_node_recursive(iid,value); self._refresh_parents(iid)

    def _set_node_recursive(self,iid,value):
        if iid in self.nodes:
            self.nodes[iid]["selected"]=value; self._render_check(iid)
        for child in self.tree.get_children(iid): self._set_node_recursive(child,value)

    def _refresh_parents(self,iid):
        parent=self.tree.parent(iid)
        while parent:
            kids=self.tree.get_children(parent); values=[self.nodes[k]["selected"] for k in kids]
            self.nodes[parent]["selected"]=all(values); self._render_check(parent, partial=any(values) and not all(values)); parent=self.tree.parent(parent)

    def _render_check(self,iid,partial=False):
        m=self.nodes[iid]; prefix="◩" if partial else ("☑" if m["selected"] else "☐")
        self.tree.item(iid,text=f"{prefix} {m['node']['name']}")

    def select_all(self,value):
        for iid in self.tree.get_children(""): self._set_node_recursive(iid,value)

    def toggle_pause(self):
        if not self.downloading:return
        if self.pause_event.is_set(): self.pause_event.clear(); self.pause_btn.configure(text="暂停"); self.set_status("继续下载队列…")
        else: self.pause_event.set(); self.pause_btn.configure(text="继续"); self.set_status("将在当前文件处理结束后暂停。")

    def cancel(self):
        self.cancel_event.set(); self.pause_event.clear(); self.pause_btn.configure(text="暂停"); self.set_status("正在取消后续任务…")


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
