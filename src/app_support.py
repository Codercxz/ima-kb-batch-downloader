"""Local storage and task policy, independent of the desktop view."""
import base64
import ctypes
import json
import os
import re
import threading
import time
from pathlib import Path


def atomic_json(path, payload, backup=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    with temporary.open('w', encoding='utf-8') as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    if backup and path.exists():
        try:
            json.loads(path.read_text('utf-8'))
            path.with_suffix(path.suffix + '.bak').write_bytes(path.read_bytes())
        except (ValueError, OSError):
            pass
    os.replace(temporary, path)


def _dpapi(data, decrypt=False):
    if os.name != 'nt':
        raise RuntimeError('登录状态加密需要 Windows DPAPI')
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_byte))]

    raw = ctypes.create_string_buffer(data)
    incoming = Blob(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_byte)))
    outgoing = Blob()
    crypt32 = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    if decrypt:
        function = crypt32.CryptUnprotectData
        function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        ok = function(ctypes.byref(incoming), None, None, None, None, 1, ctypes.byref(outgoing))
    else:
        function = crypt32.CryptProtectData
        function.argtypes = [ctypes.POINTER(Blob), wintypes.LPCWSTR, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        ok = function(ctypes.byref(incoming), 'IMA local session', None, None, None, 1, ctypes.byref(outgoing))
    if not ok:
        raise RuntimeError('无法读取本机加密登录状态，请重新连接 IMA' if decrypt else '本机登录状态加密失败')
    try:
        return ctypes.string_at(outgoing.data, outgoing.size)
    finally:
        kernel32.LocalFree(ctypes.cast(outgoing.data, ctypes.c_void_p))


def write_auth(path, headers):
    allowed = ('Accept', 'Content-Type', 'from_browser_ima', 'x-ima-cookie', 'x-ima-bkn')
    clean = {key: str(headers[key]) for key in allowed if key in headers}
    encrypted = _dpapi(json.dumps(clean, ensure_ascii=False).encode('utf-8'))
    atomic_json(path, {'version': 1, 'protection': 'windows-dpapi',
                       'payload': base64.b64encode(encrypted).decode('ascii')})


def read_auth(path, migrate=True):
    payload = json.loads(Path(path).read_text('utf-8'))
    if not isinstance(payload, dict):
        raise RuntimeError('登录状态无效，请重新连接 IMA')
    if payload.get('protection') == 'windows-dpapi':
        return json.loads(_dpapi(base64.b64decode(payload['payload']), decrypt=True).decode('utf-8'))
    if not isinstance(payload, dict) or not payload.get('x-ima-cookie') or not payload.get('x-ima-bkn'):
        raise RuntimeError('登录状态无效，请重新连接 IMA')
    if migrate:
        write_auth(path, payload)
    return payload


DEFAULT_SETTINGS = {
    'destination': str(Path.home() / 'Downloads' / 'IMA批量下载'),
    'concurrency': '4', 'segments': 'auto', 'duplicate': 'smart',
    'path_pattern': '{原目录}/{文件名}', 'theme': 'light', 'rate_mib': 0,
    'tray_on_close': True, 'notify_complete': True, 'notify_attention': True,
    'window_size': [1180, 780], 'browse_sizes': [180, 260, 640],
    'last_kb': '', 'task_cards': True,
}


class SettingsStore:
    def __init__(self, directory):
        self.path = Path(directory) / 'settings.json'
        self.values = dict(DEFAULT_SETTINGS)
        for path in (self.path, self.path.with_suffix('.json.bak')):
            try:
                payload = json.loads(path.read_text('utf-8'))
                values = payload.get('settings', {})
                if isinstance(values, dict):
                    self.values.update({k: v for k, v in values.items() if k in DEFAULT_SETTINGS})
                    break
            except (ValueError, OSError, AttributeError):
                continue
        if self.values['concurrency'] not in ('1', '2', '3', '4', '6', '8'):
            self.values['concurrency'] = '4'
        if self.values['segments'] not in ('auto', 1, 2, 4, 8):
            self.values['segments'] = 'auto'
        if self.values['duplicate'] not in ('smart', 'skip', 'overwrite', 'rename'):
            self.values['duplicate'] = 'smart'
        if self.values['theme'] not in ('light', 'dark'):
            self.values['theme'] = 'light'
        for key, length, minimum in (('window_size', 2, 650), ('browse_sizes', 3, 80)):
            value = self.values[key]
            if not isinstance(value, list) or len(value) != length or any(type(number) is not int or number < minimum or number > 5000 for number in value):
                self.values[key] = list(DEFAULT_SETTINGS[key])
        for key in ('tray_on_close', 'notify_complete', 'notify_attention', 'task_cards'):
            if type(self.values[key]) is not bool:
                self.values[key] = DEFAULT_SETTINGS[key]
        if not isinstance(self.values['destination'], str) or not self.values['destination'].strip():
            self.values['destination'] = DEFAULT_SETTINGS['destination']
        try:
            validate_pattern(self.values['path_pattern'])
            self.values['rate_mib'] = max(0, min(1024, float(self.values['rate_mib'])))
        except (ValueError, TypeError):
            self.values['path_pattern'] = DEFAULT_SETTINGS['path_pattern']
            self.values['rate_mib'] = 0

    def save(self, values):
        self.values.update({k: v for k, v in values.items() if k in DEFAULT_SETTINGS})
        atomic_json(self.path, {'version': 1, 'settings': self.values}, backup=True)


PATTERN_FIELDS = {'知识库', '原目录', '文件名', '下载日期', '更新日期', '序号'}


def validate_pattern(pattern):
    if not isinstance(pattern, str) or not pattern.strip() or len(pattern) > 300:
        raise ValueError('请输入不超过 300 字的保存规则')
    normalized = pattern.replace('\\', '/')
    if normalized.startswith('/') or ':' in normalized or any(p == '..' for p in normalized.split('/')):
        raise ValueError('保存规则只能使用下载目录内的相对路径')
    fields = re.findall(r'\{([^{}]+)\}', normalized)
    if set(fields) - PATTERN_FIELDS or re.search(r'[{}]', re.sub(r'\{[^{}]+\}', '', normalized)):
        raise ValueError('请使用界面提供的命名变量')
    if fields.count('文件名') != 1 or not normalized.endswith('{文件名}'):
        raise ValueError('保存规则必须以 {文件名} 结尾，保留原扩展名')
    return normalized


def expand_pattern(pattern, values):
    pattern = validate_pattern(pattern)
    return re.sub(r'\{([^{}]+)\}', lambda match: str(values.get(match[1], '')), pattern).strip('/')


def task_metadata(status, lifecycle=None, stage=None, error_type=None):
    """Compatibility conversion only; workers supply explicit state for new events."""
    text = str(status or '')
    if lifecycle is None:
        if text.startswith(('完成', '已存在', '已跳过')):
            lifecycle = 'completed'
        elif text.startswith('本地文件已删除'):
            lifecycle = 'deleted'
        elif text.startswith('失败'):
            lifecycle = 'failed'
        elif text.startswith('已取消'):
            lifecycle = 'cancelled'
        elif text.startswith('已暂停'):
            lifecycle = 'paused'
        elif text.startswith('待下载'):
            lifecycle = 'prepared'
        elif text.startswith(('等待', '重试')):
            lifecycle = 'queued'
        else:
            lifecycle = 'running'
    if stage is None:
        stage = 'fetching_link' if '链接' in text else 'verifying' if '校验' in text else 'committing' if '合并' in text else 'transferring' if lifecycle == 'running' else ''
    if error_type is None:
        error_type = classify_error(text) if lifecycle == 'failed' else ''
    result = lifecycle if lifecycle in ('completed', 'failed', 'cancelled', 'deleted') else 'pending'
    return {'lifecycle': lifecycle, 'stage': stage, 'error_type': error_type, 'result': result}


def classify_error(error):
    text = str(error or '').casefold()
    if any(word in text for word in ('不可导出', '不允许导出', '禁止导出', '未开放导出')):
        return 'permission_denied'
    if '登录' in text and ('过期' in text or '失效' in text):
        return 'auth_expired'
    if any(word in text for word in ('源文件已删除', '内容不存在', '404')):
        return 'source_missing'
    if any(word in text for word in ('磁盘', '写入权限', '拒绝访问', 'no space')):
        return 'disk'
    if any(word in text for word in ('校验', '文件大小不符')):
        return 'checksum'
    return 'network'


class BandwidthLimiter:
    """One shared byte budget for all files and segments; waits are cancellable."""
    def __init__(self, mib=0):
        self.rate = max(0, float(mib)) * 1024 * 1024
        self.next_slot = time.monotonic()
        self.lock = threading.Lock()
        self.generation = 0

    def set_rate(self, mib):
        with self.lock:
            self.rate = max(0, float(mib)) * 1024 * 1024
            self.next_slot = time.monotonic()
            self.generation += 1

    def consume(self, amount, check):
        with self.lock:
            if not self.rate:
                return
            now = time.monotonic()
            self.next_slot = max(now, self.next_slot) + amount / self.rate
            deadline = self.next_slot
            generation = self.generation
        while True:
            check()
            with self.lock:
                if generation != self.generation:
                    return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(.05, remaining))
