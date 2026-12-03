import base64
import hashlib
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

import requests
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PySide6.QtCore import QSignalBlocker, QTimer, Qt, QUrl
from PySide6.QtGui import QBrush, QCloseEvent, QColor, QDesktopServices, QFont, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QSplitter,
    QStyle,
    QTableView,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from app_support import SettingsStore, BandwidthLimiter, read_auth, task_metadata, classify_error
from desktop_ui import DesktopUiMixin
from task_actions import TaskActionsMixin


VERSION = "3.8.0"
BASE = "https://ima.qq.com/cgi-bin/"
HERE = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
AUTH_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "IMAKnowledgeDownloader"
AUTH_DIR.mkdir(parents=True, exist_ok=True)
AUTH_FILE = AUTH_DIR / "ima_auth.json"
LEGACY_AUTH_FILE = HERE / "ima_auth.json"
TASK_FILE = AUTH_DIR / "download_tasks.json"
IMA_EXE = Path(os.environ.get("LOCALAPPDATA", "")) / "ima.copilot/Application/ima.copilot.exe"
SEGMENT_MIN_SIZE = 4 * 1024 * 1024
MAX_HTTP_CONNECTIONS = 16
AUTH_ERROR_CODES = {41, 401, 403, 600001, 110030, 110031}
_INSTANCE_MUTEX = None
_IMA_CAPTURE_LOCK = threading.Lock()

IMA_MEDIA_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9h6SY1LO88wRVKdOC5U
tjYTXfMpUqCK22FemW9ba4812nVjF4Va+guoHXdBePkhsQmz94PeqqZiSN/YekiV
CU6HbWivdhKcs6LcYMT+sw4cwtMZ1NOJEkY1ujOWFnmNmpK243wwlf+RwE/L+xOJ
8vy/EBuYDv06M+BbccO832bOpWsOFYPPP5KtOmOaqXq6Fgu1vOrXmQIo0q8WmO09
PvjHLwIruqthV2dBcVI1qMEKejM1SKwzCWb78t+fUsr3OjDqApWma3h10hGKcin4
NIGdfITwmiBmS+R1Mr8P/ssNq0ptvr9+VqUvsJD7ASVCPo9EG658fZYGil6oH5JN
OQIDAQAB
-----END PUBLIC KEY-----"""
CRYPTO_SESSION_ERROR_CODES = {20004, 20005, 20006}
EXPORT_DENIAL_MARKERS = ("不可导出", "不允许导出", "禁止导出", "未开放导出")

ROLE_PATH = Qt.ItemDataRole.UserRole + 1
ROLE_KEY = Qt.ItemDataRole.UserRole + 2
ROLE_TARGET = Qt.ItemDataRole.UserRole + 3


class ImaApiError(RuntimeError):
    def __init__(self, message, code=None, path=""):
        super().__init__(message)
        self.code = code
        self.path = path


class ImaDownloadUnavailable(RuntimeError):
    pass


class TaskPaused(RuntimeError):
    pass


class RangeUnsupported(RuntimeError):
    pass


class MediaLink(str):
    def __new__(cls, url, headers=None):
        value = super().__new__(cls, str(url or ""))
        value.headers = dict(headers or {})
        return value


def is_auth_error(error):
    return isinstance(error, ImaApiError) and error.code in AUTH_ERROR_CODES


def friendly_error(error):
    if is_auth_error(error):
        return "IMA 登录状态已过期，请重新连接后重试"
    text = str(error or "未知错误")
    lowered = text.casefold()
    if "no space" in lowered or "磁盘空间" in text:
        return "保存磁盘空间不足"
    if isinstance(error, PermissionError) or "permission" in lowered or "拒绝访问" in text:
        return "保存目录没有写入权限"
    if isinstance(error, requests.Timeout) or "timed out" in lowered or "timeout" in lowered:
        return "网络请求超时"
    if isinstance(error, requests.RequestException):
        return f"网络连接失败：{text}"
    return text


def _windows_process_entries(image_name):
    if os.name != "nt":
        return []
    import ctypes
    from ctypes import wintypes

    class ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if snapshot == wintypes.HANDLE(-1).value:
        return []
    entries = []
    entry = ProcessEntry32W()
    entry.dwSize = ctypes.sizeof(entry)
    try:
        kernel32.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessEntry32W))
        kernel32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessEntry32W))
        success = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while success:
            if entry.szExeFile.casefold() == image_name.casefold():
                entries.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID)))
            success = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return entries


def _ima_root_pids():
    entries = _windows_process_entries("ima.copilot.exe")
    pids = {pid for pid, _parent in entries}
    return sorted(pid for pid, parent in entries if parent not in pids)


def _wait_for_pids_exit(pids, timeout):
    deadline = time.monotonic() + timeout
    pids = set(pids)
    while time.monotonic() < deadline:
        active = {pid for pid, _parent in _windows_process_entries("ima.copilot.exe")}
        if not (pids & active):
            return True
        time.sleep(0.2)
    return False


def _ima_tree_pids(root_pids):
    entries = _windows_process_entries("ima.copilot.exe")
    children = {}
    for pid, parent in entries:
        children.setdefault(parent, set()).add(pid)
    result = set(root_pids)
    pending = list(root_pids)
    while pending:
        parent = pending.pop()
        for child in children.get(parent, set()):
            if child not in result:
                result.add(child)
                pending.append(child)
    return result


def _post_close_to_ima_windows(target_pids=None):
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes

    pids = set(target_pids or (pid for pid, _parent in _windows_process_entries("ima.copilot.exe")))
    if not pids:
        return
    user32 = ctypes.windll.user32
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    @callback_type
    def callback(hwnd, _lparam):
        process_id = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(process_id))
        if int(process_id.value) in pids:
            user32.PostMessageW(hwnd, 0x0010, 0, 0)
        return True

    user32.EnumWindows(callback, 0)


def _post_end_session_to_ima_windows(target_pids=None):
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes

    pids = set(target_pids or (pid for pid, _parent in _windows_process_entries("ima.copilot.exe")))
    if not pids:
        return
    user32 = ctypes.windll.user32
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    @callback_type
    def callback(hwnd, _lparam):
        process_id = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(process_id))
        if int(process_id.value) in pids:
            query_result = ctypes.c_size_t()
            sent = user32.SendMessageTimeoutW(
                hwnd,
                0x0011,
                1,
                0x00000001,
                0x0002,
                2000,
                ctypes.byref(query_result),
            )
            if sent and query_result.value:
                user32.PostMessageW(hwnd, 0x0016, 1, 0x00000001)
        return True

    user32.EnumWindows(callback, 0)


def _refresh_notification_area():
    if os.name != "nt":
        return
    try:
        import ctypes

        user32 = ctypes.windll.user32
        flags = 0x0001 | 0x0004 | 0x0080 | 0x0100
        for class_name in ("Shell_TrayWnd", "NotifyIconOverflowWindow"):
            hwnd = user32.FindWindowW(class_name, None)
            if hwnd:
                user32.RedrawWindow(hwnd, None, None, flags)
    except Exception:
        pass


def _stop_ima_gracefully(flags, target_roots=None):
    active_roots = set(_ima_root_pids())
    roots = sorted(active_roots if target_roots is None else active_roots & set(target_roots))
    if not roots:
        return True, False
    tree_pids = _ima_tree_pids(roots)
    _post_end_session_to_ima_windows(tree_pids)
    if _wait_for_pids_exit(tree_pids, 6):
        return True, False
    _post_close_to_ima_windows(tree_pids)
    if _wait_for_pids_exit(tree_pids, 2):
        return True, False
    for pid in roots:
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
    if _wait_for_pids_exit(tree_pids, 6):
        return True, False
    active_pids = {pid for pid, _parent in _windows_process_entries("ima.copilot.exe")}
    remaining = active_pids & tree_pids
    for pid in remaining:
        subprocess.run(
            ["taskkill", "/F", "/PID", str(pid), "/T"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
    stopped = _wait_for_pids_exit(remaining, 4)
    if remaining:
        _refresh_notification_area()
    return stopped, True


def _wait_for_ima_roots(timeout, expected_pid=None):
    deadline = time.monotonic() + timeout
    latest = []
    while time.monotonic() < deadline:
        latest = _ima_root_pids()
        if expected_pid is None and latest:
            return latest
        if expected_pid is not None and expected_pid in latest:
            return [expected_pid]
        time.sleep(0.2)
    return latest


def safe_name(value):
    value = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(value or "未命名")).strip(". ")
    value = value[:180] or "未命名"
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{number}" for number in range(1, 10)), *(f"LPT{number}" for number in range(1, 10))}
    if value.split(".", 1)[0].upper() in reserved:
        value = f"_{value}"
    return value


def safe_filename(value):
    value = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(value or "未命名")).strip(". ")
    value = value or "未命名"
    suffix = Path(value).suffix
    if len(suffix) > 20:
        suffix = ""
    stem = value[: -len(suffix)] if suffix else value
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{number}" for number in range(1, 10)), *(f"LPT{number}" for number in range(1, 10))}
    if stem.upper() in reserved:
        stem = f"_{stem}"
    keep = max(1, 180 - len(suffix))
    return f"{stem[:keep]}{suffix}" or "未命名"


def is_dynamic_export_item(item):
    item = item or {}
    try:
        media_type = int(item.get("media_type"))
    except (TypeError, ValueError):
        media_type = None
    type_name = str((item.get("media_type_info") or {}).get("name") or "").strip()
    return media_type == 11 or type_name == "笔记"


def export_filename(title, item):
    filename = safe_filename(title)
    if is_dynamic_export_item(item) and not Path(filename).suffix:
        filename = safe_filename(filename + ".html")
    return filename


def download_expected_size(item):
    return 0 if is_dynamic_export_item(item) else int((item or {}).get("file_size") or 0)


def format_size(size):
    size = int(size or 0)
    if size <= 0:
        return "—"
    units = ("B", "KB", "MB", "GB", "TB")
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024


def format_transfer_size(received, expected):
    received = max(0, int(received or 0))
    expected = max(0, int(expected or 0))
    if expected:
        return f"{format_size(received) if received else '0 B'} / {format_size(expected)}"
    if received:
        return f"{format_size(received)} / 预计中"
    return "预计中"


def format_duration(seconds):
    if seconds is None or seconds < 0 or seconds == float("inf"):
        return "计算中"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} 秒"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} 分 {seconds} 秒"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} 小时 {minutes} 分"


def _int_time(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def timestamp_seconds(value):
    value = _int_time(value)
    while value > 10_000_000_000:
        value //= 1000
    return value


def _title_numbers(title):
    return tuple(int(number) for number in re.findall(r"\d+", str(title or "")))


def item_md5(item):
    item = item or {}
    # IMA's list checksum identifies the source revision; exported bytes may differ.
    return str(item.get("md5_sum") or item.get("md5") or item.get("file_md5") or "").lower()


def record_update_key(record):
    item = record.get("item") or {}
    folder = item.get("folder_info") or {}
    updated = max(_int_time(item.get("update_time")), _int_time(folder.get("update_time")))
    created = max(_int_time(item.get("create_time")), _int_time(folder.get("create_time")))
    return updated, created, _title_numbers(record.get("title")), str(record.get("title", "")).casefold()


def folder_scan_key(record):
    numbers = _title_numbers(record.get("title"))
    updated, created, _, title = record_update_key(record)
    return bool(numbers), numbers, updated, created, title


class ImaApi:
    def __init__(self, headers):
        self.headers = dict(headers)
        self.s = requests.Session()
        self.s.headers.update(self.headers)
        self._crypto_lock = threading.Lock()
        self._crypto_key = None
        self._crypto_token = ""
        self._crypto_token_expiry = 0.0
        self._crypto_public_key = serialization.load_pem_public_key(IMA_MEDIA_PUBLIC_KEY)

    def post(self, path, body, session=None, retry_delays=(0, 1, 3, 6), cancel_event=None):
        client = session or self.s
        last_error = None
        for delay in retry_delays:
            if delay:
                if cancel_event and cancel_event.wait(delay):
                    raise InterruptedError("操作已取消")
            if cancel_event and cancel_event.is_set():
                raise InterruptedError("操作已取消")
            try:
                response = client.post(BASE + path, json=body, timeout=(10, 20))
                if response.status_code in (401, 403):
                    raise ImaApiError(f"HTTP {response.status_code}", response.status_code, path)
                response.raise_for_status()
                response.encoding = "utf-8"
                data = response.json()
                if data.get("code", 0) == 0:
                    return data
                message = data.get("msg") or f"IMA 错误 {data.get('code')}"
                last_error = ImaApiError(message, data.get("code"), path)
                if last_error.code in AUTH_ERROR_CODES:
                    raise last_error
                if "服务繁忙" not in message and "稍后重试" not in message:
                    raise last_error
            except requests.RequestException as exc:
                last_error = exc
        raise last_error or RuntimeError("IMA 请求失败")

    def bases(self, retry_delays=(0, 1, 3, 6), cancel_event=None):
        body = {
            "params": [
                {"type": 1001, "cursor": "", "limit": 50},
                {"type": 1002, "cursor": "", "limit": 50},
                {"type": 1004, "cursor": "", "limit": 50},
                {"type": 1005, "cursor": "", "limit": 50},
            ]
        }
        data = self.post(
            "knowledge_tab_reader/get_knowledge_base_list",
            body,
            retry_delays=retry_delays,
            cancel_event=cancel_event,
        )
        result = []
        for group in data.get("results", []):
            result.extend(group.get("knowledge_base_list", []))
        return result

    def children(self, knowledge_base_id, folder_id, cancel_event=None):
        client = requests.Session()
        client.headers.update(self.headers)
        cursor = ""
        while True:
            body = {
                "sort_type": 0,
                "need_default_cover": True,
                "knowledge_base_id": knowledge_base_id,
                "folder_id": folder_id,
                "cursor": cursor,
                "limit": 50,
                "version": "",
                "ext_info": {},
            }
            data = self.post(
                "knowledge_tab_reader/get_knowledge_list",
                body,
                client,
                retry_delays=(0, 1, 3),
                cancel_event=cancel_event,
            )
            yield from data.get("knowledge_list", data.get("list", []))
            cursor = data.get("next_cursor", "")
            if data.get("is_end") is True or not cursor:
                break

    @staticmethod
    def _action(value):
        try:
            return int(value) if value is not None else None
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _export_denied_by_text(value):
        text = str(value or "")
        return any(marker in text for marker in EXPORT_DENIAL_MARKERS)

    @staticmethod
    def _download_headers(value):
        if isinstance(value, dict):
            pairs = value.items()
        elif isinstance(value, list):
            pairs = (
                (entry.get("key") or entry.get("name"), entry.get("value"))
                for entry in value
                if isinstance(entry, dict)
            )
        else:
            pairs = ()
        headers = {}
        for name, header_value in pairs:
            name = str(name or "").strip()
            header_value = str(header_value or "").strip()
            if not name or not header_value or "\r" in name + header_value or "\n" in name + header_value:
                continue
            headers[name] = header_value
        return headers

    @staticmethod
    def _token_expiry(value):
        try:
            expiry = float(value or 0)
        except (TypeError, ValueError):
            return 0.0
        while expiry > 10_000_000_000:
            expiry /= 1000
        return expiry

    def _clear_crypto_session(self):
        self._crypto_key = None
        self._crypto_token = ""
        self._crypto_token_expiry = 0.0

    def _crypto_token_valid(self):
        if not self._crypto_key or not self._crypto_token:
            return False
        return not self._crypto_token_expiry or self._crypto_token_expiry > time.time() + 5

    def _secure_post_once(self, path, body, client, use_token):
        if use_token:
            key = self._crypto_key
            secure_headers = {"x-ima-cm": "2", "x-ima-ctk": self._crypto_token}
        else:
            key = os.urandom(16)
            encrypted_key = self._crypto_public_key.encrypt(
                key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            secure_headers = {
                "x-ima-cm": "1",
                "x-ima-ckey": base64.b64encode(encrypted_key).decode("ascii"),
            }

        plaintext = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        nonce = os.urandom(12)
        payload = nonce + AESGCM(key).encrypt(nonce, plaintext, None)
        secure_headers["Content-Type"] = "application/json"
        response = client.post(
            BASE + "s/" + path,
            data=base64.b64encode(payload),
            headers=secure_headers,
            timeout=(10, 20),
        )
        function_result = self._action(response.headers.get("Trpc-Func-Ret"))
        if response.status_code in (401, 403):
            raise ImaApiError(
                f"IMA 安全接口 HTTP {response.status_code}", response.status_code, path
            )
        if function_result in CRYPTO_SESSION_ERROR_CODES:
            raise ImaApiError("IMA 安全会话已失效", function_result, path)
        response.raise_for_status()
        try:
            encrypted_response = base64.b64decode(response.content.strip(), validate=True)
            if len(encrypted_response) < 28:
                raise ValueError("encrypted response is too short")
            decoded = AESGCM(key).decrypt(
                encrypted_response[:12], encrypted_response[12:], None
            )
            data = json.loads(decoded.decode("utf-8"))
        except (InvalidTag, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ImaApiError("IMA 安全响应解密失败", function_result, path) from exc

        token = response.headers.get("x-ima-ctk")
        if token:
            self._crypto_key = key
            self._crypto_token = token
            self._crypto_token_expiry = self._token_expiry(
                response.headers.get("x-ima-ctk-expire")
            )
        elif not use_token:
            self._clear_crypto_session()

        code = self._action(data.get("code")) or 0
        if code:
            raise ImaApiError(data.get("msg") or f"IMA 错误 {code}", code, path)
        return data

    def secure_post(self, path, body, session=None):
        client = session or self.s
        with self._crypto_lock:
            use_token = self._crypto_token_valid()
            try:
                return self._secure_post_once(path, body, client, use_token)
            except ImaApiError as exc:
                if not use_token or exc.code not in CRYPTO_SESSION_ERROR_CODES | {401, 403}:
                    raise
                self._clear_crypto_session()
                return self._secure_post_once(path, body, client, False)

    def media_permission_details(self, knowledge_base_id, item):
        permission = self.post(
            "file_manager/check_media_access_perm",
            {
                "media_id": item["media_id"],
                "share_id": "",
                "source_knowledge_base_id": knowledge_base_id,
            },
            retry_delays=(0,),
        )
        permission_info = permission.get("media_perm_info") or {}
        action = self._action(permission_info.get("action"))
        reason = permission_info.get("toast_text") or ""
        allowed = action == 1 if action is not None else None
        if allowed is True and self._export_denied_by_text(reason):
            allowed = False
        if allowed is True:
            reason = reason or "IMA 当前允许导出"
        elif allowed is False:
            reason = reason or "知识库当前未开放该文件的导出权限"
        else:
            reason = reason or "IMA 暂未返回明确的导出权限"
        return {"allowed": allowed, "action": action, "reason": reason}

    def media_permission(self, knowledge_base_id, item):
        details = self.media_permission_details(knowledge_base_id, item)
        return details["allowed"] is True, details["reason"]

    def media_url(self, knowledge_base_id, item):
        allowed, reason = self.media_permission(knowledge_base_id, item)
        if not allowed:
            raise ImaDownloadUnavailable(f"IMA 当前不允许导出该文件：{reason}")
        body = {
            "knowledge_base_id": knowledge_base_id,
            "media_id": item["media_id"],
            "scene": 1,
        }
        data = self.post("file_manager/get_media", body, retry_delays=(0,))
        url = data.get("jump_url") or (data.get("jump_url_info") or {}).get("url") or data.get("url")
        if not url:
            action = self._action(data.get("action"))
            reason = data.get("toast_text") or data.get("msg") or ""
            if action not in (None, 1, 2) or self._export_denied_by_text(reason):
                raise ImaDownloadUnavailable(f"IMA 当前不允许导出该文件：{reason or '未开放导出权限'}")
            data = self.secure_post("file_manager/get_media", body)
            url = data.get("jump_url") or (data.get("jump_url_info") or {}).get("url") or data.get("url")

        action = self._action(data.get("action"))
        reason = data.get("toast_text") or data.get("msg") or ""
        if action not in (None, 1) or self._export_denied_by_text(reason):
            raise ImaDownloadUnavailable(f"IMA 当前不允许导出该文件：{reason or '未开放导出权限'}")
        if not url:
            raise RuntimeError(reason or "无法获取下载链接")
        info = data.get("jump_url_info") or {}
        headers = self._download_headers(info.get("headers") if isinstance(info, dict) else None)
        return MediaLink(url, headers)


class MainWindow(DesktopUiMixin, TaskActionsMixin, QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"IMA 知识库批量下载器 v{VERSION}")
        self.settings = SettingsStore(AUTH_DIR)
        self.bandwidth_limiter = BandwidthLimiter(self.settings.values['rate_mib'])
        self.resize(*self.settings.values.get('window_size', [1180, 780]))
        self.setMinimumSize(980, 650)
        self.setWindowFlag(Qt.WindowType.FramelessWindowHint, True)

        self.api = None
        self.bases_data = []
        self.operation = "idle"
        self.connect_active = False
        self.scan_active = False
        self.download_active = False
        self.pending_close = False
        self.events = queue.Queue()
        self.connect_cancel_event = threading.Event()
        self.auth_refresh_lock = threading.Lock()
        self.auth_generation = 0
        self.auth_refresh_failure = None
        self.ima_capture_audit = {}
        self.scan_cancel_event = threading.Event()
        self.scan_priority_queue = queue.Queue()
        self.scan_generation = 0
        self.download_cancel_event = threading.Event()
        self.pause_event = threading.Event()
        self.download_command_queue = queue.Queue()
        self.task_controls = {}
        self.task_selection_table = None
        self.permission_queue = queue.Queue()
        self.permission_generation = 0
        self.permission_cache = {}
        self.permission_pending = set()
        self.permission_pending_lock = threading.Lock()
        self.scan_records = []
        self.scan_cache = self._read_scan_cache()
        self.current_scan_kb_id = ""
        self.current_scan_cache_updated = 0
        self.folder_records = {}
        self.folder_items = {}
        self.folder_status_items = {}
        self.folder_file_keys = {}
        self.files_by_path = {}
        self.files_by_key = {}
        self.selected_keys = set()
        self.current_file_rows = {}
        self.current_permission_items = {}
        self.current_folder_path = ""
        self.selection_intents = {}
        self.direct_scanned_paths = set()
        self.scanned_paths = set()
        self.queue_items = {}
        self.completed_items = {}
        self.prepared_items = {}
        self._download_dispatch_lock = threading.Lock()
        self._download_accepting = False
        self._dispatch_pending = {}
        self._exit_requested = False
        self.tray_icon = None
        self.task_records = {}
        self.task_states = {}
        self.recoverable_keys = set()
        self.completed_source_targets = {}
        self.checksum_manifest = {}
        self.checksum_manifest_index = {}
        self.local_download_count = 0
        self.local_download_bytes = 0
        self.download_base = None
        self.last_progress_state_save = 0.0
        self._changing_checks = False

        self._build_ui()
        self._apply_style()
        for number in range(2):
            threading.Thread(
                target=self._permission_worker,
                name=f"ima-permission-{number + 1}",
                daemon=True,
            ).start()
        self._reload_checksum_manifest()
        self._load_task_state()
        self._setup_tray()
        restored = len(self.recoverable_keys)
        initial_status = "请先连接已登录的 IMA"
        if restored:
            initial_status += f"；检测到 {restored} 个可继续任务"
        self._set_operation("idle", initial_status)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._pump_events)
        self.timer.start(50)
        self.filter_timer = QTimer(self)
        self.filter_timer.setSingleShot(True)
        self.filter_timer.timeout.connect(lambda: self._refresh_file_table(self.current_folder_path))
        self.task_save_timer = QTimer(self)
        self.task_save_timer.setSingleShot(True)
        self.task_save_timer.timeout.connect(self._persist_task_state)

    def _legacy_build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(12, 12, 12, 10)
        layout.setSpacing(10)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.connect_button = QPushButton("连接已登录 IMA")
        self.scan_button = QPushButton("扫描所选知识库")
        self.select_all_button = QPushButton("全选")
        self.clear_button = QPushButton("清空")
        self.download_button = QPushButton("下载所选")
        self.pause_button = QPushButton("暂停")
        self.cancel_button = QPushButton("取消下载")
        self.cancel_scan_button = QPushButton("取消扫描")
        self.connect_button.setObjectName("primaryAction")
        self.download_button.setObjectName("downloadAction")
        self.cancel_button.setObjectName("dangerAction")
        self.cancel_scan_button.setObjectName("dangerAction")
        button_icons = (
            (self.connect_button, QStyle.StandardPixmap.SP_DialogApplyButton),
            (self.scan_button, QStyle.StandardPixmap.SP_BrowserReload),
            (self.download_button, QStyle.StandardPixmap.SP_ArrowDown),
            (self.pause_button, QStyle.StandardPixmap.SP_MediaPause),
            (self.cancel_button, QStyle.StandardPixmap.SP_BrowserStop),
            (self.cancel_scan_button, QStyle.StandardPixmap.SP_BrowserStop),
        )
        for button, standard_icon in button_icons:
            button.setIcon(self.style().standardIcon(standard_icon))
        for button in (
            self.connect_button,
            self.scan_button,
            self.select_all_button,
            self.clear_button,
            self.download_button,
            self.pause_button,
            self.cancel_button,
            self.cancel_scan_button,
        ):
            toolbar.addWidget(button)
        toolbar.addStretch(1)
        self.busy_bar = QProgressBar()
        self.busy_bar.setRange(0, 0)
        self.busy_bar.setFixedWidth(120)
        self.busy_bar.setTextVisible(False)
        toolbar.addWidget(self.busy_bar)
        layout.addLayout(toolbar)

        destination_row = QHBoxLayout()
        destination_row.setSpacing(8)
        destination_row.addWidget(QLabel("保存目录："))
        self.destination_edit = QLineEdit(str(Path.home() / "Downloads" / "IMA批量下载"))
        self.destination_edit.setMinimumWidth(260)
        destination_row.addWidget(self.destination_edit, 1)
        self.choose_button = QPushButton("选择目录")
        self.choose_button.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DirOpenIcon))
        destination_row.addWidget(self.choose_button)
        layout.addLayout(destination_row)

        options = QHBoxLayout()
        options.setSpacing(8)
        options.addWidget(QLabel("并发任务："))
        self.concurrency_combo = QComboBox()
        self.concurrency_combo.addItems(("1", "2", "3", "4", "6", "8"))
        self.concurrency_combo.setCurrentText("4")
        self.concurrency_combo.setFixedWidth(65)
        options.addWidget(self.concurrency_combo)
        options.addWidget(QLabel("个文件"))
        options.addSpacing(10)
        options.addWidget(QLabel("单文件连接："))
        self.segment_combo = QComboBox()
        self.segment_combo.addItem("自动（最多4）", "auto")
        self.segment_combo.addItem("1", 1)
        self.segment_combo.addItem("2", 2)
        self.segment_combo.addItem("4", 4)
        self.segment_combo.addItem("8", 8)
        self.segment_combo.setCurrentIndex(0)
        self.segment_combo.setToolTip(
            "大文件可拆成多段同时下载；小文件或不支持分段的服务器会自动使用单连接。\n"
            "连接越多不一定越快，服务器限速时建议改为 1 或 2。"
        )
        options.addWidget(self.segment_combo)
        options.addSpacing(10)
        options.addWidget(QLabel("同名文件："))
        self.duplicate_combo = QComboBox()
        self.duplicate_combo.addItem("智能处理（推荐）", "smart")
        self.duplicate_combo.addItem("直接跳过", "skip")
        self.duplicate_combo.addItem("覆盖原文件", "overwrite")
        self.duplicate_combo.addItem("自动重命名", "rename")
        self.duplicate_combo.setToolTip(
            "智能处理会先校验已有文件；完整文件跳过，损坏文件重新下载。\n"
            "覆盖会重新下载；自动重命名会保留两个文件。"
        )
        options.addWidget(self.duplicate_combo)
        options.addStretch(1)
        layout.addLayout(options)

        self.tabs = QTabWidget()
        browse_page = QWidget()
        browse_layout = QVBoxLayout(browse_page)
        browse_layout.setContentsMargins(0, 0, 0, 0)
        top_splitter = QSplitter(Qt.Orientation.Horizontal)

        knowledge_panel, knowledge_layout = self._panel("知识库")
        self.knowledge_list = QListWidget()
        self.knowledge_list.setAlternatingRowColors(True)
        knowledge_layout.addWidget(self.knowledge_list)
        top_splitter.addWidget(knowledge_panel)

        folder_panel, folder_layout = self._panel("文件夹目录（支持三态选择）")
        self.folder_model = QStandardItemModel(self)
        self.folder_model.setHorizontalHeaderLabels(["文件夹", "读取状态"])
        self.folder_tree = QTreeView()
        self.folder_tree.setModel(self.folder_model)
        self.folder_tree.setHeaderHidden(False)
        self.folder_tree.setAlternatingRowColors(True)
        self.folder_tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.folder_tree.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.folder_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        folder_header = self.folder_tree.header()
        folder_header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        folder_header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        folder_layout.addWidget(self.folder_tree)
        top_splitter.addWidget(folder_panel)

        file_panel, file_layout = self._panel("当前目录文件")
        self.file_summary = QLabel("请选择文件夹")
        self.file_summary.setObjectName("subtle")
        file_layout.addWidget(self.file_summary)
        file_filters = QHBoxLayout()
        file_filters.setSpacing(5)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索文件名或所在文件夹")
        self.search_edit.setClearButtonEnabled(True)
        file_filters.addWidget(self.search_edit, 1)
        self.filter_scope_combo = QComboBox()
        self.filter_scope_combo.addItem("当前文件夹", "current")
        self.filter_scope_combo.addItem("全部已扫描", "all")
        file_filters.addWidget(self.filter_scope_combo)
        self.filter_type_combo = QComboBox()
        self.filter_type_combo.addItem("全部类型", "all")
        self.filter_type_combo.addItem("PDF", "pdf")
        self.filter_type_combo.addItem("Word", "word")
        self.filter_type_combo.addItem("Excel", "excel")
        self.filter_type_combo.addItem("PPT", "ppt")
        self.filter_type_combo.addItem("其他", "other")
        file_filters.addWidget(self.filter_type_combo)
        self.filter_download_combo = QComboBox()
        self.filter_download_combo.addItem("全部状态", "all")
        self.filter_download_combo.addItem("未下载", "pending")
        self.filter_download_combo.addItem("已下载", "downloaded")
        file_filters.addWidget(self.filter_download_combo)
        self.select_results_button = QPushButton("勾选结果")
        file_filters.addWidget(self.select_results_button)
        self.clear_filters_button = QPushButton("清除筛选")
        file_filters.addWidget(self.clear_filters_button)
        file_layout.addLayout(file_filters)
        self.file_model = QStandardItemModel(self)
        self.file_model.setHorizontalHeaderLabels(
            ["选择", "文件名", "类型", "大小", "所在文件夹", "本地状态", "导出权限", "排序时间"]
        )
        self.file_table = QTableView()
        self.file_table.setModel(self.file_model)
        self.file_table.setAlternatingRowColors(True)
        self.file_table.setSortingEnabled(True)
        self.file_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.file_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.file_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.file_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.file_table.verticalHeader().setVisible(False)
        header = self.file_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        self.file_table.setColumnHidden(7, True)
        file_layout.addWidget(self.file_table)
        top_splitter.addWidget(file_panel)
        top_splitter.setSizes([210, 330, 760])
        top_splitter.setCollapsible(0, False)
        top_splitter.setCollapsible(1, False)
        top_splitter.setCollapsible(2, False)
        browse_layout.addWidget(top_splitter)
        self.tabs.addTab(browse_page, "知识库与选择")

        download_page = QWidget()
        download_layout = QVBoxLayout(download_page)
        download_layout.setContentsMargins(0, 0, 0, 0)
        download_layout.setSpacing(8)

        download_overview = QFrame()
        download_overview.setObjectName("taskOverview")
        overview_layout = QHBoxLayout(download_overview)
        overview_layout.setContentsMargins(10, 8, 10, 8)
        overview_layout.setSpacing(16)
        self.download_page_summary = QLabel("任务记录会保留在本机")
        self.download_page_summary.setObjectName("downloadSummary")
        self.download_page_summary.setWordWrap(True)
        overview_layout.addWidget(self.download_page_summary, 1)
        self.task_queue_stat = QLabel("队列 0")
        self.task_success_stat = QLabel("完成 0")
        self.task_failed_stat = QLabel("失败 0")
        self.task_cancelled_stat = QLabel("取消 0")
        self.task_deleted_stat = QLabel("已删除 0")
        for label, tone in (
            (self.task_queue_stat, "neutral"),
            (self.task_success_stat, "success"),
            (self.task_failed_stat, "error"),
            (self.task_cancelled_stat, "warning"),
            (self.task_deleted_stat, "neutral"),
        ):
            label.setObjectName("taskStat")
            label.setProperty("tone", tone)
            label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            label.setMinimumWidth(66)
            overview_layout.addWidget(label)
        download_layout.addWidget(download_overview)

        download_actions = QHBoxLayout()
        download_actions.setSpacing(8)
        self.resume_tasks_button = QPushButton("重试失败 / 继续未完成")
        self.resume_tasks_button.setObjectName("primaryAction")
        self.resume_tasks_button.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_BrowserReload))
        self.resume_tasks_button.setMinimumWidth(184)
        self.resume_tasks_button.setToolTip("将失败、取消和等待继续的任务重新加入下载队列")
        self.open_folder_button = QPushButton("打开保存目录")
        self.open_folder_button.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DirOpenIcon))
        self.open_folder_button.setToolTip("打开当前设置的下载根目录")
        self.open_file_button = QPushButton("定位所选文件")
        self.open_file_button.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_FileDialogContentsView))
        self.open_file_button.setToolTip("在资源管理器中选中下载成功的文件")
        self.clear_completed_button = QPushButton("移除已结束记录")
        self.clear_completed_button.setObjectName("quietDangerAction")
        self.clear_completed_button.setToolTip("仅移除任务记录，不会删除任何本地文件")
        download_actions.addWidget(self.resume_tasks_button)
        download_actions.addStretch(1)
        download_actions.addWidget(self.open_folder_button)
        download_actions.addWidget(self.open_file_button)
        download_actions.addWidget(self.clear_completed_button)
        download_layout.addLayout(download_actions)

        download_splitter = QSplitter(Qt.Orientation.Vertical)
        queue_panel, queue_layout = self._panel("正在下载 / 等待中（右键可单独控制）")
        self.queue_model = QStandardItemModel(self)
        self.queue_model.setHorizontalHeaderLabels(
            ["文件名", "所属文件夹", "已下载 / 预计大小", "进度", "状态", "速度", "剩余时间"]
        )
        self.queue_table = QTableView()
        self.queue_table.setModel(self.queue_model)
        self.queue_table.setAlternatingRowColors(True)
        self.queue_table.setSortingEnabled(True)
        self.queue_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.queue_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.queue_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.queue_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.queue_table.verticalHeader().setVisible(False)
        qheader = self.queue_table.horizontalHeader()
        qheader.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        qheader.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        qheader.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        qheader.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        qheader.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        qheader.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        qheader.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        queue_layout.addWidget(self.queue_table)
        download_splitter.addWidget(queue_panel)

        completed_panel, completed_layout = self._panel("已结束任务（包含历史记录）")
        self.completed_model = QStandardItemModel(self)
        self.completed_model.setHorizontalHeaderLabels(
            ["文件名", "所属文件夹", "已下载 / 预计大小", "进度", "状态", "速度", "剩余时间"]
        )
        self.completed_table = QTableView()
        self.completed_table.setModel(self.completed_model)
        self.completed_table.setAlternatingRowColors(True)
        self.completed_table.setSortingEnabled(True)
        self.completed_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.completed_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.completed_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.completed_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.completed_table.verticalHeader().setVisible(False)
        cheader = self.completed_table.horizontalHeader()
        cheader.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        cheader.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        cheader.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        cheader.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        cheader.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        cheader.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        cheader.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        completed_layout.addWidget(self.completed_table)
        download_splitter.addWidget(completed_panel)
        download_splitter.setSizes([390, 270])
        download_layout.addWidget(download_splitter, 1)
        self.tabs.addTab(download_page, "下载任务")
        layout.addWidget(self.tabs, 1)

        progress_layout = QHBoxLayout()
        self.overall_progress = QProgressBar()
        self.overall_progress.setRange(0, 1000)
        self.overall_progress.setValue(0)
        progress_layout.addWidget(self.overall_progress, 1)
        self.progress_label = QLabel("尚未开始下载")
        self.progress_label.setMinimumWidth(430)
        progress_layout.addWidget(self.progress_label)
        layout.addLayout(progress_layout)

        status_frame = QFrame()
        status_frame.setObjectName("statusBar")
        status_frame.setFrameShape(QFrame.Shape.NoFrame)
        status_layout = QHBoxLayout(status_frame)
        status_layout.setContentsMargins(8, 5, 8, 5)
        self.status_label = QLabel()
        self.selection_label = QLabel("已选择 0 个文件")
        self.selection_label.setObjectName("subtle")
        status_layout.addWidget(self.status_label, 1)
        status_layout.addWidget(self.selection_label)
        layout.addWidget(status_frame)

        self.connect_button.clicked.connect(self.connect_ima)
        self.scan_button.clicked.connect(self.scan_selected)
        self.select_all_button.clicked.connect(lambda: self.set_all_selected(True))
        self.clear_button.clicked.connect(lambda: self.set_all_selected(False))
        self.download_button.clicked.connect(self.download_selected)
        self.pause_button.clicked.connect(self.toggle_pause)
        self.cancel_button.clicked.connect(self.cancel_download)
        self.cancel_scan_button.clicked.connect(self.cancel_scan)
        self.choose_button.clicked.connect(self.choose_destination)
        self.destination_edit.textChanged.connect(lambda: self._set_operation(self.operation, finished="refresh"))
        self.destination_edit.textChanged.connect(self._schedule_file_filter)
        self.open_folder_button.clicked.connect(self.open_download_folder)
        self.open_file_button.clicked.connect(lambda: self.open_selected_file_path())
        self.resume_tasks_button.clicked.connect(self.resume_pending_tasks)
        self.clear_completed_button.clicked.connect(self.clear_completed_tasks)
        self.search_edit.textChanged.connect(self._schedule_file_filter)
        self.filter_scope_combo.currentIndexChanged.connect(self._schedule_file_filter)
        self.filter_type_combo.currentIndexChanged.connect(self._schedule_file_filter)
        self.filter_download_combo.currentIndexChanged.connect(self._schedule_file_filter)
        self.select_results_button.clicked.connect(self._select_filtered_results)
        self.clear_filters_button.clicked.connect(self._clear_file_filters)
        self.queue_table.doubleClicked.connect(lambda index: self.open_selected_file_path(index, self.queue_table))
        self.completed_table.doubleClicked.connect(lambda index: self.open_selected_file_path(index, self.completed_table))
        self.queue_table.customContextMenuRequested.connect(self._show_queue_context_menu)
        self.completed_table.customContextMenuRequested.connect(self._show_completed_context_menu)
        self.knowledge_list.currentRowChanged.connect(self._knowledge_base_changed)
        self.queue_table.selectionModel().selectionChanged.connect(
            lambda _selected, _deselected: self._update_task_action_state(self.queue_table)
        )
        self.completed_table.selectionModel().selectionChanged.connect(
            lambda _selected, _deselected: self._update_task_action_state(self.completed_table)
        )
        self.folder_model.itemChanged.connect(self._folder_check_changed)
        self.file_model.itemChanged.connect(self._file_check_changed)
        self.folder_tree.selectionModel().currentChanged.connect(self._folder_current_changed)
        self.folder_tree.doubleClicked.connect(self._folder_double_clicked)
        self.folder_tree.customContextMenuRequested.connect(self._show_folder_context_menu)
        self.file_table.customContextMenuRequested.connect(self._show_file_context_menu)
        self.file_table.verticalScrollBar().valueChanged.connect(self._queue_visible_permissions)

    @staticmethod
    def _panel(title):
        panel = QFrame()
        panel.setObjectName("cardPanel")
        panel.setFrameShape(QFrame.Shape.NoFrame)
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(12, 10, 12, 12)
        layout.setSpacing(6)
        label = QLabel(title)
        label.setObjectName("panelTitle")
        layout.addWidget(label)
        return panel, layout

    def _legacy_apply_style(self):
        self.setStyleSheet(
            """
            /* ================= 基础画布 ================= */
            QMainWindow, QDialog { background: #f5f6f8; color: #1f2329; }
            QWidget {
                font-family: "Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", sans-serif;
                font-size: 13px;
            }
            QLabel { background: transparent; }

            /* ================= 卡片与容器 ================= */
            QFrame#cardPanel {
                background: #ffffff; border: 1px solid #e5e8ef; border-radius: 10px;
            }
            QFrame#taskOverview, QFrame#statusBar {
                background: #ffffff; border: 1px solid #e5e8ef; border-radius: 10px;
            }
            QLabel#panelTitle {
                font-size: 13px; font-weight: 600; color: #1f2329;
                padding: 2px 2px 8px 2px; border-bottom: 1px solid #f0f1f5;
            }
            QLabel#downloadSummary { color: #4e5969; font-weight: 600; }
            QLabel#subtle { color: #86909c; }
            QLabel#taskStat { font-weight: 600; padding: 4px 12px; border-radius: 7px; }
            QLabel#taskStat[tone="neutral"] { color: #4e5969; background: #f2f3f5; }
            QLabel#taskStat[tone="success"] { color: #067647; background: #e8f7f0; }
            QLabel#taskStat[tone="error"] { color: #b42318; background: #fef0ef; }
            QLabel#taskStat[tone="warning"] { color: #b54708; background: #fdf3e7; }

            /* ================= 按钮 ================= */
            QPushButton {
                min-height: 30px; padding: 3px 14px;
                color: #1f2329; background: #ffffff;
                border: 1px solid #dcdfe6; border-radius: 7px;
            }
            QPushButton:hover { background: #f5f7fa; border-color: #c4cbd6; }
            QPushButton:pressed { background: #e9edf3; }
            QPushButton:focus { border-color: #2563eb; }
            QPushButton:disabled { color: #a9aeb8; background: #f2f3f5; border-color: #e5e6eb; }
            QPushButton#primaryAction { color: #ffffff; background: #2563eb; border-color: #2563eb; }
            QPushButton#primaryAction:hover { background: #1d4ed8; border-color: #1d4ed8; }
            QPushButton#primaryAction:pressed { background: #1e40af; border-color: #1e40af; }
            QPushButton#downloadAction { color: #ffffff; background: #0f766e; border-color: #0f766e; }
            QPushButton#downloadAction:hover { background: #0d655f; border-color: #0d655f; }
            QPushButton#downloadAction:pressed { background: #115e59; border-color: #115e59; }
            QPushButton#dangerAction { color: #b42318; background: #ffffff; border-color: #f2b8b5; }
            QPushButton#dangerAction:hover { background: #fef0ef; border-color: #eba19d; }
            QPushButton#dangerAction:pressed { background: #fee4e2; }
            QPushButton#quietDangerAction { color: #b42318; background: transparent; border-color: transparent; }
            QPushButton#quietDangerAction:hover { background: #fef0ef; border-color: #f2b8b5; }
            QPushButton#quietDangerAction:pressed { background: #fee4e2; }
            QPushButton#primaryAction:disabled,
            QPushButton#downloadAction:disabled,
            QPushButton#dangerAction:disabled,
            QPushButton#quietDangerAction:disabled {
                color: #a9aeb8; background: #f2f3f5; border-color: #e5e6eb;
            }

            /* ================= 输入框与下拉框 ================= */
            QLineEdit, QComboBox {
                min-height: 30px; color: #1f2329; background: #ffffff;
                border: 1px solid #dcdfe6; border-radius: 7px; padding: 0 10px;
                selection-background-color: #bfd7ff; selection-color: #1f2329;
            }
            QLineEdit:hover, QComboBox:hover { border-color: #c4cbd6; }
            QLineEdit:focus, QComboBox:focus { border-color: #2563eb; }
            QLineEdit:disabled, QComboBox:disabled { color: #a9aeb8; background: #f7f8fa; }
            QComboBox { padding-right: 28px; }
            QComboBox::drop-down {
                subcontrol-origin: padding; subcontrol-position: top right;
                width: 26px; border: none; background: transparent;
            }
            QComboBox QAbstractItemView {
                background: #ffffff; border: 1px solid #e5e8ef; border-radius: 7px;
                padding: 4px; outline: none;
                selection-background-color: #e8effd; selection-color: #1f2329;
            }

            /* ================= 选项卡 ================= */
            QTabWidget::pane { border: none; background: transparent; }
            QTabBar::tab {
                padding: 8px 18px; margin-right: 4px;
                color: #4e5969; background: transparent;
                border: 1px solid transparent; border-radius: 7px;
            }
            QTabBar::tab:hover { color: #1f2329; background: #eceef3; }
            QTabBar::tab:selected {
                color: #2563eb; background: #ffffff; border-color: #e5e8ef;
                font-weight: 600;
            }

            /* ================= 列表 / 树 / 表格 ================= */
            QTreeView, QTableView, QListWidget {
                color: #1f2329; background: transparent; alternate-background-color: #f7f8fb;
                border: none; gridline-color: transparent; outline: none;
                selection-background-color: #e8effd; selection-color: #1f2329;
            }
            QTreeView:disabled, QTableView:disabled, QListWidget:disabled { color: #a9aeb8; }
            QTreeView::item, QListWidget::item { padding: 4px 6px; border-radius: 5px; }
            QTableView::item { padding: 5px 6px; border: none; }
            QTreeView::item:hover, QTableView::item:hover, QListWidget::item:hover { background: #f3f6fb; }
            QTreeView::item:selected, QTableView::item:selected, QListWidget::item:selected {
                background: #e8effd; color: #1f2329;
            }
            QHeaderView::section {
                color: #4e5969; background: #f7f8fa;
                padding: 7px 8px; border: none;
                border-right: 1px solid #eef0f4; border-bottom: 1px solid #e5e8ef;
                font-weight: 600;
            }
            QHeaderView::section:last { border-right: none; }

            /* ================= 进度条 ================= */
            QProgressBar {
                min-height: 10px; max-height: 10px;
                border: none; border-radius: 5px; background: #e9ecf2;
                text-align: center; color: transparent; font-size: 9px;
            }
            QProgressBar::chunk { background: #2563eb; border-radius: 5px; }

            /* ================= 滚动条 ================= */
            QScrollBar:vertical { background: transparent; width: 10px; margin: 2px 0 2px 0; }
            QScrollBar::handle:vertical { background: #d4d8e0; min-height: 32px; border-radius: 5px; }
            QScrollBar::handle:vertical:hover { background: #b7bdc9; }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }
            QScrollBar:horizontal { background: transparent; height: 10px; margin: 0 2px 0 2px; }
            QScrollBar::handle:horizontal { background: #d4d8e0; min-width: 32px; border-radius: 5px; }
            QScrollBar::handle:horizontal:hover { background: #b7bdc9; }
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal { background: none; }

            /* ================= 右键菜单 ================= */
            QMenu {
                background: #ffffff; border: 1px solid #e5e8ef; border-radius: 8px; padding: 5px;
            }
            QMenu::item { padding: 6px 24px 6px 20px; border-radius: 5px; color: #1f2329; }
            QMenu::item:selected { background: #e8effd; }
            QMenu::item:disabled { color: #a9aeb8; background: transparent; }
            QMenu::separator { height: 1px; background: #eef0f4; margin: 4px 8px; }
            QMenu::indicator { width: 14px; height: 14px; }

            /* ================= 分隔条与提示 ================= */
            QSplitter::handle { background: transparent; }
            QSplitter::handle:horizontal { width: 8px; }
            QSplitter::handle:vertical { height: 8px; }
            QSplitter::handle:hover { background: #e5e8ef; }
            QToolTip {
                background: #ffffff; color: #1f2329;
                border: 1px solid #dcdfe6; border-radius: 6px; padding: 6px 8px;
            }
            """
        )

    def _legacy_set_operation(self, operation, text=None, finished=None):
        if finished == "connecting":
            self.connect_active = False
        elif finished == "scanning":
            self.scan_active = False
        elif finished == "downloading":
            self.download_active = False
        elif operation == "idle" and finished is None:
            self.connect_active = self.scan_active = self.download_active = False

        if operation == "connecting":
            self.connect_active = True
        elif operation == "scanning":
            self.scan_active = True
        elif operation == "downloading":
            self.download_active = True

        if self.download_active:
            self.operation = "downloading"
        elif self.scan_active:
            self.operation = "scanning"
        elif self.connect_active:
            self.operation = "connecting"
        else:
            self.operation = "idle"

        busy = self.connect_active or self.scan_active or self.download_active
        connected = self.api is not None
        has_records = bool(self.files_by_key)
        has_selection = bool(self.selected_keys)

        self.busy_bar.setVisible(self.connect_active or self.scan_active)
        self.connect_button.setEnabled(not busy)
        self.scan_button.setEnabled(not busy and connected)
        self.select_all_button.setEnabled(not self.connect_active and not self.download_active and has_records)
        self.clear_button.setEnabled(not self.connect_active and not self.download_active and has_records)
        self.download_button.setEnabled(not self.connect_active and not self.download_active and has_selection)
        self.choose_button.setEnabled(not self.connect_active and not self.download_active)
        self.destination_edit.setEnabled(not self.connect_active and not self.download_active)
        self.concurrency_combo.setEnabled(not self.connect_active and not self.download_active)
        self.segment_combo.setEnabled(not self.connect_active and not self.download_active)
        self.duplicate_combo.setEnabled(not self.connect_active and not self.download_active)
        self.knowledge_list.setEnabled(not busy)
        self.folder_tree.setEnabled(not self.connect_active and not self.download_active)
        self.file_table.setEnabled(not self.connect_active and not self.download_active)
        self.select_results_button.setEnabled(not self.connect_active and not self.download_active and has_records)
        self.pause_button.setEnabled(self.download_active)
        self.cancel_button.setEnabled(self.download_active)
        self.cancel_scan_button.setEnabled(self.scan_active)
        self.open_folder_button.setEnabled(bool(self.download_base or self.destination_edit.text().strip()))
        self.resume_tasks_button.setEnabled(
            connected and bool(self.recoverable_keys) and not self.connect_active and not self.download_active
        )
        self.clear_completed_button.setEnabled(self.completed_model.rowCount() > 0 and not self.download_active)
        if not self.download_active:
            self.pause_button.setText("暂停")
        if text:
            self.status_label.setText(text)
        self._update_task_action_state()
        if not busy and self.pending_close:
            QApplication.instance().quit()

    @staticmethod
    def _task_result_from_status(status):
        status = str(status or "")
        if status.startswith(("完成", "已存在", "已跳过")):
            return "completed"
        if status.startswith("本地文件已删除"):
            return "deleted"
        if status.startswith("失败"):
            return "failed"
        if status.startswith("已取消"):
            return "cancelled"
        return "pending"

    @staticmethod
    def _record_to_task(record):
        item = record.get("item") or {}
        media_type = item.get("media_type_info") or {}
        return {
            "key": record.get("key") or MainWindow._file_key(record),
            "source_key": record.get("source_key") or MainWindow._file_key(record),
            "title": record.get("title") or "未命名",
            "path": record.get("path") or "",
            "kb": str(record.get("kb") or ""),
            "item": {
                "media_id": item.get("media_id"),
                "source_path": item.get("source_path"),
                "file_size": item.get("file_size") or 0,
                "media_type_info": {"name": media_type.get("name") or ""},
                "update_time": item.get("update_time") or 0,
                "create_time": item.get("create_time") or 0,
                "md5": item_md5(item),
            },
            "target_path": str(record.get("target_path") or ""),
            "destination_root": str(record.get("destination_root") or ""),
            "duplicate_policy": record.get("duplicate_policy") or "smart",
        }

    @staticmethod
    def _task_to_record(entry):
        item = dict(entry.get("item") or {})
        record = {
            "kind": "file",
            "path": entry.get("path") or "",
            "full_path": entry.get("path") or "",
            "title": export_filename(entry.get("title") or "未命名", item),
            "item": item,
            "kb": str(entry.get("kb") or ""),
            "folder_id": "",
        }
        record["key"] = entry.get("key") or MainWindow._file_key(record)
        record["source_key"] = entry.get("source_key") or MainWindow._file_key(record)
        if entry.get("target_path"):
            record["target_path"] = entry["target_path"]
        if entry.get("destination_root"):
            record["destination_root"] = entry["destination_root"]
        record["duplicate_policy"] = entry.get("duplicate_policy") or "smart"
        record["received_size"] = int(entry.get("received_size") or 0)
        record["expected_size"] = int(entry.get("expected_size") or 0)
        record["deleted_size"] = int(entry.get("deleted_size") or 0)
        return record

    def _persist_task_state(self):
        try:
            entries = sorted(self.task_states.values(), key=lambda value: int(value.get("updated") or 0), reverse=True)
            payload = {"version": 3, "updated": int(time.time()), "tasks": entries}
            TASK_FILE.parent.mkdir(parents=True, exist_ok=True)
            temporary = TASK_FILE.with_suffix(".json.tmp")
            temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2), "utf-8")
            backup = TASK_FILE.with_suffix(".json.bak")
            if TASK_FILE.exists():
                try:
                    previous = json.loads(TASK_FILE.read_text("utf-8"))
                    if isinstance(previous, dict) and isinstance(previous.get("tasks"), list):
                        backup.write_bytes(TASK_FILE.read_bytes())
                except Exception:
                    pass
            os.replace(temporary, TASK_FILE)
        except Exception:
            pass

    def _schedule_task_state_save(self):
        if hasattr(self, "task_save_timer"):
            self.task_save_timer.start(350)
        else:
            self._persist_task_state()

    def _rebuild_completed_source_targets(self):
        index = {}
        for entry in self.task_states.values():
            target = entry.get("target_path")
            source_key = entry.get("source_key")
            if entry.get("result") == "completed" and source_key and target:
                index.setdefault(source_key, set()).add(target)
        self.completed_source_targets = index

    def _legacy_update_task_state(self, key, status):
        record = self.task_records.get(key)
        if not record:
            return
        previous = self.task_states.get(key) or {}
        if previous.get("result") == "completed":
            old_source = previous.get("source_key")
            old_target = previous.get("target_path")
            targets = self.completed_source_targets.get(old_source, set())
            targets.discard(old_target)
            if not targets and old_source:
                self.completed_source_targets.pop(old_source, None)
        entry = dict(previous or self._record_to_task(record))
        entry.update(self._record_to_task(record))
        entry["status"] = status
        entry["result"] = self._task_result_from_status(status)
        entry["updated"] = int(time.time())
        self.task_states[key] = entry
        if entry["result"] == "completed":
            self.recoverable_keys.discard(key)
            source_key = entry.get("source_key")
            target = entry.get("target_path")
            if source_key and target:
                self.completed_source_targets.setdefault(source_key, set()).add(target)
        else:
            if self._task_can_retry(key):
                self.recoverable_keys.add(key)
            else:
                self.recoverable_keys.discard(key)
        if entry["result"] in {"completed", "deleted"}:
            self._refresh_local_download_totals()
        items = self.queue_items.get(key) or self.completed_items.get(key)
        if items:
            self._set_task_row_status(items, status)
        self._refresh_download_summary()
        self._schedule_task_state_save()

    @classmethod
    def _set_task_row_status(cls, items, status):
        if not items or len(items) < 5:
            return
        status = str(status or "")
        result = cls._task_result_from_status(status)
        colors = {
            "completed": "#067647",
            "failed": "#b42318",
            "cancelled": "#b54708",
            "deleted": "#667085",
            "pending": "#475467",
        }
        status_item = items[4]
        status_item.setText(status)
        status_item.setToolTip(status)
        status_item.setForeground(QBrush(QColor(colors[result])))
        font = status_item.font()
        font.setWeight(QFont.Weight.DemiBold if result != "pending" else QFont.Weight.Normal)
        status_item.setFont(font)

    @classmethod
    def _task_row(cls, record, status):
        target_text = str(record.get("target_path") or "").strip()
        target = Path(target_text) if target_text else None
        received = int(record.get("received_size") or 0)
        expected = int(record.get("expected_size") or download_expected_size(record.get("item") or {}))
        if target and target.is_file() and cls._task_result_from_status(status) == "completed":
            received = target.stat().st_size
            expected = expected or received
        size_text = (
            f"已删除（原 {format_size(record.get('deleted_size'))}）"
            if cls._task_result_from_status(status) == "deleted" and record.get("deleted_size")
            else format_transfer_size(received, expected)
        )
        values = (
            record.get("title") or "未命名",
            (record.get("path") or "").lstrip("/") or "知识库根目录",
            size_text,
            "—",
            status,
            "—",
            "—",
        )
        items = [QStandardItem(value) for value in values]
        for item in items:
            item.setEditable(False)
        items[0].setData(record.get("key"), ROLE_KEY)
        items[0].setData(record.get("target_path") or "", ROLE_TARGET)
        items[0].setToolTip(f"{record.get('title') or '未命名'}\n{record.get('target_path') or ''}\n{status}")
        cls._set_task_row_status(items, status)
        return items

    def _legacy_refresh_download_summary(self):
        counts = {"pending": 0, "completed": 0, "failed": 0, "cancelled": 0, "deleted": 0}
        for entry in self.task_states.values():
            result = str(entry.get("result") or "pending")
            counts[result if result in counts else "pending"] += 1
        total = len(self.task_states)
        queue_count = self.queue_model.rowCount()
        if total:
            self.download_page_summary.setText(
                f"共 {total} 条任务记录 · 本地 {self.local_download_count} 个 / "
                f"{format_size(self.local_download_bytes)} · 当前队列 {queue_count} 条 · "
                f"可重试 {len(self.recoverable_keys)} 条"
            )
        else:
            self.download_page_summary.setText("尚无任务记录，下载任务会保留在本机")
        self.task_queue_stat.setText(f"队列 {queue_count}")
        self.task_success_stat.setText(f"完成 {counts['completed']}")
        self.task_failed_stat.setText(f"失败 {counts['failed']}")
        self.task_cancelled_stat.setText(f"取消 {counts['cancelled']}")
        self.task_deleted_stat.setText(f"已删除 {counts['deleted']}")
        self._update_task_action_state()

    def _update_task_action_state(self, source_table=None):
        if source_table is not None:
            self.task_selection_table = source_table
        table = self.task_selection_table
        target = None
        if table is not None:
            index = table.currentIndex()
            if index.isValid():
                key = table.model().item(index.row(), 0).data(ROLE_KEY)
                target = self._task_target_for_key(key) if key else None
        exists = bool(target and target.is_file())
        self.open_file_button.setEnabled(exists)
        self.open_file_button.setToolTip(
            "在资源管理器中选中下载成功的文件"
            if exists
            else "请先选择一条已完成且本地文件仍存在的任务"
        )

    def _legacy_load_task_state(self):
        entries = []
        loaded_from_backup = False
        for candidate in (TASK_FILE, TASK_FILE.with_suffix(".json.bak")):
            if not candidate.exists():
                continue
            try:
                payload = json.loads(candidate.read_text("utf-8"))
                candidate_entries = payload.get("tasks", []) if isinstance(payload, dict) else None
                if not isinstance(candidate_entries, list):
                    continue
                entries = candidate_entries
                loaded_from_backup = candidate != TASK_FILE
                break
            except Exception:
                continue
        for raw in entries:
            if not isinstance(raw, dict):
                continue
            try:
                record = self._task_to_record(raw)
            except Exception:
                continue
            key = record.get("key")
            if not key:
                continue
            entry = dict(raw)
            entry["key"] = key
            entry.setdefault("status", "等待继续")
            entry.setdefault("result", self._task_result_from_status(entry["status"]))
            entry.setdefault("updated", 0)
            self.task_states[key] = entry
            self.task_records[key] = record
            result = entry.get("result")
            status = str(entry.get("status") or "")
            if result != "completed" and self._task_can_retry(key):
                self.recoverable_keys.add(key)
            if result == "pending":
                items = self._task_row(record, f"等待继续（上次：{status}）")
                self.queue_model.appendRow(items)
                self.queue_items[key] = items
            else:
                items = self._task_row(record, status)
                self.completed_model.appendRow(items)
                self.completed_items[key] = items
        recovered_local = self._restore_local_download_records()
        self._rebuild_completed_source_targets()
        self._refresh_local_download_totals()
        self._refresh_download_summary()
        if loaded_from_backup or recovered_local:
            self._persist_task_state()

    def _restore_local_download_records(self):
        known_targets = {
            self._manifest_path_key(entry.get("target_path"))
            for entry in self.task_states.values()
            if str(entry.get("target_path") or "").strip()
        }
        restored = 0
        for saved_path, manifest_entry in self.checksum_manifest.items():
            if not isinstance(manifest_entry, dict):
                continue
            target = Path(saved_path)
            try:
                if not target.is_file():
                    continue
                actual_size = target.stat().st_size
            except OSError:
                continue
            target_key = self._manifest_path_key(target)
            if target_key in known_targets:
                continue
            source_id = str(manifest_entry.get("source_id") or "")
            knowledge_base_id = str(manifest_entry.get("knowledge_base_id") or "")
            media_id = str(manifest_entry.get("media_id") or "")
            if not knowledge_base_id and "|" in source_id:
                knowledge_base_id, _, inferred_media_id = source_id.partition("|")
                media_id = media_id or inferred_media_id
            source_path = str(manifest_entry.get("source_path") or "本地下载记录")
            title = str(manifest_entry.get("source_title") or target.name)
            item = {
                "media_id": media_id,
                "file_size": int(manifest_entry.get("source_size") or actual_size),
                "update_time": manifest_entry.get("source_update_time") or 0,
                "md5": manifest_entry.get("source_md5") or "",
                "media_type": manifest_entry.get("media_type"),
                "media_type_info": {"name": manifest_entry.get("media_type_name") or ""},
            }
            key_digest = hashlib.sha256(target_key.encode("utf-8", "surrogatepass")).hexdigest()[:20]
            key = f"local-record|{key_digest}"
            record = {
                "kind": "file",
                "path": source_path,
                "full_path": source_path,
                "title": title,
                "item": item,
                "kb": knowledge_base_id,
                "folder_id": "",
                "key": key,
                "source_key": source_id or key,
                "target_path": str(target),
                "destination_root": str(manifest_entry.get("destination_root") or target.parent),
                "duplicate_policy": "smart",
                "received_size": actual_size,
                "expected_size": int(manifest_entry.get("size") or actual_size),
            }
            entry = self._record_to_task(record)
            entry.update(
                {
                    "status": "完成：从本地下载清单恢复",
                    "result": "completed",
                    "updated": int(manifest_entry.get("updated") or time.time()),
                    "received_size": actual_size,
                    "expected_size": int(manifest_entry.get("size") or actual_size),
                }
            )
            self.task_records[key] = record
            self.task_states[key] = entry
            items = self._task_row(record, entry["status"])
            self.completed_model.appendRow(items)
            self.completed_items[key] = items
            known_targets.add(target_key)
            restored += 1
        return restored

    def _start_worker(self, operation, function):
        if self.connect_active or self.scan_active or self.download_active:
            return
        self._set_operation(operation)

        def runner():
            try:
                function()
            except Exception as exc:
                self.events.put(("worker_error", (operation, str(exc))))

        threading.Thread(target=runner, name=f"ima-{operation}", daemon=True).start()

    def choose_destination(self):
        selected = QFileDialog.getExistingDirectory(self, "选择下载保存目录", self.destination_edit.text())
        if selected:
            self.destination_edit.setText(selected)

    def connect_ima(self):
        self.connect_cancel_event.clear()
        self._set_operation("connecting", "正在连接已登录的 IMA…")

        def runner():
            try:
                self._connect_worker()
            except Exception as exc:
                self.connection_error_class = type(exc).__name__
                self.connection_error_symbols = re.findall(r"name '([A-Za-z_][A-Za-z_0-9]*)' is not defined|has no attribute '([A-Za-z_][A-Za-z_0-9]*)'", str(exc))
                self.events.put(("worker_error", ("connecting", str(exc))))

        threading.Thread(target=runner, name="ima-connecting", daemon=True).start()

    def _connect_worker(self):
        if not AUTH_FILE.exists() and LEGACY_AUTH_FILE.exists():
            AUTH_FILE.write_bytes(LEGACY_AUTH_FILE.read_bytes())
        force_capture = os.environ.get("IMA_TEST_FORCE_AUTH_CAPTURE") == "1"
        if force_capture:
            previous_auth = AUTH_FILE.read_bytes() if AUTH_FILE.exists() else b""
            AUTH_FILE.unlink(missing_ok=True)
            try:
                self._capture_local_auth()
            except Exception:
                if previous_auth and not AUTH_FILE.exists():
                    AUTH_FILE.write_bytes(previous_auth)
                raise
        elif not AUTH_FILE.exists():
            self._capture_local_auth()
        headers = read_auth(AUTH_FILE)
        detected_proxies = requests.utils.get_environ_proxies(BASE)
        self.connection_proxy_schemes = sorted(detected_proxies)
        expected_proxy = os.environ.get("IMA_TEST_PROXY_SIGNATURE", "")
        self.connection_proxy_matches = not expected_proxy or hashlib.sha256(json.dumps(detected_proxies, sort_keys=True).encode()).hexdigest() == expected_proxy
        api = ImaApi(headers)
        try:
            bases = api.bases(cancel_event=self.connect_cancel_event)
        except Exception as first_error:
            self.connection_transport_error_class = type(first_error).__name__
            pending_errors = [first_error]
            seen_errors = set()
            self.connection_transport_chain = []
            while pending_errors and len(self.connection_transport_chain) < 8:
                error = pending_errors.pop()
                if id(error) in seen_errors:
                    continue
                seen_errors.add(id(error))
                frames = []
                trace = error.__traceback__
                while trace:
                    frames.append({"module": Path(trace.tb_frame.f_code.co_filename).name, "function": trace.tb_frame.f_code.co_name, "line": trace.tb_lineno})
                    trace = trace.tb_next
                self.connection_transport_chain.append({"class": type(error).__name__, "errno": getattr(error, "errno", None), "winerror": getattr(error, "winerror", None), "frames": frames})
                for nested in (getattr(error, "__cause__", None), getattr(error, "reason", None), *getattr(error, "args", ())):
                    if isinstance(nested, BaseException):
                        pending_errors.append(nested)
            self.events.put(("status", f"{friendly_error(first_error)}，正在自动刷新…"))
            previous_auth = AUTH_FILE.read_bytes() if AUTH_FILE.exists() else b""
            AUTH_FILE.unlink(missing_ok=True)
            try:
                self._capture_local_auth()
                headers = read_auth(AUTH_FILE)
                api = ImaApi(headers)
                bases = api.bases(retry_delays=(0, 1), cancel_event=self.connect_cancel_event)
            except Exception:
                if previous_auth and not AUTH_FILE.exists():
                    AUTH_FILE.write_bytes(previous_auth)
                raise
        self.auth_generation += 1
        self.auth_refresh_failure = None
        self.events.put(("connected", (api, bases)))

    def _capture_local_auth(self, cancel_event=None):
        with _IMA_CAPTURE_LOCK:
            return self._capture_local_auth_locked(cancel_event)

    def _capture_local_auth_locked(self, cancel_event=None):
        portable_mitm = HERE / "runtime" / "ima_auth_proxy" / "ima_auth_proxy_v351.exe"
        if not portable_mitm.exists() and not getattr(sys, "frozen", False):
            project = Path(__file__).resolve().parents[1]
            for folder in (project / "build-output/v380/candidate", project / "release/extracted/IMA后台批量下载器-v3.8.0", project / "release/extracted/IMA后台批量下载器-v3.7.0"):
                candidate = folder / "runtime/ima_auth_proxy/ima_auth_proxy_v351.exe"
                if candidate.exists():
                    portable_mitm = candidate
                    break
        legacy_mitm = HERE / "runtime" / "Scripts" / "mitmdump.exe"
        mitm = portable_mitm if portable_mitm.exists() else legacy_mitm
        addon = HERE / "auth_capture.py"
        conf = HERE / "proxyconf-local"
        if not mitm.exists() or not addon.exists():
            raise RuntimeError("连接组件不完整。请完整解压 ZIP 后运行，不能直接在压缩包中启动。")
        if not IMA_EXE.exists():
            raise RuntimeError(f"未找到 IMA 客户端：{IMA_EXE}")
        self.events.put(("status", "正在自动获取本机 IMA 登录状态…"))
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        cancel_event = cancel_event or self.connect_cancel_event
        audit = {
            "attempted": True,
            "initial_root_count": 0,
            "capture_root_count": 0,
            "forced_close_used": False,
            "capture_stopped": False,
            "proxy_released": False,
            "restored_root_count": 0,
            "restored_normal_mode": False,
        }
        self.ima_capture_audit = audit

        def launch_ima_background(extra_args=()):
            startup = None
            if os.name == "nt":
                startup = subprocess.STARTUPINFO()
                startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startup.wShowWindow = 7
            return subprocess.Popen(
                [str(IMA_EXE), "--start-minimized", *extra_args],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                startupinfo=startup,
                creationflags=flags,
            )

        roots_before = _ima_root_pids()
        audit["initial_root_count"] = len(roots_before)
        if roots_before:
            self.events.put(("status", "正在安全切换 IMA 连接模式…"))
            stopped, forced = _stop_ima_gracefully(flags, roots_before)
            audit["forced_close_used"] = audit["forced_close_used"] or forced
            if not stopped:
                raise RuntimeError("无法安全关闭当前 IMA 实例，请退出 IMA 后重试")
            if forced:
                self.events.put(("status", "IMA 响应较慢，已完成兼容关闭…"))

        proxy = None
        capture_process = None
        capture_roots = []
        try:
            proxy = subprocess.Popen(
                [
                    str(mitm),
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    "8899",
                    "--set",
                    f"confdir={conf}",
                    "-s",
                    str(addon),
                ],
                cwd=str(HERE),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            time.sleep(1.5)
            if proxy.poll() is not None:
                raise RuntimeError("本地连接代理启动失败；请确认 8899 端口未被其他程序占用")
            capture_process = launch_ima_background(
                ("--proxy-server=http://127.0.0.1:8899", "--ignore-certificate-errors", "--disable-quic")
            )
            capture_roots = _wait_for_ima_roots(10, capture_process.pid)
            if capture_process.pid not in capture_roots:
                current_roots = _ima_root_pids()
                if len(current_roots) == 1:
                    capture_roots = current_roots
                else:
                    raise RuntimeError("IMA 连接实例启动失败，请确认客户端可以正常打开")
            audit["capture_root_count"] = len(capture_roots)
            validated = False
            last_candidate_mtime = None
            last_validation = 0.0
            for second in range(45):
                if cancel_event.is_set():
                    raise InterruptedError("连接已取消")
                if AUTH_FILE.exists() and AUTH_FILE.stat().st_size > 100:
                    candidate_mtime = AUTH_FILE.stat().st_mtime_ns
                    if candidate_mtime != last_candidate_mtime or time.monotonic() - last_validation >= 3:
                        last_candidate_mtime = candidate_mtime
                        last_validation = time.monotonic()
                        try:
                            candidate = read_auth(AUTH_FILE)
                            ImaApi(candidate).bases(retry_delays=(0,), cancel_event=cancel_event)
                            validated = True
                            break
                        except Exception as exc:
                            if is_auth_error(exc):
                                AUTH_FILE.unlink(missing_ok=True)
                                last_candidate_mtime = None
                self.events.put(("status", f"正在确认 IMA 登录状态… {second + 1}/45 秒"))
                time.sleep(1)
            if not validated:
                raise RuntimeError("未能自动获取 IMA 登录状态。请确认 IMA 客户端已经登录，然后重试。")
        finally:
            if capture_roots:
                try:
                    capture_stopped, capture_forced = _stop_ima_gracefully(flags, capture_roots)
                    audit["capture_stopped"] = capture_stopped
                    audit["forced_close_used"] = audit["forced_close_used"] or capture_forced
                    if not capture_stopped:
                        self.events.put(("status", "代理模式 IMA 未完全退出，已停止自动重复启动"))
                except Exception:
                    pass
            if proxy is not None:
                try:
                    proxy.terminate()
                    proxy.wait(timeout=5)
                except Exception:
                    try:
                        proxy.kill()
                        proxy.wait(timeout=3)
                    except Exception:
                        pass
                audit["proxy_released"] = proxy.poll() is not None
            remaining_roots = _ima_root_pids()
            if not remaining_roots:
                restored = launch_ima_background()
                restored_roots = _wait_for_ima_roots(10, restored.pid)
                final_roots = _ima_root_pids()
                audit["restored_root_count"] = len(final_roots)
                audit["restored_normal_mode"] = len(final_roots) == 1
                if restored.pid not in restored_roots and len(final_roots) != 1:
                    self.events.put(("status", "登录状态已获取，但 IMA 未能自动恢复，请手动打开 IMA"))
            elif len(remaining_roots) > 1:
                audit["restored_root_count"] = len(remaining_roots)
                self.events.put(("status", "检测到多个 IMA 主实例，已停止重复启动"))
            else:
                audit["restored_root_count"] = 1
                audit["restored_normal_mode"] = not bool(set(remaining_roots) & set(capture_roots))

    def _auth_snapshot(self):
        with self.auth_refresh_lock:
            if not self.api:
                raise RuntimeError("尚未连接 IMA")
            return dict(self.api.headers), self.auth_generation

    def _refresh_auth(self, observed_generation, cancel_event, context):
        with self.auth_refresh_lock:
            if self.auth_generation != observed_generation and self.api:
                return dict(self.api.headers), self.auth_generation
            if self.auth_refresh_failure and self.auth_refresh_failure[0] == observed_generation:
                _generation, failed_at, failure_message = self.auth_refresh_failure
                if time.monotonic() - failed_at < 5:
                    raise RuntimeError(failure_message)
                self.auth_refresh_failure = None
            self.events.put(("status", f"{context}所需的登录状态已过期，正在自动恢复…"))
            previous_auth = AUTH_FILE.read_bytes() if AUTH_FILE.exists() else b""
            AUTH_FILE.unlink(missing_ok=True)
            try:
                self._capture_local_auth(cancel_event)
                headers = read_auth(AUTH_FILE)
                api = ImaApi(headers)
                api.bases(retry_delays=(0,), cancel_event=cancel_event)
            except Exception as exc:
                if previous_auth and not AUTH_FILE.exists():
                    AUTH_FILE.write_bytes(previous_auth)
                if not isinstance(exc, InterruptedError):
                    self.auth_refresh_failure = (observed_generation, time.monotonic(), friendly_error(exc))
                raise
            self.api = api
            self.auth_generation += 1
            self.auth_refresh_failure = None
            self.events.put(("status", f"登录状态已恢复，正在继续{context}…"))
            return dict(headers), self.auth_generation

    def _refresh_auth_for_download(self, observed_generation):
        return self._refresh_auth(observed_generation, self.download_cancel_event, "下载")

    def _refresh_auth_for_scan(self, observed_generation):
        return self._refresh_auth(observed_generation, self.scan_cancel_event, "扫描")

    @staticmethod
    def _scan_cache_path():
        return AUTH_DIR / "scan_cache.json"

    @classmethod
    def _read_scan_cache(cls):
        cache_path = cls._scan_cache_path()
        for candidate in (cache_path, cache_path.with_suffix(".json.bak")):
            if not candidate.exists():
                continue
            try:
                payload = json.loads(candidate.read_text("utf-8"))
                if isinstance(payload, dict) and isinstance(payload.get("knowledge_bases"), dict):
                    return payload
            except Exception:
                continue
        return {"version": 1, "updated": 0, "knowledge_bases": {}}

    def _write_scan_cache(self):
        cache_path = self._scan_cache_path()
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = cache_path.with_suffix(".json.tmp")
        self.scan_cache["version"] = 1
        self.scan_cache["updated"] = int(time.time())
        temporary.write_text(json.dumps(self.scan_cache, ensure_ascii=False, indent=2), "utf-8")
        backup = cache_path.with_suffix(".json.bak")
        if cache_path.exists():
            try:
                previous = json.loads(cache_path.read_text("utf-8"))
                if isinstance(previous, dict) and isinstance(previous.get("knowledge_bases"), dict):
                    backup.write_bytes(cache_path.read_bytes())
            except Exception:
                pass
        os.replace(temporary, cache_path)

    @staticmethod
    def _knowledge_base_id(base):
        return str(base.get("knowledge_base_id") or base.get("base_id") or base.get("id") or "")

    @staticmethod
    def _cache_record(record):
        item = record.get("item") or {}
        media_type_info = item.get("media_type_info") or {}
        cached_item = {
            "media_id": item.get("media_id"),
            "source_path": item.get("source_path"),
            "file_size": int(item.get("file_size") or 0),
            "media_type": item.get("media_type"),
            "media_type_info": {"name": str(media_type_info.get("name") or "")},
            "update_time": item.get("update_time") or 0,
            "create_time": item.get("create_time") or 0,
            "md5": item_md5(item),
        }
        return {
            "kind": "folder" if record.get("kind") == "folder" else "file",
            "path": str(record.get("path") or ""),
            "full_path": str(record.get("full_path") or ""),
            "title": str(record.get("title") or "未命名"),
            "item": cached_item,
            "kb": str(record.get("kb") or ""),
            "folder_id": str(record.get("folder_id") or ""),
        }

    def _save_current_scan_cache(self, records, cancelled=False, failures=None):
        knowledge_base_id = self.current_scan_kb_id
        if not knowledge_base_id:
            return False
        safe_records = [self._cache_record(record) for record in records if isinstance(record, dict)]
        entry = {
            "updated": int(time.time()),
            "complete": not cancelled and not failures,
            "records": safe_records,
            "direct_scanned_paths": sorted(self.direct_scanned_paths),
            "scanned_paths": sorted(self.scanned_paths),
        }
        self.scan_cache.setdefault("knowledge_bases", {})[knowledge_base_id] = entry
        self._write_scan_cache()
        self.current_scan_cache_updated = entry["updated"]
        self.scan_button.setText("刷新所选知识库")
        return True

    def _restore_scan_cache_entry(self, knowledge_base_id):
        entry = (self.scan_cache.get("knowledge_bases") or {}).get(knowledge_base_id) or {}
        records = entry.get("records")
        if not isinstance(records, list) or not records:
            return 0
        restored = [record for record in records if isinstance(record, dict)]
        self._populate_scan(restored)
        self.direct_scanned_paths = set(entry.get("direct_scanned_paths") or [])
        self.scanned_paths = set(entry.get("scanned_paths") or [])
        for path in self.direct_scanned_paths:
            status_item = self.folder_status_items.get(path)
            if status_item:
                status_item.setText("当前层已缓存")
        for path in self.scanned_paths:
            status_item = self.folder_status_items.get(path)
            if status_item:
                status_item.setText("已从缓存恢复")
        root_status = self.folder_status_items.get("")
        if root_status:
            root_status.setText("完整缓存" if entry.get("complete") else "部分缓存")
        self.current_scan_cache_updated = int(entry.get("updated") or 0)
        self.scan_button.setText("刷新所选知识库")
        return len(restored)

    def _knowledge_base_changed(self, index):
        if index < 0 or index >= len(self.bases_data) or self.scan_active:
            return
        knowledge_base_id = self._knowledge_base_id(self.bases_data[index])
        self.current_scan_kb_id = knowledge_base_id
        restored = self._restore_scan_cache_entry(knowledge_base_id)
        if restored:
            files = len(self.files_by_key)
            stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(self.current_scan_cache_updated))
            self.status_label.setText(f"已恢复上次扫描缓存：{files} 个文件 · {stamp}")
            return
        self._clear_scan_models()
        root_status = self.folder_status_items.get("")
        if root_status:
            root_status.setText("尚未扫描")
        self.file_summary.setText("尚无扫描记录")
        self.scan_button.setText("扫描所选知识库")

    def scan_selected(self):
        if not self.api:
            QMessageBox.information(self, "提示", "请先连接 IMA。")
            return
        index = self.knowledge_list.currentRow()
        if index < 0:
            QMessageBox.information(self, "提示", "请先选择一个知识库。")
            return
        base = self.bases_data[index]
        self.current_scan_kb_id = self._knowledge_base_id(base)
        self._clear_scan_models()
        self.scan_cancel_event.clear()
        self.scan_generation += 1
        self.scan_priority_queue = queue.Queue()
        generation = self.scan_generation
        self._set_operation("scanning", "正在扫描所选知识库…")

        def runner():
            try:
                self._scan_worker(base, generation)
            except Exception as exc:
                self.events.put(("worker_error", ("scanning", str(exc))))

        threading.Thread(target=runner, name="ima-scanning", daemon=True).start()

    def _scan_worker(self, base, generation):
        knowledge_base_id = str(base.get("knowledge_base_id") or base.get("base_id") or base.get("id"))
        found = []
        pending = {}
        queued = {}
        started_paths = set()
        priority_paths = set()
        sequence = 0
        parent_of = {"": None}
        unfinished_children = {}
        direct_done = set()
        failures = []

        def fetch(job):
            folder_id, path = job
            _headers, observed_generation = self._auth_snapshot()
            try:
                items = list(self.api.children(knowledge_base_id, folder_id, self.scan_cancel_event))
            except Exception as exc:
                if not is_auth_error(exc):
                    raise
                self._refresh_auth_for_scan(observed_generation)
                items = list(self.api.children(knowledge_base_id, folder_id, self.scan_cancel_event))
            return job, items

        def mark_complete(path):
            self.events.put(("scan_folder_complete", path))
            parent = parent_of.get(path)
            if parent is None:
                return
            unfinished_children.setdefault(parent, set()).discard(path)
            if parent in direct_done and not unfinished_children.get(parent):
                mark_complete(parent)

        def mark_failed(path, error):
            failures.append((path, friendly_error(error)))
            self.events.put(("scan_folder_failed", (path, friendly_error(error))))
            parent = parent_of.get(path)
            if parent is None:
                return
            unfinished_children.setdefault(parent, set()).discard(path)
            if parent in direct_done and not unfinished_children.get(parent):
                mark_complete(parent)

        def enqueue(folder_id, path, record=None):
            nonlocal sequence
            if path in started_paths or path in queued:
                return
            sequence += 1
            queued[path] = (folder_id, record, sequence)

        def drain_priority_requests():
            while True:
                try:
                    request_generation, path = self.scan_priority_queue.get_nowait()
                except queue.Empty:
                    break
                if request_generation == generation:
                    priority_paths.add(path)

        def pop_next():
            drain_priority_requests()
            requested = [path for path in queued if path in priority_paths]
            if requested:
                path = max(requested, key=lambda value: value.count("/"))
                priority_paths.discard(path)
            else:
                path = max(
                    queued,
                    key=lambda value: (
                        value == "",
                        folder_scan_key(queued[value][1]) if queued[value][1] else (True, (), 0, 0, ""),
                        -queued[value][2],
                    ),
                )
            folder_id, record, _ = queued.pop(path)
            return folder_id, path

        def fill_slots(pool):
            while len(pending) < 5 and queued and not self.scan_cancel_event.is_set():
                folder_id, path = pop_next()
                started_paths.add(path)
                job = (folder_id, path)
                pending[pool.submit(fetch, job)] = job

        pool = ThreadPoolExecutor(max_workers=5, thread_name_prefix="ima-full-scan")
        try:
            enqueue(knowledge_base_id, "")
            fill_slots(pool)
            while (pending or queued) and not self.scan_cancel_event.is_set():
                drain_priority_requests()
                fill_slots(pool)
                if not pending:
                    continue
                done, _ = wait(tuple(pending), timeout=0.1, return_when=FIRST_COMPLETED)
                for future in done:
                    _folder_id, parent_path = pending.pop(future, ("", ""))
                    try:
                        (_, parent_path), items = future.result()
                    except InterruptedError as exc:
                        if not self.scan_cancel_event.is_set():
                            mark_failed(parent_path, exc)
                        continue
                    except Exception as exc:
                        mark_failed(parent_path, exc)
                        continue
                    batch = self._records(items, parent_path, knowledge_base_id)
                    folders = sorted((record for record in batch if record["kind"] == "folder"), key=folder_scan_key, reverse=True)
                    files = sorted((record for record in batch if record["kind"] == "file"), key=record_update_key, reverse=True)
                    batch = folders + files
                    found.extend(batch)
                    direct_done.add(parent_path)
                    child_paths = []
                    for record in folders:
                        if self.scan_cancel_event.is_set():
                            break
                        child_path = record["full_path"]
                        parent_of[child_path] = parent_path
                        child_paths.append(child_path)
                        enqueue(record["folder_id"], child_path, record)
                    unfinished_children[parent_path] = set(child_paths)
                    self.events.put(("scan_batch", (parent_path, batch)))
                    self.events.put(("scan_progress", (len(found), len(pending) + len(queued))))
                    if not child_paths:
                        mark_complete(parent_path)
            if self.scan_cancel_event.is_set():
                for future in pending:
                    future.cancel()
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
        self.events.put(("scan_done", (found, self.scan_cancel_event.is_set(), failures)))

    @staticmethod
    def _records(items, parent_path, knowledge_base_id):
        result = []
        used_folder_names = set()
        for item in items:
            folder_info = item.get("folder_info") or {}
            raw_title = item.get("title") or folder_info.get("name") or folder_info.get("folder_name") or item.get("name")
            folder_id = folder_info.get("folder_id")
            is_folder = bool(folder_id or str(item.get("media_id", "")).startswith("folder_"))
            title = safe_name(raw_title) if is_folder else export_filename(raw_title, item)
            if is_folder:
                base_title = title
                number = 2
                normalized = unicodedata.normalize("NFKC", title).casefold()
                while normalized in used_folder_names:
                    suffix = f" ({number})"
                    title = f"{base_title[: max(1, 180 - len(suffix))]}{suffix}"
                    normalized = unicodedata.normalize("NFKC", title).casefold()
                    number += 1
                used_folder_names.add(normalized)
            full_path = parent_path.rstrip("/") + "/" + title if is_folder else parent_path
            result.append(
                {
                    "kind": "folder" if is_folder else "file",
                    "path": parent_path,
                    "full_path": full_path,
                    "title": title,
                    "item": item,
                    "kb": knowledge_base_id,
                    "folder_id": folder_id or item.get("media_id") if is_folder else "",
                }
            )
        return result

    @staticmethod
    def _permission_display(entry):
        state = (entry or {}).get("state")
        if state == "allowed":
            return "可下载"
        if state == "denied":
            return "不可下载"
        if state == "checking":
            return "检测中…"
        if state == "error":
            return "暂时无法检测"
        return "待检测"

    def _valid_permission_cache(self, key):
        entry = self.permission_cache.get(key) or {}
        if not entry:
            return None
        if int(entry.get("auth_generation", -1)) != self.auth_generation:
            return None
        ttl = 15 if entry.get("state") == "error" else 300
        if time.time() - float(entry.get("checked_at") or 0) > ttl:
            return None
        return entry

    def _queue_permission_checks(self, keys):
        if not self.api or self.download_active:
            return
        generation = self.permission_generation
        auth_generation = self.auth_generation
        for key in keys:
            record = self.files_by_key.get(key)
            if not record or not (record.get("item") or {}).get("media_id"):
                continue
            cached = self._valid_permission_cache(key)
            if cached:
                record["export_allowed"] = cached.get("allowed")
                record["permission_reason"] = cached.get("reason") or ""
                self._apply_permission_to_visible_item(key, cached)
                continue
            token = (generation, auth_generation, key)
            with self.permission_pending_lock:
                if token in self.permission_pending:
                    continue
                self.permission_pending.add(token)
            checking = {"state": "checking", "allowed": None, "reason": "正在向 IMA 检测导出权限"}
            self._apply_permission_to_visible_item(key, checking)
            self.permission_queue.put(
                (
                    generation,
                    auth_generation,
                    key,
                    str(record.get("kb") or ""),
                    dict(record.get("item") or {}),
                )
            )

    def _queue_visible_permissions(self, *_args):
        if not self.api or self.file_model.rowCount() <= 0:
            return
        first = self.file_table.rowAt(0)
        last = self.file_table.rowAt(max(0, self.file_table.viewport().height() - 1))
        if first < 0:
            first = 0
        if last < first:
            last = min(self.file_model.rowCount() - 1, first + 30)
        first = max(0, first - 10)
        last = min(self.file_model.rowCount() - 1, last + 20)
        keys = []
        for row in range(first, last + 1):
            item = self.file_model.item(row, 0)
            if item and item.data(ROLE_KEY):
                keys.append(item.data(ROLE_KEY))
        self._queue_permission_checks(keys)

    def _apply_permission_to_visible_item(self, key, entry):
        item = self.current_permission_items.get(key)
        if not item:
            return
        item.setText(self._permission_display(entry))
        item.setToolTip((entry or {}).get("reason") or "")

    def _permission_worker(self):
        while True:
            generation, auth_generation, key, knowledge_base_id, item = self.permission_queue.get()
            token = (generation, auth_generation, key)
            if generation != self.permission_generation:
                with self.permission_pending_lock:
                    self.permission_pending.discard(token)
                continue
            if auth_generation != self.auth_generation:
                with self.permission_pending_lock:
                    self.permission_pending.discard(token)
                    new_token = (generation, self.auth_generation, key)
                    if new_token in self.permission_pending:
                        continue
                    self.permission_pending.add(new_token)
                self.permission_queue.put(
                    (generation, self.auth_generation, key, knowledge_base_id, item)
                )
                continue
            if self.download_active or self.connect_active:
                time.sleep(0.35)
                self.permission_queue.put(
                    (generation, auth_generation, key, knowledge_base_id, item)
                )
                continue
            client = None
            try:
                headers, current_auth_generation = self._auth_snapshot()
                if current_auth_generation != auth_generation:
                    with self.permission_pending_lock:
                        self.permission_pending.discard(token)
                        new_token = (generation, current_auth_generation, key)
                        if new_token in self.permission_pending:
                            continue
                        self.permission_pending.add(new_token)
                    self.permission_queue.put(
                        (generation, current_auth_generation, key, knowledge_base_id, item)
                    )
                    continue
                client = ImaApi(headers)
                details = client.media_permission_details(knowledge_base_id, item)
                if details.get("allowed") is True:
                    state = "allowed"
                elif details.get("allowed") is False:
                    state = "denied"
                else:
                    state = "error"
                result = {
                    "state": state,
                    "allowed": details.get("allowed"),
                    "action": details.get("action"),
                    "reason": details.get("reason") or "",
                    "checked_at": time.time(),
                    "auth_generation": auth_generation,
                }
            except Exception as exc:
                result = {
                    "state": "error",
                    "allowed": None,
                    "action": None,
                    "reason": friendly_error(exc),
                    "checked_at": time.time(),
                    "auth_generation": auth_generation,
                }
            finally:
                if client is not None:
                    client.s.close()
            self.events.put(
                ("permission_result", (generation, auth_generation, key, result))
            )

    def _clear_scan_models(self):
        self.permission_generation += 1
        with self.permission_pending_lock:
            self.permission_pending.clear()
        self._changing_checks = True
        self.folder_model.removeRows(0, self.folder_model.rowCount())
        self.file_model.removeRows(0, self.file_model.rowCount())
        self.scan_records = []
        self.folder_records = {}
        self.folder_items = {}
        self.folder_status_items = {}
        self.folder_file_keys = {}
        self.files_by_path = {}
        self.files_by_key = {}
        self.selected_keys.clear()
        self.selection_intents = {}
        self.direct_scanned_paths = set()
        self.scanned_paths = set()
        self.current_file_rows = {}
        self.current_permission_items = {}
        self.current_folder_path = ""
        self.selection_label.setText("已选择 0 个文件")
        self.file_summary.setText("正在扫描…")

        root_item = QStandardItem("全部文件")
        root_item.setEditable(False)
        root_item.setCheckable(True)
        root_item.setData("", ROLE_PATH)
        root_status = QStandardItem("扫描中")
        root_status.setEditable(False)
        self.folder_model.appendRow([root_item, root_status])
        self.folder_items[""] = root_item
        self.folder_status_items[""] = root_status
        self.folder_file_keys[""] = set()
        self.folder_tree.setCurrentIndex(root_item.index())
        self._changing_checks = False

    def _append_scan_batch(self, records, completed_path=None):
        if completed_path is not None:
            self.direct_scanned_paths.add(completed_path)
            status_item = self.folder_status_items.get(completed_path)
            if status_item:
                status_item.setText("当前层已读取")
        if not records:
            self._update_selection_feedback()
            return
        self.scan_records.extend(records)
        changed_file_paths = set()
        self._changing_checks = True
        try:
            for record in records:
                if record["kind"] == "folder":
                    path = record["full_path"]
                    if path in self.folder_records:
                        continue
                    self.folder_records[path] = record
                    self.folder_file_keys.setdefault(path, set())
                    item = QStandardItem(record["title"])
                    item.setEditable(False)
                    item.setCheckable(True)
                    item.setData(path, ROLE_PATH)
                    parent_path = path.rsplit("/", 1)[0] if "/" in path else ""
                    parent = self.folder_items.get(parent_path, self.folder_items.get(""))
                    status = QStandardItem("等待读取")
                    status.setEditable(False)
                    new_key = folder_scan_key(record)
                    insert_at = parent.rowCount()
                    for row in range(parent.rowCount()):
                        sibling = parent.child(row, 0)
                        sibling_record = self.folder_records.get(sibling.data(ROLE_PATH)) if sibling else None
                        if sibling_record and folder_scan_key(sibling_record) < new_key:
                            insert_at = row
                            break
                    parent.insertRow(insert_at, [item, status])
                    self.folder_items[path] = item
                    self.folder_status_items[path] = status
                    continue

                key = self._file_key(record)
                if key in self.files_by_key:
                    continue
                record["key"] = key
                self.files_by_key[key] = record
                self.files_by_path.setdefault(record["path"], []).append(record)
                changed_file_paths.add(record["path"])
                self.folder_file_keys.setdefault("", set()).add(key)
                intent = self._selection_intent_for_path(record["path"])
                if intent is True:
                    self.selected_keys.add(key)
                elif intent is False:
                    self.selected_keys.discard(key)
                path = record["path"].rstrip("/")
                while path:
                    self.folder_file_keys.setdefault(path, set()).add(key)
                    path = path.rsplit("/", 1)[0] if "/" in path else ""
        finally:
            self._changing_checks = False

        if self.current_folder_path in changed_file_paths:
            self._refresh_file_table(self.current_folder_path)
        elif changed_file_paths and self.filter_scope_combo.currentData() == "all":
            self._schedule_file_filter()
        self._refresh_all_check_states()
        self._update_selection_feedback()

    def _mark_folder_complete(self, path):
        self.scanned_paths.add(path)
        status_item = self.folder_status_items.get(path)
        if status_item:
            status_item.setText("已完整读取")

    def _populate_scan(self, records):
        self._clear_scan_models()
        self._append_scan_batch(records)
        self.folder_tree.expandToDepth(0)
        self.folder_tree.setCurrentIndex(self.folder_items[""].index())
        self._refresh_file_table("")
        self._refresh_all_check_states()
        self._update_selection_feedback()

    @staticmethod
    def _file_key(record):
        item = record["item"]
        identity = item.get("media_id") or item.get("source_path") or f'{record["path"]}/{record["title"]}'
        return f'{record["kb"]}|{identity}'

    def _folder_current_changed(self, current, _previous):
        current = current.siblingAtColumn(0)
        item = self.folder_model.itemFromIndex(current)
        if item:
            self.current_folder_path = item.data(ROLE_PATH) or ""
            self._refresh_file_table(self.current_folder_path)

    def _folder_double_clicked(self, index):
        index = index.siblingAtColumn(0)
        item = self.folder_model.itemFromIndex(index)
        if not item:
            return
        path = item.data(ROLE_PATH) or ""
        self.folder_tree.setCurrentIndex(index)
        self.folder_tree.expand(index)
        self._refresh_file_table(path)
        if self.scan_active and path not in self.direct_scanned_paths:
            status = self.folder_status_items.get(path)
            if status:
                status.setText("正在优先读取")
            self.scan_priority_queue.put((self.scan_generation, path))
            self.status_label.setText(f"已优先安排读取：{item.text()}")

    def _show_file_context_menu(self, position):
        index = self.file_table.indexAt(position)
        if not index.isValid():
            return
        selected_rows = {selected.row() for selected in self.file_table.selectionModel().selectedRows(0)}
        if index.row() not in selected_rows:
            self.file_table.clearSelection()
            self.file_table.selectRow(index.row())
            self.file_table.setCurrentIndex(index)
        keys = {
            self.file_model.item(selected.row(), 0).data(ROLE_KEY)
            for selected in self.file_table.selectionModel().selectedRows(0)
        }
        keys.discard(None)
        menu = QMenu(self)
        action = menu.addAction(f"下载选中文件（{len(keys)}）")
        action.setEnabled(bool(keys) and not self.download_active and not self.connect_active)
        chosen = menu.exec(self.file_table.viewport().mapToGlobal(position))
        if chosen == action:
            self._start_download_for_keys(keys)

    def _show_folder_context_menu(self, position):
        index = self.folder_tree.indexAt(position)
        if not index.isValid():
            return
        index = index.siblingAtColumn(0)
        self.folder_tree.setCurrentIndex(index)
        item = self.folder_model.itemFromIndex(index)
        if not item:
            return
        path = item.data(ROLE_PATH) or ""
        keys = set(self._descendant_file_keys(path))
        menu = QMenu(self)
        action = menu.addAction(f"下载此文件夹已扫描文件（{len(keys)}）")
        action.setEnabled(bool(keys) and not self.download_active and not self.connect_active)
        if not keys:
            message = "文件夹内无文件" if path in self.scanned_paths else "尚未读取到文件"
            empty_action = menu.addAction(message)
            empty_action.setEnabled(False)
        chosen = menu.exec(self.folder_tree.viewport().mapToGlobal(position))
        if chosen == action:
            self._start_download_for_keys(keys)

    def _task_target_for_key(self, key):
        for source in (self.task_records.get(key), self.task_states.get(key)):
            target = str((source or {}).get("target_path") or "").strip()
            if target:
                return Path(target)
        return None

    def _legacy_task_can_retry(self, key):
        record = self.task_records.get(key) or {}
        item = record.get("item") or {}
        return bool(record.get("kb") and item.get("media_id"))

    def _show_queue_context_menu(self, position):
        index = self.queue_table.indexAt(position)
        if not index.isValid():
            return
        selected_rows = {selected.row() for selected in self.queue_table.selectionModel().selectedRows(0)}
        if index.row() not in selected_rows:
            self.queue_table.clearSelection()
            self.queue_table.selectRow(index.row())
            self.queue_table.setCurrentIndex(index)
        selected = self.queue_table.selectionModel().selectedRows(0)
        keys = {
            self.queue_model.item(selected_index.row(), 0).data(ROLE_KEY)
            for selected_index in selected
        }
        keys.discard(None)
        if not keys:
            return
        controls = {key: self.task_controls.get(key) or {} for key in keys}
        paused = {key for key, control in controls.items() if (control.get("pause") or threading.Event()).is_set()}
        cancellable = {
            key for key, control in controls.items() if not (control.get("cancel") or threading.Event()).is_set()
        }
        primary_key = self.queue_model.item(index.row(), 0).data(ROLE_KEY)
        target = self._task_target_for_key(primary_key)

        menu = QMenu(self)
        pause_action = menu.addAction("暂停所选任务" if len(keys) > 1 else "暂停此任务")
        pause_action.setEnabled(bool(keys - paused) and self.download_active)
        resume_action = menu.addAction("继续所选任务" if len(keys) > 1 else "继续此任务")
        resume_action.setEnabled(bool(paused) and self.download_active)
        priority_action = menu.addAction("优先下载所选" if len(keys) > 1 else "设为优先下载")
        priority_action.setEnabled(bool(keys) and self.download_active)
        cancel_action = menu.addAction("取消所选任务" if len(keys) > 1 else "取消此任务")
        cancel_action.setEnabled(bool(cancellable) and self.download_active)
        menu.addSeparator()
        reveal_action = menu.addAction("打开文件所在位置")
        reveal_action.setEnabled(bool(target))

        chosen = menu.exec(self.queue_table.viewport().mapToGlobal(position))
        if chosen == pause_action:
            self.pause_task_keys(keys)
        elif chosen == resume_action:
            self.resume_task_keys(keys)
        elif chosen == priority_action:
            self.prioritize_task_keys(keys)
        elif chosen == cancel_action:
            self.cancel_task_keys(keys)
        elif chosen == reveal_action:
            self.open_task_file_location(primary_key)

    def pause_task_keys(self, keys):
        changed = 0
        for key in keys:
            control = self.task_controls.get(key)
            state = self.task_states.get(key) or {}
            if (
                key not in self.queue_items
                or state.get("result") != "pending"
                or not control
                or control["cancel"].is_set()
                or control["pause"].is_set()
            ):
                continue
            control["pause"].set()
            changed += 1
            items = self.queue_items.get(key)
            if items:
                items[4].setText("已暂停，断点已保留")
            self._update_task_state(key, "已暂停，断点已保留")
        if changed:
            self.status_label.setText(f"已暂停 {changed} 个任务；其他任务继续下载")
        return changed

    def resume_task_keys(self, keys):
        if self.pause_event.is_set():
            self.status_label.setText("当前整批暂停，请先点击“全部继续”，再单独控制任务。")
            return False
        if not self.download_active and not any(key in self.task_controls for key in keys):
            return self.retry_completed_tasks(keys)
        changed = 0
        for key in keys:
            control = self.task_controls.get(key)
            state = self.task_states.get(key) or {}
            if (
                key not in self.queue_items
                or state.get("result") != "pending"
                or not control
                or control["cancel"].is_set()
                or not control["pause"].is_set()
            ):
                continue
            control["pause"].clear()
            changed += 1
            items = self.queue_items.get(key)
            if items:
                items[4].setText("等待继续")
                items[5].setText("—")
                items[6].setText("—")
            self._update_task_state(key, "等待继续")
        if changed:
            self.status_label.setText(f"已继续 {changed} 个任务")
        return changed

    def cancel_task_keys(self, keys):
        if not self.download_active and not any(key in self.task_controls for key in keys):
            selected = set(keys) & set(self.queue_items)
            for key in selected:
                control = self.task_controls.get(key)
                if control:
                    control["cancel"].set()
                    control["pause"].clear()
                self._update_task_state(key, "已取消，断点已保留", lifecycle="cancelled")
                self._move_task_to_completed(key, "已取消，断点已保留")
            return len(selected)
        changed = 0
        for key in keys:
            control = self.task_controls.get(key)
            state = self.task_states.get(key) or {}
            if (
                key not in self.queue_items
                or state.get("result") != "pending"
                or not control
                or control["cancel"].is_set()
            ):
                continue
            control["cancel"].set()
            control["pause"].clear()
            changed += 1
            items = self.queue_items.get(key)
            if items:
                items[4].setText("正在安全取消…")
            self._update_task_state(key, "正在安全取消…")
        if changed:
            self.status_label.setText(f"正在取消 {changed} 个任务；其他任务不受影响")
        return changed

    def prioritize_task_keys(self, keys):
        keys = {
            key
            for key in keys
            if key in self.queue_items and (self.task_states.get(key) or {}).get("result") == "pending"
        }
        if not keys:
            return 0
        batches = getattr(self, "_queued_batches", None)
        if batches:
            ordered = [sorted(batch, key=lambda record: record["key"] not in keys) for batch in batches]
            ordered.sort(key=lambda batch: not any(record["key"] in keys for record in batch))
            batches.clear()
            batches.extend(ordered)
        self.download_command_queue.put(("priority", tuple(keys)))
        for key in keys:
            items = self.queue_items.get(key)
            if items and items[4].text() in {"等待中", "等待继续"}:
                items[4].setText("优先等待")
                self._update_task_state(key, "优先等待", lifecycle="queued", stage="planned")
        self.status_label.setText(f"已将 {len(keys)} 个任务设为优先")
        return len(keys)

    def _show_completed_context_menu(self, position):
        index = self.completed_table.indexAt(position)
        if not index.isValid():
            return
        selected_rows = {selected.row() for selected in self.completed_table.selectionModel().selectedRows(0)}
        if index.row() not in selected_rows:
            self.completed_table.clearSelection()
            self.completed_table.selectRow(index.row())
            self.completed_table.setCurrentIndex(index)
        selected = self.completed_table.selectionModel().selectedRows(0)
        keys = {
            self.completed_model.item(selected_index.row(), 0).data(ROLE_KEY)
            for selected_index in selected
        }
        keys.discard(None)
        if not keys:
            return
        primary_key = self.completed_model.item(index.row(), 0).data(ROLE_KEY)
        target = self._task_target_for_key(primary_key)
        file_exists = bool(target and target.is_file())
        existing_file_keys = {
            key for key in keys if (self._task_target_for_key(key) or Path()).is_file()
        }
        retryable_keys = {key for key in keys if self._task_can_retry(key)}
        results = {(self.task_states.get(key) or {}).get("result") for key in retryable_keys}

        menu = QMenu(self)
        open_action = menu.addAction("打开文件")
        open_action.setEnabled(file_exists)
        reveal_action = menu.addAction("打开文件所在位置")
        reveal_action.setEnabled(file_exists)
        delete_file_action = menu.addAction(
            self.style().standardIcon(QStyle.StandardPixmap.SP_TrashIcon),
            "永久删除本地文件" if len(existing_file_keys) <= 1 else f"永久删除所选本地文件（{len(existing_file_keys)}）",
        )
        delete_file_action.setEnabled(bool(existing_file_keys) and not self.download_active)
        menu.addSeparator()
        copy_path_action = menu.addAction("复制完整路径")
        copy_path_action.setEnabled(target is not None)
        copy_name_action = menu.addAction("复制文件名")
        copy_name_action.setEnabled(target is not None)
        menu.addSeparator()
        if len(keys) == 1 and results == {"completed"}:
            retry_text = "重新下载"
        elif len(keys) == 1:
            retry_text = "重试任务"
        else:
            retry_text = f"重新下载 / 重试所选任务（{len(retryable_keys)}）"
        retry_action = menu.addAction(retry_text)
        retry_action.setEnabled(
            bool(retryable_keys)
            and self.api is not None
            and not self.connect_active
            and not self.download_active
        )
        menu.addSeparator()
        remove_action = menu.addAction(
            "从列表移除（不删除文件）" if len(keys) == 1 else f"从列表移除所选记录（{len(keys)}，不删除文件）"
        )
        remove_action.setEnabled(not self.download_active)

        chosen = menu.exec(self.completed_table.viewport().mapToGlobal(position))
        if chosen == open_action:
            self.open_task_file(primary_key)
        elif chosen == reveal_action:
            self.open_task_file_location(primary_key)
        elif chosen == delete_file_action:
            self.confirm_delete_local_files(existing_file_keys)
        elif chosen == copy_path_action:
            self.copy_task_path(primary_key)
        elif chosen == copy_name_action:
            self.copy_task_filename(primary_key)
        elif chosen == retry_action:
            self.retry_completed_tasks(retryable_keys)
        elif chosen == remove_action:
            self.confirm_remove_completed_records(keys)

    def _schedule_file_filter(self, *_args):
        if hasattr(self, "filter_timer"):
            self.filter_timer.start(160)

    def _clear_file_filters(self):
        self.search_edit.clear()
        self.filter_scope_combo.setCurrentIndex(0)
        self.filter_type_combo.setCurrentIndex(0)
        self.filter_download_combo.setCurrentIndex(0)
        self._refresh_file_table(self.current_folder_path)

    @staticmethod
    def _record_type_group(record):
        item = record.get("item") or {}
        type_name = str((item.get("media_type_info") or {}).get("name") or "").casefold()
        suffix = Path(record.get("title") or "").suffix.casefold()
        combined = f"{type_name} {suffix}"
        if "pdf" in combined:
            return "pdf"
        if any(value in combined for value in ("word", ".doc", ".docx")):
            return "word"
        if any(value in combined for value in ("excel", ".xls", ".xlsx", ".csv")):
            return "excel"
        if any(value in combined for value in ("powerpoint", "ppt", ".ppt", ".pptx")):
            return "ppt"
        return "other"

    def _record_local_state(self, record):
        source_key = record.get("source_key") or record.get("key") or self._file_key(record)
        source_id = self._source_identity(record)
        updated_copy = False
        for saved_target in self.completed_source_targets.get(source_key, set()):
            if not Path(saved_target).is_file():
                continue
            saved = self._manifest_entry(self.checksum_manifest_index, Path(saved_target))
            if saved.get("source_id") == source_id:
                if self._source_version_matches(saved, record):
                    return "已下载"
                updated_copy = True
        if updated_copy:
            return "有更新"
        destination = self.destination_edit.text().strip()
        if not destination:
            return "已下载" if any(
                Path(target).exists() for target in self.completed_source_targets.get(source_key, set())
            ) else "未下载"
        target = self._target_path(record, Path(destination))
        if not target.exists():
            return "已下载" if any(
                Path(saved_target).exists()
                for saved_target in self.completed_source_targets.get(source_key, set())
            ) else "未下载"
        known = self._manifest_entry(self.checksum_manifest_index, target)
        source_id = self._source_identity(record)
        if known.get("source_id") == source_id:
            if not self._source_version_matches(known, record):
                return "有更新"
            return "已下载"
        if known.get("source_id"):
            return "同名文件"
        return "本地已有"

    def _record_is_downloaded(self, record):
        return self._record_local_state(record) in {"已下载", "本地已有"}

    def _filtered_file_records(self, path):
        if self.filter_scope_combo.currentData() == "all":
            source = list(self.files_by_key.values())
        else:
            source = list(self.files_by_path.get(path, []))
        keywords = [
            value
            for value in unicodedata.normalize("NFKC", self.search_edit.text()).casefold().split()
            if value
        ]
        type_filter = self.filter_type_combo.currentData() or "all"
        download_filter = self.filter_download_combo.currentData() or "all"
        records = []
        for record in source:
            haystack = unicodedata.normalize(
                "NFKC", f"{record.get('title', '')} {record.get('path', '')}"
            ).casefold()
            if keywords and not all(keyword in haystack for keyword in keywords):
                continue
            if type_filter != "all" and self._record_type_group(record) != type_filter:
                continue
            if download_filter != "all":
                downloaded = self._record_is_downloaded(record)
                if download_filter == "downloaded" and not downloaded:
                    continue
                if download_filter == "pending" and downloaded:
                    continue
            records.append(record)
        return source, sorted(records, key=record_update_key, reverse=True)

    def _select_filtered_results(self):
        _source, records = self._filtered_file_records(self.current_folder_path)
        self.selected_keys.update(record["key"] for record in records)
        self._refresh_all_check_states()
        self._refresh_visible_file_checks()
        self._update_selection_feedback()

    def _refresh_file_table(self, path):
        source, records = self._filtered_file_records(path)
        blocker = QSignalBlocker(self.file_model)
        self.file_table.setSortingEnabled(False)
        self.file_model.removeRows(0, self.file_model.rowCount())
        self.current_file_rows = {}
        self.current_permission_items = {}
        for row, record in enumerate(records):
            check_item = QStandardItem()
            check_item.setEditable(False)
            check_item.setCheckable(True)
            check_item.setCheckState(Qt.CheckState.Checked if record["key"] in self.selected_keys else Qt.CheckState.Unchecked)
            check_item.setData(record["key"], ROLE_KEY)
            name_item = QStandardItem(record["title"])
            type_name = (record["item"].get("media_type_info") or {}).get("name") or Path(record["title"]).suffix.lstrip(".").upper() or "文件"
            type_item = QStandardItem(type_name)
            size_item = QStandardItem(format_size(record["item"].get("file_size")))
            size_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            state_item = QStandardItem(record["path"].lstrip("/") or "知识库根目录")
            local_state_item = QStandardItem(self._record_local_state(record))
            initial_allowed = record.get("export_allowed")
            permission_entry = self._valid_permission_cache(record["key"]) or {
                "state": "allowed" if initial_allowed is True else "denied" if initial_allowed is False else "pending",
                "allowed": initial_allowed,
                "reason": record.get("permission_reason") or "",
            }
            permission_item = QStandardItem(self._permission_display(permission_entry))
            permission_item.setToolTip(permission_entry.get("reason") or "")
            update_item = QStandardItem()
            update_key = record_update_key(record)
            update_item.setData(update_key[0] or update_key[1], Qt.ItemDataRole.EditRole)
            for item in (name_item, type_item, size_item, state_item, local_state_item, permission_item):
                item.setEditable(False)
            update_item.setEditable(False)
            self.file_model.appendRow(
                [
                    check_item,
                    name_item,
                    type_item,
                    size_item,
                    state_item,
                    local_state_item,
                    permission_item,
                    update_item,
                ]
            )
            self.current_file_rows[record["key"]] = row
            self.current_permission_items[record["key"]] = permission_item
        del blocker
        self.file_table.setSortingEnabled(True)
        self.file_table.setColumnHidden(7, True)
        self.file_table.sortByColumn(7, Qt.SortOrder.DescendingOrder)
        display_path = "全部已扫描" if self.filter_scope_combo.currentData() == "all" else path.lstrip("/") or "知识库根目录"
        if len(records) == len(source):
            self.file_summary.setText(f"{display_path} · {len(records)} 个文件")
        else:
            self.file_summary.setText(f"{display_path} · 显示 {len(records)}/{len(source)} 个文件")
        QTimer.singleShot(0, self._queue_visible_permissions)

    def _folder_check_changed(self, item):
        if self._changing_checks or not item.isCheckable():
            return
        path = item.data(ROLE_PATH) or ""
        checked = item.checkState() == Qt.CheckState.Checked
        prefix = path.rstrip("/") + "/" if path else "/"
        for intent_path in list(self.selection_intents):
            if intent_path == path or (path == "" and intent_path) or intent_path.startswith(prefix):
                self.selection_intents.pop(intent_path, None)
        self.selection_intents[path] = checked
        keys = self._descendant_file_keys(path)
        if checked:
            self.selected_keys.update(keys)
        else:
            self.selected_keys.difference_update(keys)
        self._refresh_all_check_states()
        self._refresh_visible_file_checks()
        self._update_selection_feedback()

    def _file_check_changed(self, item):
        if self._changing_checks or item.column() != 0 or not item.isCheckable():
            return
        key = item.data(ROLE_KEY)
        if not key:
            return
        record = self.files_by_key.get(key)
        if record:
            path = record["path"].rstrip("/")
            ancestors = {""}
            while path:
                ancestors.add(path)
                path = path.rsplit("/", 1)[0] if "/" in path else ""
            for ancestor in ancestors:
                self.selection_intents.pop(ancestor, None)
        if item.checkState() == Qt.CheckState.Checked:
            self.selected_keys.add(key)
        else:
            self.selected_keys.discard(key)
        row = item.row()
        self._refresh_all_check_states()
        self._update_selection_feedback()

    def _descendant_file_keys(self, path):
        return self.folder_file_keys.get(path.rstrip("/"), set())

    def _selection_intent_for_path(self, path):
        path = path.rstrip("/")
        candidates = []
        for intent_path, value in self.selection_intents.items():
            prefix = intent_path.rstrip("/")
            if not prefix or path == prefix or path.startswith(prefix + "/"):
                candidates.append((prefix.count("/"), value))
        return max(candidates, default=(-1, None), key=lambda pair: pair[0])[1]

    def _refresh_all_check_states(self):
        self._changing_checks = True
        try:
            for path, item in sorted(self.folder_items.items(), key=lambda pair: pair[0].count("/"), reverse=True):
                keys = self._descendant_file_keys(path)
                selected = len(keys & self.selected_keys)
                if not keys and self._selection_intent_for_path(path) is True:
                    state = Qt.CheckState.Checked
                elif not keys or selected == 0:
                    state = Qt.CheckState.Unchecked
                elif selected == len(keys):
                    state = Qt.CheckState.Checked
                else:
                    state = Qt.CheckState.PartiallyChecked
                item.setCheckState(state)
        finally:
            self._changing_checks = False

    def _refresh_visible_file_checks(self):
        self._changing_checks = True
        try:
            for row in range(self.file_model.rowCount()):
                item = self.file_model.item(row, 0)
                key = item.data(ROLE_KEY)
                selected = key in self.selected_keys
                item.setCheckState(Qt.CheckState.Checked if selected else Qt.CheckState.Unchecked)
        finally:
            self._changing_checks = False

    def set_all_selected(self, selected):
        self.selected_keys = set(self.files_by_key) if selected else set()
        self.selection_intents = {"": selected}
        self._refresh_all_check_states()
        self._refresh_visible_file_checks()
        self._update_selection_feedback()

    def _update_selection_feedback(self):
        count = len(self.selected_keys)
        total_bytes = sum(int(self.files_by_key[key]["item"].get("file_size") or 0) for key in self.selected_keys)
        scope = "已读取内容" if self.scan_active else "全部扫描内容"
        self.selection_label.setText(f"已选择 {count} 个文件 · {format_size(total_bytes)} · {scope}")
        self._set_operation(self.operation, finished=None)

    def download_selected(self):
        self._start_download_for_keys(set(self.selected_keys))

    def _start_download_for_keys(self, keys):
        if self.download_active:
            return
        jobs = []
        for key, source in self.files_by_key.items():
            if key not in keys:
                continue
            record = dict(source)
            record["item"] = dict(source.get("item") or {})
            record["source_key"] = key
            jobs.append(record)
        if not jobs:
            QMessageBox.information(self, "提示", "请先选择要下载的文件。")
            return
        self.selected_keys.update(keys)
        self._refresh_all_check_states()
        self._refresh_visible_file_checks()
        self._update_selection_feedback()
        self._start_download_jobs(jobs)

    def resume_pending_tasks(self):
        if not self.api:
            QMessageBox.information(self, "提示", "请先点击“连接已登录 IMA”，再继续未完成任务。")
            return
        jobs = []
        for key in sorted(self.recoverable_keys):
            record = self.task_records.get(key)
            if not record or not self._task_can_retry(key):
                continue
            restored = dict(record)
            restored["item"] = dict(record.get("item") or {})
            jobs.append(restored)
        if not jobs:
            QMessageBox.information(self, "提示", "没有可继续或重试的任务。")
            return
        self._start_download_jobs(jobs, preserve_targets=True)

    @staticmethod
    def _path_collision_key(path):
        return os.path.normcase(os.path.abspath(str(path)))

    @staticmethod
    def _source_identity(record):
        item = record.get("item") or {}
        identity = item.get("media_id") or item.get("source_path") or record.get("title") or "unknown"
        return f"{record.get('kb', '')}|{identity}"

    @staticmethod
    def _source_version(record):
        item = record.get("item") or {}
        return "|".join(
            str(value or "")
            for value in (
                item.get("file_size"),
                item.get("update_time"),
                item_md5(item),
            )
        )

    @staticmethod
    def _source_metadata(record):
        item = record.get("item") or {}
        return {
            "source_size": int(item.get("file_size") or 0),
            "source_update_time": max(
                timestamp_seconds(item.get("update_time")),
                timestamp_seconds(item.get("create_time")),
            ),
            "source_md5": item_md5(item),
        }

    @staticmethod
    def _source_version_matches(known, record):
        current = MainWindow._source_metadata(record)
        known_size = int(known.get("source_size") or 0)
        known_time = timestamp_seconds(known.get("source_update_time"))
        known_md5 = str(known.get("source_md5") or "").lower()
        if not (known_size or known_time or known_md5):
            parts = str(known.get("source_version") or "").split("|", 2)
            if parts:
                known_size = _int_time(parts[0])
            if len(parts) > 1:
                known_time = timestamp_seconds(parts[1])
            if len(parts) > 2:
                known_md5 = parts[2].lower()
        local_md5 = str(known.get("md5") or "").lower()
        if current["source_md5"]:
            reference_md5 = known_md5 or local_md5
            if reference_md5:
                return current["source_md5"] == reference_md5
        if known_size and current["source_size"] and known_size != current["source_size"]:
            return False
        if known_time and current["source_update_time"] and known_time != current["source_update_time"]:
            return False
        if known_md5 and current["source_md5"] and known_md5 != current["source_md5"]:
            return False
        return bool(known_size or known_time or known_md5 or known.get("source_version"))

    @staticmethod
    def _task_key(source_key, target):
        normalized = MainWindow._path_collision_key(target)
        return hashlib.sha256(f"{source_key}\0{normalized}".encode("utf-8", "surrogatepass")).hexdigest()

    @staticmethod
    def _next_available_path(target, reserved_files, reserved_dirs):
        target = Path(target)
        suffix = target.suffix
        stem = target.name[: -len(suffix)] if suffix else target.name
        number = 2
        while True:
            candidate = target.with_name(f"{stem} ({number}){suffix}")
            key = MainWindow._path_collision_key(candidate)
            partial_prefix = candidate.name + "."
            has_partial = False
            if candidate.parent.is_dir():
                has_partial = any(
                    entry.is_file()
                    and entry.name.startswith(partial_prefix)
                    and (entry.name.endswith(".part") or ".part." in entry.name)
                    for entry in candidate.parent.iterdir()
                )
            if (
                key not in reserved_files
                and key not in reserved_dirs
                and not candidate.exists()
                and not candidate.with_name(candidate.name + ".part").exists()
                and not has_partial
            ):
                return candidate
            number += 1

    @staticmethod
    def _next_available_directory(directory, reserved_files, reserved_dirs):
        directory = Path(directory)
        base_name = directory.name
        number = 2
        while True:
            candidate = directory.with_name(f"{base_name} ({number})")
            key = MainWindow._path_collision_key(candidate)
            if key not in reserved_files and key not in reserved_dirs and (not candidate.exists() or candidate.is_dir()):
                return candidate
            number += 1

    @staticmethod
    def _target_root(record, target):
        if record.get("destination_root"):
            return Path(record["destination_root"])
        root = Path(target).parent
        folder_parts = [part for part in str(record.get("path") or "").strip("/").split("/") if part]
        for _part in folder_parts:
            root = root.parent
        return root

    def _apply_directory_aliases(self, record, target, aliases, reserved_files, reserved_dirs):
        target = Path(target)
        root = self._target_root(record, target)
        try:
            relative = target.relative_to(root)
        except ValueError:
            return target
        original_parent = root
        actual_parent = root
        for folder_name in relative.parts[:-1]:
            original_parent = original_parent / folder_name
            original_key = self._path_collision_key(original_parent)
            if original_key in aliases:
                actual_parent = aliases[original_key]
                continue
            candidate = actual_parent / folder_name
            candidate_key = self._path_collision_key(candidate)
            if candidate_key in reserved_files or (candidate.exists() and not candidate.is_dir()):
                candidate = self._next_available_directory(candidate, reserved_files, reserved_dirs)
                candidate_key = self._path_collision_key(candidate)
            aliases[original_key] = candidate
            reserved_dirs.add(candidate_key)
            actual_parent = candidate
        return actual_parent / relative.name

    @staticmethod
    def _read_checksum_manifest():
        manifest_path = AUTH_DIR / "download_checksums.json"
        for candidate in (manifest_path, manifest_path.with_suffix(".json.bak")):
            if not candidate.exists():
                continue
            try:
                payload = json.loads(candidate.read_text("utf-8"))
                if isinstance(payload, dict):
                    return payload
            except Exception:
                continue
        return {}

    @staticmethod
    def _write_checksum_manifest(manifest):
        manifest_path = AUTH_DIR / "download_checksums.json"
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = manifest_path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), "utf-8")
        backup = manifest_path.with_suffix(".json.bak")
        if manifest_path.exists():
            try:
                previous = json.loads(manifest_path.read_text("utf-8"))
                if isinstance(previous, dict):
                    backup.write_bytes(manifest_path.read_bytes())
            except Exception:
                pass
        os.replace(temporary, manifest_path)

    @staticmethod
    def _manifest_path_key(path):
        return MainWindow._path_collision_key(str(path).replace("/", os.sep))

    @staticmethod
    def _build_manifest_index(manifest):
        return {
            MainWindow._manifest_path_key(path): entry
            for path, entry in manifest.items()
            if isinstance(entry, dict)
        }

    def _reload_checksum_manifest(self):
        self.checksum_manifest = self._read_checksum_manifest()
        self.checksum_manifest_index = self._build_manifest_index(self.checksum_manifest)
        if hasattr(self, "task_states"):
            self._refresh_local_download_totals()

    def _refresh_local_download_totals(self):
        candidates = {}
        for path in self.checksum_manifest:
            if str(path or "").strip():
                candidates[self._manifest_path_key(path)] = Path(path)
        for entry in self.task_states.values():
            path = str(entry.get("target_path") or "").strip()
            if path:
                candidates.setdefault(self._manifest_path_key(path), Path(path))
        count = 0
        total_bytes = 0
        for target in candidates.values():
            try:
                if target.is_file():
                    count += 1
                    total_bytes += target.stat().st_size
            except OSError:
                continue
        self.local_download_count = count
        self.local_download_bytes = total_bytes
        return count, total_bytes

    @staticmethod
    def _manifest_entry(manifest_index, target):
        return manifest_index.get(MainWindow._manifest_path_key(target)) or {}

    def _plan_download_jobs(self, jobs, base, policy, preserve_targets=False):
        manifest = self._read_checksum_manifest()
        manifest_index = self._build_manifest_index(manifest)
        reserved_files = {}
        reserved_dirs = set()
        directory_aliases = {}
        planned_by_index = {}
        ordered = sorted(
            enumerate(jobs),
            key=lambda pair: (str(pair[1].get("path") or "").count("/"), -pair[0]),
            reverse=True,
        )
        for original_index, original in ordered:
            record = dict(original)
            record["item"] = dict(original.get("item") or {})
            source_key = record.get("source_key") or record.get("key") or self._file_key(record)
            record["source_key"] = source_key
            source_id = self._source_identity(record)
            chosen_policy = record.get("duplicate_policy") if preserve_targets else policy
            chosen_policy = chosen_policy or "smart"
            record["destination_root"] = str(record.get("destination_root") or base)
            target = Path(record.get("target_path")) if preserve_targets and record.get("target_path") else self._target_path(record, base)
            target = self._apply_directory_aliases(
                record, target, directory_aliases, reserved_files, reserved_dirs
            )
            original_target = target
            collision_key = self._path_collision_key(target)
            known = self._manifest_entry(manifest_index, target)
            occupied_by_other = collision_key in reserved_files and reserved_files[collision_key] != source_id
            conflicts_with_directory = collision_key in reserved_dirs or (target.exists() and target.is_dir())
            if occupied_by_other or conflicts_with_directory:
                target = self._next_available_path(target, reserved_files, reserved_dirs)
            elif not preserve_targets and chosen_policy == "rename" and target.exists():
                target = self._next_available_path(target, reserved_files, reserved_dirs)
            elif not preserve_targets and chosen_policy == "smart" and target.exists():
                if known.get("source_id") and known.get("source_id") != source_id:
                    target = self._next_available_path(target, reserved_files, reserved_dirs)
            collision_key = self._path_collision_key(target)
            reserved_files[collision_key] = source_id
            parent = target.parent
            root = self._target_root(record, target)
            while parent != root and parent != parent.parent:
                reserved_dirs.add(self._path_collision_key(parent))
                parent = parent.parent
            fingerprint = hashlib.sha256(source_id.encode("utf-8", "surrogatepass")).hexdigest()[:8]
            temporary = target.with_name(f"{target.name}.{fingerprint}.part")
            legacy_temporary = target.with_name(target.name + ".part")
            target_changed = self._path_collision_key(target) != self._path_collision_key(original_target)
            if not temporary.exists() and legacy_temporary.exists() and not target_changed:
                temporary = legacy_temporary
            record["target_path"] = str(target)
            record["temporary_path"] = str(temporary)
            record["duplicate_policy"] = chosen_policy
            record["source_id"] = source_id
            record["source_version"] = self._source_version(record)
            if not preserve_targets or target_changed or not record.get("key"):
                record["key"] = self._task_key(source_key, target)
            planned_by_index[original_index] = record
        return [planned_by_index[index] for index in range(len(jobs))]

    def _launch_download_jobs(self, jobs, preserve_targets=False):
        destination = str(jobs[0].get("destination_root") or self.destination_edit.text().strip()) if jobs else ""
        if not destination:
            QMessageBox.information(self, "提示", "请选择保存目录。")
            return
        base = Path(destination)
        workers = int(jobs[0].get("concurrency") or self.concurrency_combo.currentText())
        segment_setting = self.segment_combo.currentData()
        segment_connections = int(jobs[0].get("segment_connections") or (4 if segment_setting == "auto" else int(segment_setting or 1)))
        policy = self.duplicate_combo.currentData() or "smart"
        jobs = self._plan_download_jobs(jobs, base, policy, preserve_targets)
        self.pause_event.clear()
        self.download_cancel_event.clear()
        while True:
            try:
                self.download_command_queue.get_nowait()
            except queue.Empty:
                break
        self.download_base = base
        self._prepare_queue(jobs)
        self.overall_progress.setValue(0)
        self.progress_label.setText(f"准备下载 0/{len(jobs)}")
        self.tabs.setCurrentIndex(1)
        self._set_operation("downloading", f"正在准备 {len(jobs)} 个下载任务…")

        def runner():
            try:
                self._download_worker(jobs, workers, base, segment_connections)
            except Exception as exc:
                self.events.put(("worker_error", ("downloading", str(exc))))

        threading.Thread(target=runner, name="ima-downloading", daemon=True).start()

    def _prepare_queue(self, jobs):
        blocker = QSignalBlocker(self.queue_model)
        self.queue_table.setSortingEnabled(False)
        for record in jobs:
            self._remove_completed_task(record["key"])
            self.task_records[record["key"]] = record
            items = self._task_row(record, "等待中")
            items[3].setText("0%")
            previous = self.queue_items.get(record["key"])
            previous_control = self.task_controls.get(record["key"]) if previous else None
            if previous:
                row = previous[0].row()
                self.queue_model.removeRow(row)
            self.queue_model.appendRow(items)
            self.queue_items[record["key"]] = items
            self.task_controls[record["key"]] = previous_control or {
                "pause": threading.Event(),
                "cancel": threading.Event(),
            }
            entry = self._record_to_task(record)
            temporary_path = Path(record.get("temporary_path") or "")
            received_size = temporary_path.stat().st_size if temporary_path.is_file() else 0
            expected_size = download_expected_size(record.get("item") or {})
            entry.update(
                {
                    "status": "等待中",
                    "result": "pending",
                    "lifecycle": "queued",
                    "stage": "planned",
                    "error_type": "",
                    "updated": int(time.time()),
                    "received_size": received_size,
                    "expected_size": expected_size,
                }
            )
            self.task_states[record["key"]] = entry
            if self.task_controls[record["key"]]["pause"].is_set():
                entry.update(status="已暂停，断点已保留", lifecycle="paused")
                self._set_task_row_status(items, entry["status"])
            for field in ("concurrency", "segment_connections", "path_pattern", "temporary_path"):
                if field in record:
                    entry[field] = record[field]
            self.recoverable_keys.add(record["key"])
        del blocker
        self.queue_table.setSortingEnabled(True)
        self._rebuild_completed_source_targets()
        self._persist_task_state()
        self._refresh_download_summary()

    def _remove_completed_task(self, key):
        items = self.completed_items.pop(key, None)
        if items:
            self.completed_model.removeRow(items[0].row())

    @staticmethod
    def _target_path(record, base):
        folders = [safe_name(part) for part in record["path"].strip("/").split("/") if part]
        filename = export_filename(record["title"], record.get("item") or {})
        target = Path(base, *folders, filename)
        if os.name != "nt" or len(str(target)) <= 240:
            return target

        def compact(value, limit, keep_suffix=False):
            if len(value) <= limit:
                return value
            digest = hashlib.sha1(value.encode("utf-8", "surrogatepass")).hexdigest()[:8]
            suffix = Path(value).suffix if keep_suffix else ""
            stem = value[: -len(suffix)] if suffix else value
            keep = max(1, limit - len(suffix) - len(digest) - 1)
            return f"{stem[:keep]}~{digest}{suffix}"

        base_length = len(str(Path(base))) + 1
        folder_count = len(folders)
        filename_budget = min(120, max(32, 240 - base_length - folder_count * 13))
        folder_budget = max(12, (240 - base_length - filename_budget - folder_count) // max(1, folder_count))
        compact_folders = [compact(part, folder_budget) for part in folders]
        parent = Path(base, *compact_folders)
        remaining = max(20, 240 - len(str(parent)) - 1)
        target = parent / compact(filename, remaining, keep_suffix=True)
        if len(str(target)) <= 240:
            return target
        path_digest = hashlib.sha1("/".join(folders).encode("utf-8", "surrogatepass")).hexdigest()[:12]
        parent = Path(base) / f"长路径_{path_digest}"
        remaining = max(20, 240 - len(str(parent)) - 1)
        return parent / compact(filename, remaining, keep_suffix=True)

    def _download_worker(self, jobs, workers, base, segment_connections=1):
        def post_status(key, status, lifecycle="running", stage="transferring", error_type=""):
            self.events.put(("job_status", (key, status, {
                "lifecycle": lifecycle, "stage": stage, "error_type": error_type,
            })))

        base.mkdir(parents=True, exist_ok=True)
        manifest_path = AUTH_DIR / "download_checksums.json"
        manifest_lock = threading.Lock()
        manifest = self._read_checksum_manifest()
        manifest_index = self._build_manifest_index(manifest)
        manifest_state = {"dirty": False, "updates": 0, "last_flush": time.monotonic()}
        totals = {record["key"]: download_expected_size(record["item"]) for record in jobs}
        received = {record["key"]: 0 for record in jobs}
        network_received = {record["key"]: 0 for record in jobs}
        speed_samples = {record["key"]: deque() for record in jobs}
        aggregate = {"total": sum(totals.values()), "received": 0}
        active_keys = set()
        state = {
            "active": 0,
            "completed": 0,
            "failed": 0,
            "cancelled": 0,
            "terminal_remaining": 0,
        }
        state_lock = threading.Lock()
        media_link_semaphore = threading.Semaphore(2)
        http_semaphore = threading.Semaphore(MAX_HTTP_CONNECTIONS)

        for record in jobs:
            self.task_controls.setdefault(
                record["key"], {"pause": threading.Event(), "cancel": threading.Event()}
            )

        def task_control(key):
            return self.task_controls[key]

        def task_cancelled(key):
            return self.download_cancel_event.is_set() or task_control(key)["cancel"].is_set()

        def check_control(key):
            if task_cancelled(key):
                raise InterruptedError("已取消")
            if self.pause_event.is_set() or task_control(key)["pause"].is_set():
                with state_lock:
                    speed_samples[key].clear()
                raise TaskPaused("已暂停")

        def set_received(key, value):
            with state_lock:
                value = max(0, int(value or 0))
                aggregate["received"] += value - received[key]
                received[key] = value

        def set_total(key, value):
            with state_lock:
                value = max(0, int(value or 0))
                aggregate["total"] += value - totals[key]
                totals[key] = value

        def add_network_bytes(key, amount):
            if amount <= 0:
                return
            self.bandwidth_limiter.consume(amount, lambda: check_control(key))
            now = time.monotonic()
            with state_lock:
                before = network_received[key]
                network_received[key] += amount
                received[key] += amount
                aggregate["received"] += amount
                samples = speed_samples[key]
                if not samples or now - samples[-1][0] > 2.5:
                    samples.clear()
                    samples.append((now, before))
                samples.append((now, network_received[key]))
                cutoff = now - 5.0
                while len(samples) > 2 and samples[1][0] < cutoff:
                    samples.popleft()

        def sample_speed(key, now):
            samples = speed_samples[key]
            if len(samples) < 2 or now - samples[-1][0] > 2.5:
                return 0.0
            elapsed = samples[-1][0] - samples[0][0]
            if elapsed <= 0:
                return 0.0
            return max(0.0, (samples[-1][1] - samples[0][1]) / elapsed)

        def emit(record, status="下载中"):
            key = record["key"]
            with state_lock:
                now = time.monotonic()
                known_total = aggregate["total"]
                known_received = aggregate["received"]
                speeds = {item_key: sample_speed(item_key, now) for item_key in active_keys}
                speed = sum(speeds.values())
                remaining = max(
                    0,
                    known_total - known_received - state["terminal_remaining"],
                )
                eta = remaining / speed if speed > 0 else None
                overall = known_received / known_total * 100 if known_total else 0
                current_speed = speeds.get(key, 0.0)
                current_remaining = max(0, totals[key] - received[key]) if totals[key] else 0
                current_eta = current_remaining / current_speed if current_speed > 0 else None
                snapshot = (
                    overall,
                    state["completed"],
                    state["failed"],
                    state["cancelled"],
                    len(jobs),
                    state["active"],
                    speed,
                    eta,
                )
                current = (key, received[key], totals[key], status, current_speed, current_eta)
            self.events.put(("download_progress", (snapshot, current)))

        def verify(path, expected, is_pdf, known_md5=""):
            if not path.exists():
                raise RuntimeError("文件不存在")
            if expected and path.stat().st_size != expected:
                raise RuntimeError(f"文件大小不符：{path.stat().st_size}/{expected}")
            if is_pdf:
                with open(path, "rb") as handle:
                    if handle.read(5) != b"%PDF-":
                        raise RuntimeError("PDF 文件头校验失败")
            digest = hashlib.md5()
            with open(path, "rb") as handle:
                for block in iter(lambda: handle.read(4 * 1024 * 1024), b""):
                    digest.update(block)
            actual = digest.hexdigest().lower()
            if known_md5 and actual != known_md5.lower():
                raise RuntimeError("MD5 校验失败")
            return actual

        def flush_manifest(force=False):
            with manifest_lock:
                if not manifest_state["dirty"]:
                    return True
                if not force and manifest_state["updates"] < 50 and time.monotonic() - manifest_state["last_flush"] < 5:
                    return True
                try:
                    temporary_manifest = manifest_path.with_suffix(".json.tmp")
                    temporary_manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), "utf-8")
                    backup_manifest = manifest_path.with_suffix(".json.bak")
                    if manifest_path.exists():
                        try:
                            previous = json.loads(manifest_path.read_text("utf-8"))
                            if isinstance(previous, dict):
                                backup_manifest.write_bytes(manifest_path.read_bytes())
                        except Exception:
                            pass
                    os.replace(temporary_manifest, manifest_path)
                    manifest_state.update({"dirty": False, "updates": 0, "last_flush": time.monotonic()})
                    return True
                except Exception:
                    return False

        def save_checksum(target, digest, record):
            target_key = str(target.resolve()).replace("\\", "/")
            source_metadata = self._source_metadata(record)
            item = record.get("item") or {}
            media_type_info = item.get("media_type_info") or {}
            with manifest_lock:
                manifest[target_key] = {
                    "md5": digest,
                    "size": target.stat().st_size,
                    "updated": int(time.time()),
                    "source_id": record.get("source_id") or self._source_identity(record),
                    "source_version": record.get("source_version") or self._source_version(record),
                    "source_title": record.get("title") or target.name,
                    "source_path": record.get("path") or "",
                    "knowledge_base_id": str(record.get("kb") or ""),
                    "media_id": str(item.get("media_id") or ""),
                    "media_type": item.get("media_type"),
                    "media_type_name": str(media_type_info.get("name") or ""),
                    "destination_root": str(record.get("destination_root") or target.parent),
                    **source_metadata,
                }
                manifest_index[self._manifest_path_key(target)] = manifest[target_key]
                manifest_state["dirty"] = True
                manifest_state["updates"] += 1
            flush_manifest()

        def segment_paths(record, temporary, count):
            version = record.get("source_version") or self._source_version(record) or record.get("source_id") or "source"
            version_tag = hashlib.sha256(version.encode("utf-8", "surrogatepass")).hexdigest()[:8]
            return [
                temporary.with_name(f"{temporary.name}.{version_tag}.{count}.seg{index}")
                for index in range(count)
            ]

        def cleanup_segments(temporary):
            prefix = temporary.name + "."
            if temporary.parent.is_dir():
                for segment in temporary.parent.iterdir():
                    if (
                        segment.is_file()
                        and segment.name.startswith(prefix)
                        and re.search(r"\.seg\d+$", segment.name)
                    ):
                        segment.unlink(missing_ok=True)
            temporary.with_name(temporary.name + ".merge").unlink(missing_ok=True)

        def parse_content_range(value):
            match = re.fullmatch(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", str(value or "").strip(), re.I)
            if not match:
                return None
            start, end, total = match.groups()
            return int(start), int(end), None if total == "*" else int(total)

        def download_sequential(record, url, temporary, expected, client_session):
            key = record["key"]
            check_control(key)
            offset = temporary.stat().st_size if temporary.exists() else 0
            if expected and offset > expected:
                temporary.unlink(missing_ok=True)
                offset = 0
            set_received(key, offset)
            post_status(key, f"续传 {format_size(offset)}" if offset else "单连接下载中", 'running', 'transferring', '')
            headers = dict(getattr(url, "headers", {}) or {})
            headers["Accept-Encoding"] = "identity"
            if offset:
                headers["Range"] = f"bytes={offset}-"
            with http_semaphore:
                with client_session.get(url, headers=headers, stream=True, timeout=(15, 30)) as response:
                    if response.status_code == 416 and expected and offset == expected:
                        return expected
                    response.raise_for_status()
                    if offset and response.status_code == 206:
                        content_range = parse_content_range(response.headers.get("content-range"))
                        valid_range = bool(
                            content_range
                            and content_range[0] == offset
                            and (not expected or content_range[2] == expected)
                        )
                        if not valid_range:
                            temporary.unlink(missing_ok=True)
                            set_received(key, 0)
                            raise RuntimeError("服务器返回的续传范围不正确，已从头重新下载")
                    append = bool(offset and response.status_code == 206)
                    if not append:
                        offset = 0
                        set_received(key, 0)
                    if not expected:
                        content_range = parse_content_range(response.headers.get("content-range"))
                        expected = (
                            content_range[2]
                            if content_range and content_range[2]
                            else int(response.headers.get("content-length") or 0)
                        )
                        set_total(key, expected)
                    last_emit = 0.0
                    with open(temporary, "ab" if append else "wb") as handle:
                        for chunk in response.iter_content(256 * 1024):
                            check_control(key)
                            if not chunk:
                                continue
                            handle.write(chunk)
                            add_network_bytes(key, len(chunk))
                            now = time.monotonic()
                            if now - last_emit >= 0.15:
                                emit(record)
                                last_emit = now
            return expected

        def download_segmented(record, url, temporary, expected, count):
            key = record["key"]
            if expected < SEGMENT_MIN_SIZE or count <= 1 or (temporary.exists() and temporary.stat().st_size > 0):
                return False
            count = max(2, min(8, count, max(2, expected // (1024 * 1024))))
            paths = segment_paths(record, temporary, count)
            piece_size = (expected + count - 1) // count
            ranges = []
            completed_bytes = 0
            for index, path in enumerate(paths):
                start = index * piece_size
                end = min(expected - 1, start + piece_size - 1)
                if start > end:
                    break
                size = path.stat().st_size if path.exists() else 0
                length = end - start + 1
                if size > length:
                    path.unlink(missing_ok=True)
                    size = 0
                completed_bytes += size
                ranges.append((index, path, start, end, size))
            set_received(key, completed_bytes)
            check_control(key)

            with http_semaphore:
                probe_headers = dict(getattr(url, "headers", {}) or {})
                probe_headers.update({"Range": "bytes=0-0", "Accept-Encoding": "identity"})
                with requests.get(url, headers=probe_headers, stream=True, timeout=(15, 30)) as probe:
                    if probe.status_code != 206:
                        return False
                    parsed = parse_content_range(probe.headers.get("content-range"))
                    if not parsed or parsed[0] != 0 or parsed[1] != 0:
                        raise RangeUnsupported("服务器返回了错误的分段探测范围")
                    if parsed[2] != expected:
                        raise RangeUnsupported("服务器分段总大小与 IMA 记录不一致")

            post_status(key, f"分段下载中（{len(ranges)} 连接）", 'running', 'transferring', '')
            abort_event = threading.Event()

            def piece(job):
                _index, path, start, end, existing = job
                current = start + existing
                if current > end:
                    return
                session = requests.Session()
                try:
                    headers = dict(getattr(url, "headers", {}) or {})
                    headers.update(
                        {
                            "Range": f"bytes={current}-{end}",
                            "Accept-Encoding": "identity",
                        }
                    )
                    with http_semaphore:
                        with session.get(url, headers=headers, stream=True, timeout=(15, 30)) as response:
                            if response.status_code == 200:
                                raise RangeUnsupported("服务器忽略 Range 请求")
                            response.raise_for_status()
                            parsed = parse_content_range(response.headers.get("content-range"))
                            if not parsed or parsed[0] != current or parsed[1] > end:
                                raise RangeUnsupported("服务器返回了错误的分段范围")
                            if parsed[2] != expected:
                                raise RangeUnsupported("服务器分段总大小发生变化")
                            if response.headers.get("content-encoding", "").casefold() not in {"", "identity"}:
                                raise RangeUnsupported("服务器对分段内容进行了压缩")
                            last_emit = 0.0
                            with open(path, "ab") as handle:
                                for chunk in response.iter_content(256 * 1024):
                                    if abort_event.is_set():
                                        raise RangeUnsupported("分段任务已停止")
                                    check_control(key)
                                    if not chunk:
                                        continue
                                    remaining = end - current + 1
                                    block = chunk[:remaining]
                                    if not block:
                                        break
                                    handle.write(block)
                                    current += len(block)
                                    add_network_bytes(key, len(block))
                                    now = time.monotonic()
                                    if now - last_emit >= 0.15:
                                        emit(record, f"分段下载中（{len(ranges)} 连接）")
                                        last_emit = now
                                    if current > end:
                                        break
                finally:
                    session.close()

            first_error = None
            with ThreadPoolExecutor(max_workers=len(ranges), thread_name_prefix="ima-range") as pool:
                pending_futures = {pool.submit(piece, job) for job in ranges}
                while pending_futures:
                    done, pending_futures = wait(
                        pending_futures, timeout=0.1, return_when=FIRST_COMPLETED
                    )
                    for future in done:
                        try:
                            future.result()
                        except Exception as exc:
                            abort_event.set()
                            if first_error is None or isinstance(exc, (TaskPaused, InterruptedError)):
                                first_error = exc
            if first_error:
                raise first_error

            for _index, path, start, end, _existing in ranges:
                expected_piece = end - start + 1
                if not path.exists() or path.stat().st_size != expected_piece:
                    raise RangeUnsupported("分段下载不完整")
            post_status(key, "正在合并分段", 'running', 'merging', '')
            merge_path = temporary.with_name(temporary.name + ".merge")
            try:
                with open(merge_path, "wb") as output:
                    for _index, path, _start, _end, _existing in ranges:
                        check_control(key)
                        with open(path, "rb") as source:
                            for block in iter(lambda: source.read(4 * 1024 * 1024), b""):
                                check_control(key)
                                output.write(block)
                os.replace(merge_path, temporary)
            except Exception:
                merge_path.unlink(missing_ok=True)
                raise
            return True

        def one(record):
            key = record["key"]
            expected = totals[key]
            target = Path(record.get("target_path") or self._target_path(record, base))
            temporary = Path(record.get("temporary_path") or target.with_name(target.name + ".part"))
            policy = record.get("duplicate_policy") or "smart"
            is_pdf = target.suffix.lower() == ".pdf" or (record["item"].get("media_type_info") or {}).get("name") == "PDF"
            outcome = "failed"
            final_error = None
            client = None
            download_client = requests.Session()
            with state_lock:
                state["active"] += 1
                active_keys.add(key)
            try:
                check_control(key)
                target.parent.mkdir(parents=True, exist_ok=True)
                api_headers, client_generation = self._auth_snapshot()
                client = ImaApi(api_headers)
                known_entry = self._manifest_entry(manifest_index, target)
                known = str(known_entry.get("md5") or "").lower()
                source_id = record.get("source_id") or self._source_identity(record)
                try:
                    if target.exists() and policy == "skip":
                        set_received(key, expected or target.stat().st_size)
                        outcome = "completed"
                        post_status(key, "已跳过（同名文件）", 'completed', 'done', '')
                    elif (
                        target.exists()
                        and policy == "smart"
                        and known_entry.get("source_id") == source_id
                        and self._source_version_matches(known_entry, record)
                    ):
                        post_status(key, "正在校验已有文件", 'running', 'verifying', '')
                        digest = verify(target, expected, is_pdf, known)
                        set_received(key, expected or target.stat().st_size)
                        save_checksum(target, digest, record)
                        outcome = "completed"
                        post_status(key, "已存在，校验通过", 'completed', 'done', '')
                    elif target.exists() and policy == "smart" and not known_entry.get("source_id"):
                        post_status(key, "正在校验本地已有文件", 'running', 'verifying', '')
                        digest = verify(target, expected, is_pdf)
                        set_received(key, expected or target.stat().st_size)
                        save_checksum(target, digest, record)
                        outcome = "completed"
                        post_status(key, "已存在，已建立查重记录", 'completed', 'done', '')
                except Exception:
                    outcome = "failed"

                for attempt, delay in enumerate((0, 1, 3, 8)):
                    if outcome == "completed":
                        break
                    if delay:
                        post_status(key, f"重试 {attempt}/3，等待 {delay} 秒", 'running', 'retry_wait', '')
                        for _ in range(delay * 5):
                            check_control(key)
                            time.sleep(0.2)
                    check_control(key)
                    try:
                        offset = temporary.stat().st_size if temporary.exists() else 0
                        if expected and offset > expected:
                            temporary.unlink(missing_ok=True)
                            offset = 0
                        set_received(key, offset)
                        post_status(key, "正在获取下载链接", 'running', 'fetching_link', '')
                        emit(record, "正在获取下载链接")
                        try:
                            with media_link_semaphore:
                                url = client.media_url(record["kb"], record["item"])
                        except Exception as link_error:
                            if not is_auth_error(link_error):
                                raise
                            client.s.close()
                            headers, client_generation = self._refresh_auth_for_download(client_generation)
                            client = ImaApi(headers)
                            with media_link_semaphore:
                                url = client.media_url(record["kb"], record["item"])
                        if not url:
                            raise RuntimeError("无法获取下载链接")
                        source_key = record.get("source_key") or self._file_key(record)
                        self.events.put(
                            (
                                "permission_result",
                                (
                                    self.permission_generation,
                                    client_generation,
                                    source_key,
                                    {
                                        "state": "allowed",
                                        "allowed": True,
                                        "action": 1,
                                        "reason": "IMA 已在下载前确认可导出",
                                        "checked_at": time.time(),
                                    },
                                ),
                            )
                        )

                        used_segments = False
                        if expected and segment_connections > 1:
                            try:
                                used_segments = download_segmented(
                                    record, url, temporary, expected, segment_connections
                                )
                            except RangeUnsupported:
                                cleanup_segments(temporary)
                                set_received(key, temporary.stat().st_size if temporary.exists() else 0)
                                post_status(key, "服务器不支持分段，已切换单连接", 'running', 'transferring', '')
                        if not used_segments:
                            expected = download_sequential(
                                record, url, temporary, expected, download_client
                            )
                            set_total(key, expected)

                        post_status(key, "正在校验", 'running', 'verifying', '')
                        digest = verify(temporary, expected, is_pdf)
                        os.replace(temporary, target)
                        save_checksum(target, digest, record)
                        cleanup_segments(temporary)
                        set_received(key, expected or target.stat().st_size)
                        outcome = "completed"
                        post_status(key, "完成并校验通过", 'completed', 'done', '')
                    except (TaskPaused, InterruptedError):
                        raise
                    except Exception as exc:
                        final_error = exc
                        if isinstance(exc, ImaDownloadUnavailable):
                            source_key = record.get("source_key") or self._file_key(record)
                            self.events.put(
                                (
                                    "permission_result",
                                    (
                                        self.permission_generation,
                                        client_generation,
                                        source_key,
                                        {
                                            "state": "denied",
                                            "allowed": False,
                                            "action": None,
                                            "reason": str(exc),
                                            "checked_at": time.time(),
                                        },
                                    ),
                                )
                            )
                            break
                        if "校验失败" in str(exc) or "文件大小不符" in str(exc):
                            temporary.unlink(missing_ok=True)
                            cleanup_segments(temporary)
                            set_received(key, 0)
                if outcome != "completed":
                    outcome = "failed"
            except TaskPaused as exc:
                final_error = exc
                outcome = "paused"
            except InterruptedError as exc:
                final_error = exc
                outcome = "cancelled"
            except Exception as exc:
                final_error = exc
                outcome = "cancelled" if task_cancelled(key) else "failed"
            finally:
                download_client.close()
                if client is not None:
                    client.s.close()
                with state_lock:
                    state["active"] = max(0, state["active"] - 1)
                    active_keys.discard(key)
                    speed_samples[key].clear()
                    if outcome == "completed":
                        state["completed"] += 1
                    elif outcome == "cancelled":
                        state["cancelled"] += 1
                        state["terminal_remaining"] += max(0, totals[key] - received[key])
                    elif outcome == "failed":
                        state["failed"] += 1
                        state["terminal_remaining"] += max(0, totals[key] - received[key])
                if outcome == "paused":
                    post_status(key, "已暂停，断点已保留", 'paused', '', '')
                elif outcome == "cancelled":
                    post_status(key, "已取消，断点已保留", 'cancelled', '', '')
                elif outcome == "failed":
                    post_status(key, f"失败：{friendly_error(final_error)}", 'failed', '', classify_error(final_error))
                emit(
                    record,
                    "完成"
                    if outcome == "completed"
                    else "已暂停"
                    if outcome == "paused"
                    else "已取消"
                    if outcome == "cancelled"
                    else "失败",
                )
            return outcome

        max_workers = max(1, min(8, workers))
        records_by_key = {record["key"]: record for record in jobs}
        progress_tick_stop = threading.Event()

        def progress_ticker():
            while not progress_tick_stop.wait(0.5):
                with state_lock:
                    keys = list(active_keys)
                for key in keys:
                    record = records_by_key.get(key)
                    if record:
                        emit(record, "")

        ticker_thread = threading.Thread(
            target=progress_ticker,
            name="ima-download-progress",
            daemon=True,
        )
        ticker_thread.start()
        pending = deque(jobs)
        running = {}
        try:
            with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="ima-download") as pool:
                while pending or running:
                    while True:
                        try:
                            command, keys = self.download_command_queue.get_nowait()
                        except queue.Empty:
                            break
                        if command == "priority":
                            preferred = set(keys)
                            pending = deque(
                                [record for record in pending if record["key"] in preferred]
                                + [record for record in pending if record["key"] not in preferred]
                            )

                    if not self.pause_event.is_set():
                        while len(running) < max_workers and pending:
                            candidate_index = None
                            for index, record in enumerate(pending):
                                control = task_control(record["key"])
                                if control["cancel"].is_set() or not control["pause"].is_set():
                                    candidate_index = index
                                    break
                            if candidate_index is None:
                                break
                            pending.rotate(-candidate_index)
                            record = pending.popleft()
                            pending.rotate(candidate_index)
                            running[pool.submit(one, record)] = record

                    if running:
                        done, _not_done = wait(tuple(running), timeout=0.1, return_when=FIRST_COMPLETED)
                        for future in done:
                            record = running.pop(future)
                            outcome = future.result()
                            if outcome == "paused":
                                pending.append(record)
                    else:
                        if self.download_cancel_event.is_set() and pending:
                            record = pending.popleft()
                            running[pool.submit(one, record)] = record
                        else:
                            time.sleep(0.1)
        finally:
            progress_tick_stop.set()
            ticker_thread.join(timeout=1)

        if not flush_manifest(force=True):
            self.events.put(("status", "文件已下载，但本地校验记录暂时无法保存"))
        self.events.put(
            (
                "download_done",
                (
                    self.download_cancel_event.is_set(),
                    len(jobs),
                    state["completed"],
                    state["failed"],
                    state["cancelled"],
                ),
            )
        )

    def toggle_pause(self):
        if not self.download_active:
            return
        if self.pause_event.is_set():
            self.pause_event.clear()
            self.pause_button.setText("暂停")
            self.status_label.setText("继续下载")
            for key in list(self.queue_items):
                control = self.task_controls.get(key) or {}
                status = "已暂停，断点已保留" if (control.get("pause") and control["pause"].is_set()) else "等待继续"
                items = self.queue_items.get(key)
                if items:
                    items[4].setText(status)
                self._update_task_state(key, status)
        else:
            self.pause_event.set()
            self.pause_button.setText("继续")
            self.status_label.setText("下载已暂停，当前断点会保留")
            for key in list(self.queue_items):
                self._update_task_state(key, "已暂停，断点已保留")

    def cancel_download(self):
        if not self.download_active:
            return
        self.download_cancel_event.set()
        self.pause_event.clear()
        self.pause_button.setText("暂停")
        self.cancel_button.setEnabled(False)
        self.status_label.setText("正在安全取消下载，断点会保留…")

    def cancel_scan(self):
        if not self.scan_active:
            return
        self.scan_cancel_event.set()
        self.cancel_scan_button.setEnabled(False)
        self.status_label.setText("正在取消扫描；已经读取的文件仍可下载…")

    def open_download_folder(self):
        raw_path = str(self.download_base) if self.download_base else self.destination_edit.text().strip()
        if not raw_path:
            QMessageBox.information(self, "提示", "请先选择下载目录。")
            return
        path = Path(raw_path)
        if not path.exists():
            QMessageBox.information(self, "提示", "下载目录尚未创建。")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.resolve())))

    def open_task_file(self, key):
        target = self._task_target_for_key(key)
        if not target or not target.is_file():
            QMessageBox.information(self, "提示", "本地文件不存在，可能已被移动或删除。")
            return False
        return bool(QDesktopServices.openUrl(QUrl.fromLocalFile(str(target.resolve()))))

    def open_task_file_location(self, key):
        target = self._task_target_for_key(key)
        if not target:
            QMessageBox.information(self, "提示", "该任务没有可用的文件路径。")
            return False
        if os.name == "nt" and target.is_file():
            subprocess.Popen(
                ["explorer.exe", f"/select,{target.resolve()}"],
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return True
        QMessageBox.information(
            self,
            "文件尚不存在",
            "该任务还没有可定位的本地文件。\n\n"
            "失败或取消的任务请先点击“重试失败 / 继续未完成”；"
            "如需查看保存根目录，请点击“打开保存目录”。",
        )
        return False

    def copy_task_path(self, key):
        target = self._task_target_for_key(key)
        if not target:
            QMessageBox.information(self, "提示", "该任务没有可用的文件路径。")
            return False
        QApplication.clipboard().setText(str(target))
        self.status_label.setText("已复制完整文件路径")
        return True

    def copy_task_filename(self, key):
        target = self._task_target_for_key(key)
        if not target:
            QMessageBox.information(self, "提示", "该任务没有可用的文件名。")
            return False
        QApplication.clipboard().setText(target.name)
        self.status_label.setText("已复制文件名")
        return True

    def _delete_local_task_files(self, keys):
        targets = {}
        for key in set(keys):
            target = self._task_target_for_key(key)
            try:
                if target and target.is_file():
                    targets.setdefault(self._manifest_path_key(target), target)
            except OSError:
                continue
        deleted = {}
        failures = []
        for target_key, target in targets.items():
            try:
                size = target.stat().st_size
                target.unlink()
                deleted[target_key] = size
            except OSError as exc:
                failures.append(f"{target.name}：{friendly_error(exc)}")
        if deleted:
            manifest = self._read_checksum_manifest()
            manifest = {
                path: entry
                for path, entry in manifest.items()
                if self._manifest_path_key(path) not in deleted
            }
            try:
                self._write_checksum_manifest(manifest)
            except OSError as exc:
                failures.append(f"下载清单更新失败：{friendly_error(exc)}")
            for key, state in list(self.task_states.items()):
                target_text = str(state.get("target_path") or "").strip()
                if not target_text:
                    continue
                target_key = self._manifest_path_key(target_text)
                if target_key not in deleted:
                    continue
                size = deleted[target_key]
                record = self.task_records.get(key)
                if record is not None:
                    record["received_size"] = 0
                    record["deleted_size"] = size
                state["received_size"] = 0
                state["deleted_size"] = size
                self._update_task_state(key, "本地文件已删除，可重新下载")
                items = self.completed_items.get(key) or self.queue_items.get(key)
                if items:
                    items[2].setText(f"已删除（原 {format_size(size)}）")
                    items[3].setText("—")
                    items[5].setText("—")
                    items[6].setText("—")
            self._reload_checksum_manifest()
            self._rebuild_completed_source_targets()
            self._persist_task_state()
            if self.files_by_key:
                self._refresh_file_table(self.current_folder_path)
            self._refresh_download_summary()
            self._update_task_action_state()
        return len(deleted), sum(deleted.values()), failures

    def confirm_delete_local_files(self, keys):
        existing = {}
        for key in set(keys):
            target = self._task_target_for_key(key)
            try:
                if target and target.is_file():
                    existing.setdefault(self._manifest_path_key(target), target)
            except OSError:
                continue
        if not existing:
            QMessageBox.information(self, "提示", "所选任务没有仍然存在的本地文件。")
            return 0
        total_size = 0
        for target in existing.values():
            try:
                total_size += target.stat().st_size
            except OSError:
                pass
        preview = "\n".join(f"• {target.name}" for target in list(existing.values())[:5])
        if len(existing) > 5:
            preview += f"\n• 以及另外 {len(existing) - 5} 个文件"
        answer = QMessageBox.question(
            self,
            "永久删除本地文件",
            f"确定永久删除 {len(existing)} 个本地文件吗？预计释放 {format_size(total_size)}。\n\n"
            f"{preview}\n\n此操作不会删除 IMA 中的源文件，但本地文件不可恢复。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return 0
        deleted, released, failures = self._delete_local_task_files(keys)
        self.status_label.setText(f"已永久删除 {deleted} 个本地文件，释放 {format_size(released)}")
        if failures:
            QMessageBox.warning(self, "部分文件未删除", "\n".join(failures[:10]))
        return deleted

    def retry_completed_tasks(self, keys):
        if not self.api:
            QMessageBox.information(self, "提示", "请先点击“连接已登录 IMA”，再重新下载或重试任务。")
            return False
        jobs = []
        for key in keys:
            record = self.task_records.get(key)
            if not record or not self._task_can_retry(key):
                continue
            restored = dict(record)
            restored["item"] = dict(record.get("item") or {})
            if (self.task_states.get(key) or {}).get("result") == "completed":
                restored["duplicate_policy"] = "overwrite"
            jobs.append(restored)
        if not jobs:
            QMessageBox.information(self, "提示", "所选任务缺少原始下载信息，无法重新下载或重试。")
            return False
        self._start_download_jobs(jobs, preserve_targets=True)
        return True

    def open_selected_file_path(self, index=None, source_table=None):
        if source_table is None:
            if self.queue_table.hasFocus():
                source_table = self.queue_table
            elif self.completed_table.hasFocus():
                source_table = self.completed_table
            elif self.task_selection_table is not None:
                source_table = self.task_selection_table
            elif self.completed_table.currentIndex().isValid():
                source_table = self.completed_table
            else:
                source_table = self.queue_table
        if index is None or not hasattr(index, "isValid") or not index.isValid():
            index = source_table.currentIndex()
        if not index.isValid():
            QMessageBox.information(self, "提示", "请先在下载任务中选择一个文件。")
            return
        model = source_table.model()
        target_value = model.item(index.row(), 0).data(ROLE_TARGET)
        if not target_value:
            QMessageBox.information(self, "提示", "该任务没有可用的文件路径。")
            return
        key = model.item(index.row(), 0).data(ROLE_KEY)
        if key:
            self.open_task_file_location(key)
            return
        target = Path(target_value)
        folder = target.parent
        if folder.exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder.resolve())))
        else:
            QMessageBox.information(self, "提示", "文件所在目录尚未创建。")

    def _remove_completed_records(self, keys):
        removed = 0
        for key in set(keys):
            if key not in self.completed_items:
                continue
            self._remove_completed_task(key)
            self.task_states.pop(key, None)
            self.task_controls.pop(key, None)
            self.recoverable_keys.discard(key)
            if key not in self.queue_items:
                self.task_records.pop(key, None)
            removed += 1
        if not removed:
            return 0
        self._rebuild_completed_source_targets()
        self._persist_task_state()
        self._refresh_download_summary()
        self._set_operation(self.operation, finished="refresh")
        return removed

    def confirm_remove_completed_records(self, keys):
        keys = {key for key in keys if key in self.completed_items}
        if not keys:
            return 0
        answer = QMessageBox.question(
            self,
            "移除任务记录",
            f"确定从列表移除所选的 {len(keys)} 条记录吗？\n\n本地已经下载的文件不会被删除。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return 0
        return self._remove_completed_records(keys)

    def clear_completed_tasks(self):
        self._remove_completed_records(set(self.completed_items))

    def _move_task_to_completed(self, key, status):
        items = self.queue_items.pop(key, None)
        if not items:
            completed = self.completed_items.get(key)
            if completed:
                self._set_task_row_status(completed, status)
                self._refresh_download_summary()
            return
        values = [item.text() for item in items]
        values[4] = status
        completed = [QStandardItem(value) for value in values]
        for item in completed:
            item.setEditable(False)
        completed[0].setData(key, ROLE_KEY)
        completed[0].setData(self.task_records[key]["target_path"], ROLE_TARGET)
        self._set_task_row_status(completed, status)
        self.completed_model.appendRow(completed)
        self.completed_items[key] = completed
        self.queue_model.removeRow(items[0].row())
        self.task_controls.pop(key, None)
        self._refresh_download_summary()

    def _pump_events(self):
        started = time.monotonic()
        processed = 0
        while processed < 500 and time.monotonic() - started < 0.012:
            try:
                event, data = self.events.get_nowait()
            except queue.Empty:
                break
            processed += 1
            try:
                self._handle_event(event, data)
            except Exception as exc:
                self.status_label.setText(f"界面更新失败：{exc}")

    def _legacy_handle_event(self, event, data):
        if event == "status":
            self.status_label.setText(data)
        elif event == "worker_error":
            operation, message = data
            if operation == "downloading":
                for key in list(self.queue_items):
                    self._update_task_state(key, f"失败：{friendly_error(message)}")
            self._set_operation("idle", f"{operation} 失败", finished=operation)
            QMessageBox.critical(self, "操作失败", message)
        elif event == "connected":
            self.api, self.bases_data = data
            self.knowledge_list.clear()
            for base in self.bases_data:
                title = base.get("title") or base.get("name") or (base.get("basic_info") or {}).get("name") or base.get("knowledge_base_name")
                self.knowledge_list.addItem(title or str(base.get("id")))
            if self.bases_data:
                self.knowledge_list.setCurrentRow(0)
            extra = f"；{len(self.recoverable_keys)} 个任务可继续" if self.recoverable_keys else ""
            if self.files_by_key and self.current_scan_cache_updated:
                extra += f"；已恢复 {len(self.files_by_key)} 个缓存文件"
            self._set_operation("idle", f"连接成功，共 {len(self.bases_data)} 个知识库{extra}", finished="connecting")
        elif event == "scan_progress":
            count, pending = data
            self.status_label.setText(f"扫描中：已发现 {count} 项，待扫描文件夹 {pending}")
        elif event == "scan_batch":
            completed_path, batch = data
            self._append_scan_batch(batch, completed_path)
        elif event == "scan_folder_complete":
            self._mark_folder_complete(data)
        elif event == "scan_folder_failed":
            path, message = data
            status_item = self.folder_status_items.get(path)
            if status_item:
                status_item.setText("读取失败")
                status_item.setToolTip(message)
        elif event == "permission_result":
            if len(data) == 4:
                generation, auth_generation, key, result = data
            else:
                generation, key, result = data
                auth_generation = self.auth_generation
            with self.permission_pending_lock:
                self.permission_pending.discard((generation, auth_generation, key))
            if generation != self.permission_generation or auth_generation != self.auth_generation:
                QTimer.singleShot(0, self._queue_visible_permissions)
                return
            result["auth_generation"] = auth_generation
            self.permission_cache[key] = result
            record = self.files_by_key.get(key)
            if record:
                record["export_allowed"] = result.get("allowed")
                record["permission_reason"] = result.get("reason") or ""
            self._apply_permission_to_visible_item(key, result)
        elif event == "scan_done":
            records, cancelled, failures = data
            try:
                self._save_current_scan_cache(records, cancelled, failures)
            except Exception as exc:
                self.status_label.setText(f"扫描记录暂时无法保存：{friendly_error(exc)}")
            if cancelled:
                self._set_operation("idle", f"扫描已取消，已读取 {len(records)} 项；已读取内容仍可下载", finished="scanning")
            else:
                self.folder_tree.expandToDepth(0)
                self._refresh_all_check_states()
                self._refresh_visible_file_checks()
                self._update_selection_feedback()
                files = sum(record["kind"] == "file" for record in records)
                folders = len(records) - files
                warning = f"；{len(failures)} 个文件夹读取失败，可稍后重试扫描" if failures else ""
                self._set_operation(
                    "idle",
                    f"扫描完成：{folders} 个文件夹，{files} 个文件{warning}",
                    finished="scanning",
                )
        elif event == "job_status":
            key, status = data[:2]
            metadata = data[2] if len(data) > 2 else {}
            self._update_task_state(key, status, **metadata)
            if (self.task_states.get(key) or {}).get("result") in ("completed", "failed", "cancelled"):
                self._move_task_to_completed(key, status)
                self._schedule_file_filter()
        elif event == "download_progress":
            snapshot, current = data
            overall, completed, failed, cancelled, total, active, speed, eta = snapshot
            key, received, expected, status, current_speed, current_eta = current
            self.overall_progress.setValue(max(0, min(1000, round(overall * 10))))
            self.progress_label.setText(
                f"完成 {completed}/{total} · 失败 {failed} · 取消 {cancelled} · "
                f"并发 {active} · {format_size(speed)}/s · 剩余约 {format_duration(eta)}"
            )
            active_items = self.queue_items.get(key)
            items = active_items or self.completed_items.get(key)
            if items:
                percent = received / expected * 100 if expected else 0
                items[2].setText(format_transfer_size(received, expected))
                items[3].setText(f"{percent:.1f}%" if expected else "计算中")
                items[5].setText(f"{format_size(current_speed)}/s" if current_speed > 0 else "—")
                items[6].setText(format_duration(current_eta) if current_eta is not None else "—")
                if status and active_items:
                    self._set_task_row_status(items, status)
            entry = self.task_states.get(key)
            if entry is not None:
                entry["received_size"] = int(received or 0)
                entry["expected_size"] = int(expected or 0)
                now = time.monotonic()
                if now - self.last_progress_state_save >= 5:
                    self.last_progress_state_save = now
                    self._schedule_task_state_save()
        elif event == "download_done":
            batch_cancelled, total, completed, failed, cancelled = data
            self._persist_task_state()
            self._reload_checksum_manifest()
            if not batch_cancelled:
                self.overall_progress.setValue(1000)
            self.progress_label.setText(
                f"已取消整批：完成 {completed}/{total}"
                if batch_cancelled
                else f"全部结束：成功 {completed}，失败 {failed}，取消 {cancelled}"
            )
            status = (
                "下载已取消，未完成文件的断点已保留"
                if batch_cancelled
                else f"下载完成：成功 {completed}，失败 {failed}，取消 {cancelled}"
            )
            if failed and self.recoverable_keys:
                status += "；可在下载任务页继续重试"
            elif failed:
                status += "；请在下载任务页检查权限或失败原因"
            self._set_operation("idle", status, finished="downloading")
            self._refresh_download_summary()

    def _safe_close_event(self, event: QCloseEvent):
        if not (self.connect_active or self.scan_active or self.download_active):
            self._persist_task_state()
            event.accept()
            return
        answer = QMessageBox.question(
            self,
            "任务仍在进行",
            "当前任务尚未结束。是否安全取消任务并退出？\n未完成下载会保留 .part 断点。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.pending_close = True
            if self.download_active:
                for key in list(self.queue_items):
                    self._update_task_state(key, "已取消，等待下次继续")
            self._persist_task_state()
            self.connect_cancel_event.set()
            self.scan_cancel_event.set()
            self.download_cancel_event.set()
            self.pause_event.clear()
            self.status_label.setText("正在安全结束任务并退出…")
        event.ignore()


def ui_smoke_test():
    global AUTH_DIR, TASK_FILE
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    old_auth_dir = AUTH_DIR
    old_task_file = TASK_FILE
    temporary_state = tempfile.TemporaryDirectory(prefix="ima-ui-state-")
    AUTH_DIR = Path(temporary_state.name)
    TASK_FILE = AUTH_DIR / "download_tasks.json"
    app = QApplication.instance() or QApplication([])
    app.setFont(QFont("Microsoft YaHei UI", 9))
    window = MainWindow()
    sample = [
        {"kind": "folder", "path": "", "full_path": "/7月", "title": "7月", "item": {}, "kb": "kb", "folder_id": "f1"},
        {"kind": "folder", "path": "/7月", "full_path": "/7月/7.19", "title": "7.19", "item": {}, "kb": "kb", "folder_id": "f2"},
        {"kind": "file", "path": "/7月/7.19", "full_path": "/7月/7.19", "title": "A.pdf", "item": {"media_id": "a", "file_size": "100", "media_type_info": {"name": "PDF"}}, "kb": "kb", "folder_id": ""},
        {"kind": "file", "path": "/7月/7.19", "full_path": "/7月/7.19", "title": "B.pdf", "item": {"media_id": "b", "file_size": "200", "media_type_info": {"name": "PDF"}}, "kb": "kb", "folder_id": ""},
    ]
    window._populate_scan(sample)
    first_key = next(iter(window.files_by_key))
    window.selected_keys.add(first_key)
    window._refresh_all_check_states()
    partial = window.folder_items["/7月"].checkState() == Qt.CheckState.PartiallyChecked
    window.set_all_selected(True)
    checked = window.folder_items["/7月"].checkState() == Qt.CheckState.Checked
    window._refresh_file_table("/7月/7.19")
    download_page_ok = window.tabs.count() == 4 and window.task_tabs.count() == 3 and bool(window.open_folder_button and window.open_file_button)
    context_menu_ok = (
        window.file_table.contextMenuPolicy() == Qt.ContextMenuPolicy.CustomContextMenu
        and window.folder_tree.contextMenuPolicy() == Qt.ContextMenuPolicy.CustomContextMenu
        and window.queue_table.contextMenuPolicy() == Qt.ContextMenuPolicy.CustomContextMenu
        and window.queue_table.selectionMode() == QAbstractItemView.SelectionMode.ExtendedSelection
        and window.completed_table.contextMenuPolicy() == Qt.ContextMenuPolicy.CustomContextMenu
        and window.completed_table.selectionMode() == QAbstractItemView.SelectionMode.ExtendedSelection
    )
    permission_ui_ok = bool(
        window.file_model.columnCount() == 8
        and window.file_model.horizontalHeaderItem(6).text() == "导出权限"
        and window.file_table.isColumnHidden(7)
        and window.current_permission_items[first_key].text() == "待检测"
    )
    download_metrics_ui_ok = bool(
        window.queue_model.columnCount() == 7
        and window.completed_model.columnCount() == 7
        and window.queue_model.horizontalHeaderItem(2).text() == "已下载 / 预计大小"
        and window.completed_model.horizontalHeaderItem(2).text() == "已下载 / 预计大小"
        and window.segment_combo.currentData() == "auto"
    )
    failed_row = window._task_row(
        {
            "key": "ui-failed",
            "title": "失败示例.pdf",
            "path": "/7月",
            "target_path": "",
            "item": {"file_size": 100},
        },
        "失败：测试",
    )
    task_ui_ok = bool(
        window.resume_tasks_button.text() == "重试失败 / 继续未完成"
        and window.open_folder_button.text() == "打开保存目录"
        and window.open_file_button.text() == "定位所选文件"
        and not window.open_file_button.isEnabled()
        and window.task_queue_stat.text() == "队列 0"
        and window.task_deleted_stat.text() == "已删除 0"
        and failed_row[4].foreground().color().name() == "#b42318"
    )
    result = {
        "ok": bool(
            partial
            and checked
            and len(window.selected_keys) == 2
            and download_page_ok
            and context_menu_ok
            and permission_ui_ok
            and download_metrics_ui_ok
            and task_ui_ok
        ),
        "qt": True,
        "three_columns": True,
        "tri_state": partial,
        "select_all": checked,
        "download_page": download_page_ok,
        "open_path_actions": download_page_ok,
        "context_download": context_menu_ok,
        "permission_column": permission_ui_ok,
        "download_metrics_columns": download_metrics_ui_ok,
        "task_overview_and_locator": task_ui_ok,
    }
    if sys.stdout is not None:
        print(json.dumps(result, ensure_ascii=False))
    window.close()
    app.processEvents()
    AUTH_DIR = old_auth_dir
    TASK_FILE = old_task_file
    temporary_state.cleanup()
    return 0 if result["ok"] else 1


def product_smoke_test():
    global AUTH_DIR, TASK_FILE
    old_auth_dir = AUTH_DIR
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    old_task_file = TASK_FILE
    try:
        with tempfile.TemporaryDirectory(prefix="ima-v360-test-") as temporary_dir:
            AUTH_DIR = Path(temporary_dir) / "state"
            AUTH_DIR.mkdir()
            TASK_FILE = AUTH_DIR / "download_tasks.json"
            app = QApplication.instance() or QApplication([])
            app.setFont(QFont("Microsoft YaHei UI", 9))
            window = MainWindow()
            sample = [
                {"kind": "folder", "path": "", "full_path": "/7月", "title": "7月", "item": {}, "kb": "kb", "folder_id": "f1"},
                {"kind": "file", "path": "/7月", "full_path": "/7月", "title": "研报A.pdf", "item": {"media_id": "a", "file_size": 100, "update_time": 20, "media_type_info": {"name": "PDF"}, "raw_file_url": "https://sensitive.invalid/file", "authorization": "test-secret"}, "kb": "kb", "folder_id": ""},
                {"kind": "file", "path": "/7月", "full_path": "/7月", "title": "研报B.docx", "item": {"media_id": "b", "file_size": 200, "update_time": 10, "media_type_info": {"name": "Word"}}, "kb": "kb", "folder_id": ""},
            ]
            window._populate_scan(sample)
            window.filter_scope_combo.setCurrentIndex(1)
            window.search_edit.setText("研报A")
            window.filter_type_combo.setCurrentIndex(1)
            window._refresh_file_table("")
            filter_ok = window.file_model.rowCount() == 1

            duplicate_a = dict(window.files_by_key["kb|a"])
            duplicate_a["item"] = dict(duplicate_a["item"])
            duplicate_a["source_key"] = "kb|a"
            duplicate_b = dict(duplicate_a)
            duplicate_b["item"] = dict(duplicate_a["item"])
            duplicate_b["item"]["media_id"] = "c"
            duplicate_b["source_key"] = "kb|c"
            planned = window._plan_download_jobs([duplicate_a, duplicate_b], Path(temporary_dir), "smart")
            targets = {record["target_path"] for record in planned}
            temporary_paths = {record["temporary_path"] for record in planned}
            collision_ok = len(targets) == 2 and len(temporary_paths) == 2

            window._prepare_queue(planned)
            first_control_key = planned[0]["key"]
            second_control_key = planned[1]["key"]
            window._handle_event(
                "download_progress",
                ((12.5, 0, 0, 0, 2, 1, 50.0, 3.0), (second_control_key, 25, 200, "下载中", 50.0, 3.0)),
            )
            expected_size_ok = bool(
                window.queue_items[second_control_key][2].text() == "25 B / 200 B"
                and window.task_states[second_control_key].get("received_size") == 25
                and window.task_states[second_control_key].get("expected_size") == 200
            )
            pause_count = window.pause_task_keys({first_control_key})
            independent_pause_ok = bool(
                pause_count == 1
                and window.task_controls[first_control_key]["pause"].is_set()
                and not window.task_controls[second_control_key]["pause"].is_set()
            )
            resume_count = window.resume_task_keys({first_control_key})
            independent_resume_ok = bool(
                resume_count == 1 and not window.task_controls[first_control_key]["pause"].is_set()
            )
            priority_count = window.prioritize_task_keys({second_control_key})
            queued_command = window.download_command_queue.get_nowait()
            priority_ok = bool(
                priority_count == 1
                and queued_command[0] == "priority"
                and second_control_key in queued_command[1]
            )
            cancel_count = window.cancel_task_keys({first_control_key})
            independent_cancel_ok = bool(
                cancel_count == 1
                and window.task_controls[first_control_key]["cancel"].is_set()
                and not window.task_controls[second_control_key]["cancel"].is_set()
            )
            window.task_controls[first_control_key]["cancel"].clear()
            window._handle_event(
                "permission_result",
                (
                    window.permission_generation,
                    "kb|a",
                    {
                        "state": "allowed",
                        "allowed": True,
                        "action": 1,
                        "reason": "测试允许导出",
                        "checked_at": time.time(),
                    },
                ),
            )
            permission_event_ok = bool(
                window.permission_cache.get("kb|a", {}).get("allowed") is True
                and window.current_permission_items.get("kb|a")
                and window.current_permission_items["kb|a"].text() == "可下载"
                and window.current_permission_items["kb|a"].toolTip() == "测试允许导出"
            )
            window._persist_task_state()
            saved_text = TASK_FILE.read_text("utf-8")
            persistence_safe = all(value not in saved_text.casefold() for value in ("x-ima-cookie", "jump_url", "authorization", "signature"))
            saved_key = planned[0]["key"]
            window.current_scan_kb_id = "kb"
            window.direct_scanned_paths = {"", "/7月"}
            window.scanned_paths = {"", "/7月"}
            cache_saved = window._save_current_scan_cache(sample, False, [])
            cache_text = window._scan_cache_path().read_text("utf-8")
            scan_cache_safe = bool(
                cache_saved
                and "kb|a" not in cache_text
                and "sensitive.invalid" not in cache_text
                and "authorization" not in cache_text.casefold()
            )

            completed_target = Path(temporary_dir) / "finished" / "研报完成.pdf"
            completed_target.parent.mkdir(parents=True, exist_ok=True)
            completed_target.write_bytes(b"completed-file")
            completed_record = dict(planned[1])
            completed_record["item"] = dict(planned[1].get("item") or {})
            completed_record["key"] = "completed-context-test"
            completed_record["target_path"] = str(completed_target)
            completed_record["destination_root"] = str(Path(temporary_dir))
            window.task_records[completed_record["key"]] = completed_record
            completed_entry = window._record_to_task(completed_record)
            completed_entry.update({"status": "完成并校验通过", "result": "completed", "updated": int(time.time())})
            window.task_states[completed_record["key"]] = completed_entry
            completed_items = window._task_row(completed_record, completed_entry["status"])
            window.completed_model.appendRow(completed_items)
            window.completed_items[completed_record["key"]] = completed_items
            window.completed_table.selectRow(completed_items[0].row())
            window._refresh_download_summary()
            locator_state_ok = bool(
                window.open_file_button.isEnabled()
                and window.task_success_stat.text().startswith("完成 ")
                and "条任务记录" in window.download_page_summary.text()
            )
            window.task_controls[completed_record["key"]] = {
                "pause": threading.Event(),
                "cancel": threading.Event(),
            }
            late_cancel_count = window.cancel_task_keys({completed_record["key"]})
            terminal_state_guard = bool(
                late_cancel_count == 0
                and window.task_states[completed_record["key"]].get("result") == "completed"
                and completed_record["key"] in window.completed_items
            )

            path_resolved = window._task_target_for_key(completed_record["key"]) == completed_target
            copy_path_ok = window.copy_task_path(completed_record["key"])
            clipboard_path_ok = QApplication.clipboard().text() == str(completed_target)
            copy_name_ok = window.copy_task_filename(completed_record["key"])
            clipboard_name_ok = QApplication.clipboard().text() == completed_target.name
            captured_retry = {}

            def capture_retry(jobs, preserve_targets=False):
                captured_retry["jobs"] = jobs
                captured_retry["preserve_targets"] = preserve_targets

            window.api = object()
            window._start_download_jobs = capture_retry
            retry_ok = window.retry_completed_tasks({completed_record["key"]})
            retry_job = (captured_retry.get("jobs") or [{}])[0]
            retry_preserves_target = bool(
                retry_ok
                and captured_retry.get("preserve_targets")
                and retry_job.get("target_path") == str(completed_target)
                and retry_job.get("duplicate_policy") == "overwrite"
            )

            missing_record = dict(completed_record)
            missing_record["key"] = "missing-context-test"
            missing_record["target_path"] = str(completed_target.parent / "missing.pdf")
            window.task_records[missing_record["key"]] = missing_record
            missing_target = window._task_target_for_key(missing_record["key"])
            missing_guard_ok = bool(
                missing_target
                and not missing_target.is_file()
                and missing_target.parent.is_dir()
                and window._task_can_retry(missing_record["key"])
            )

            delete_target = Path(temporary_dir) / "finished" / "待删除.pdf"
            delete_target.write_bytes(b"delete-local-file")
            delete_record = dict(completed_record)
            delete_record["item"] = dict(completed_record.get("item") or {})
            delete_record["key"] = "delete-local-file-test"
            delete_record["target_path"] = str(delete_target)
            delete_record["received_size"] = delete_target.stat().st_size
            delete_record["expected_size"] = delete_target.stat().st_size
            window.task_records[delete_record["key"]] = delete_record
            delete_entry = window._record_to_task(delete_record)
            delete_entry.update(
                {
                    "status": "完成并校验通过",
                    "result": "completed",
                    "updated": int(time.time()),
                    "received_size": delete_target.stat().st_size,
                    "expected_size": delete_target.stat().st_size,
                }
            )
            window.task_states[delete_record["key"]] = delete_entry
            delete_items = window._task_row(delete_record, delete_entry["status"])
            window.completed_model.appendRow(delete_items)
            window.completed_items[delete_record["key"]] = delete_items

            orphan_target = Path(temporary_dir) / "finished" / "仅清单保留.pdf"
            orphan_target.write_bytes(b"manifest-only-file")
            manifest = {
                str(delete_target.resolve()).replace("\\", "/"): {
                    "md5": hashlib.md5(delete_target.read_bytes()).hexdigest(),
                    "size": delete_target.stat().st_size,
                    "updated": int(time.time()),
                    "source_id": "kb|delete",
                    "source_title": delete_target.name,
                    "source_path": "/7月",
                    "knowledge_base_id": "kb",
                    "media_id": "delete",
                },
                str(orphan_target.resolve()).replace("\\", "/"): {
                    "md5": hashlib.md5(orphan_target.read_bytes()).hexdigest(),
                    "size": orphan_target.stat().st_size,
                    "updated": int(time.time()),
                    "source_id": "kb|orphan",
                    "source_title": orphan_target.name,
                    "source_path": "/历史目录",
                    "knowledge_base_id": "kb",
                    "media_id": "orphan",
                },
            }
            window._write_checksum_manifest(manifest)
            window._reload_checksum_manifest()
            deleted_count, released_size, delete_failures = window._delete_local_task_files(
                {delete_record["key"]}
            )
            local_delete_ok = bool(
                deleted_count == 1
                and released_size == len(b"delete-local-file")
                and not delete_failures
                and not delete_target.exists()
                and window.task_states[delete_record["key"]].get("result") == "deleted"
                and delete_record["key"] in window.task_records
                and window.task_deleted_stat.text() == "已删除 1"
                and all(
                    window._manifest_path_key(path) != window._manifest_path_key(delete_target)
                    for path in window._read_checksum_manifest()
                )
            )
            removed_count = window._remove_completed_records({completed_record["key"]})
            remove_keeps_file = bool(
                removed_count == 1
                and completed_target.is_file()
                and completed_record["key"] not in window.completed_items
                and completed_record["key"] not in window.task_states
                and completed_record["key"] not in window.task_records
            )
            completed_actions_ok = bool(
                path_resolved
                and copy_path_ok
                and clipboard_path_ok
                and copy_name_ok
                and clipboard_name_ok
            )
            for index in range(520):
                history_key = f"history-{index}"
                history_record = {
                    "kind": "file",
                    "path": "/历史",
                    "full_path": "/历史",
                    "title": f"历史文件-{index}.pdf",
                    "item": {"media_id": history_key, "file_size": index + 1, "media_type_info": {"name": "PDF"}},
                    "kb": "kb",
                    "folder_id": "",
                    "key": history_key,
                    "source_key": f"kb|{history_key}",
                    "target_path": "",
                    "destination_root": temporary_dir,
                    "duplicate_policy": "smart",
                }
                history_entry = window._record_to_task(history_record)
                history_entry.update(
                    {
                        "status": "完成并校验通过",
                        "result": "completed",
                        "updated": 1_700_000_000 + index,
                    }
                )
                window.task_records[history_key] = history_record
                window.task_states[history_key] = history_entry
            window._persist_task_state()
            saved_payload = json.loads(TASK_FILE.read_text("utf-8"))
            history_unbounded = len(saved_payload.get("tasks") or []) >= 520
            window.close()
            app.processEvents()

            TASK_FILE.write_text("{损坏的任务记录", "utf-8")
            (AUTH_DIR / "download_checksums.json").write_text("{损坏的下载清单", "utf-8")
            restored = MainWindow()
            restore_ok = saved_key in restored.recoverable_keys and saved_key in restored.task_records
            backup_restore_ok = bool(
                len(restored.task_states) >= 520
                and delete_record["key"] in restored.task_states
            )
            manifest_recovery_ok = any(
                restored._manifest_path_key(entry.get("target_path"))
                == restored._manifest_path_key(orphan_target)
                for entry in restored.task_states.values()
                if entry.get("target_path")
            )
            restored.bases_data = [{"id": "kb", "title": "测试知识库"}]
            restored._knowledge_base_changed(0)
            scan_cache_restore_ok = bool(
                "kb|a" in restored.files_by_key
                and restored.scan_button.text() == "刷新所选知识库"
                and restored.folder_status_items[""].text() == "完整缓存"
            )
            restored.close()
            app.processEvents()
            result = {
                "ok": bool(
                    filter_ok
                    and collision_ok
                    and persistence_safe
                    and restore_ok
                    and history_unbounded
                    and backup_restore_ok
                    and manifest_recovery_ok
                    and scan_cache_safe
                    and scan_cache_restore_ok
                    and expected_size_ok
                    and local_delete_ok
                    and completed_actions_ok
                    and retry_preserves_target
                    and missing_guard_ok
                    and remove_keeps_file
                    and independent_pause_ok
                    and independent_resume_ok
                    and independent_cancel_ok
                    and priority_ok
                    and permission_event_ok
                    and terminal_state_guard
                    and locator_state_ok
                ),
                "search_filter": filter_ok,
                "collision_safe": collision_ok,
                "task_persistence": restore_ok,
                "full_history_and_backup": history_unbounded and backup_restore_ok,
                "manifest_history_recovery": manifest_recovery_ok,
                "scan_cache_restore": scan_cache_safe and scan_cache_restore_ok,
                "expected_size_progress": expected_size_ok,
                "delete_local_file": local_delete_ok,
                "persistence_redacted": persistence_safe,
                "completed_file_actions": completed_actions_ok,
                "completed_retry": retry_preserves_target,
                "missing_file_guard": missing_guard_ok,
                "remove_record_keeps_file": remove_keeps_file,
                "individual_pause_resume": independent_pause_ok and independent_resume_ok,
                "individual_cancel": independent_cancel_ok,
                "priority_queue": priority_ok,
                "permission_event": permission_event_ok,
                "terminal_state_guard": terminal_state_guard,
                "task_overview_and_locator": locator_state_ok,
            }
            if sys.stdout is not None:
                print(json.dumps(result, ensure_ascii=False))
            return 0 if result["ok"] else 1
    finally:
        AUTH_DIR = old_auth_dir
        TASK_FILE = old_task_file


def dedupe_smoke_test():
    global AUTH_DIR, TASK_FILE
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    old_auth_dir = AUTH_DIR
    old_task_file = TASK_FILE
    content = b"%PDF-1.4\n" + b"IMA-v3.6.0" * 1024
    digest = hashlib.md5(content).hexdigest()

    class Handler(BaseHTTPRequestHandler):
        request_count = 0

        def do_GET(self):
            type(self).request_count += 1
            offset = 0
            range_header = self.headers.get("Range", "")
            if range_header.startswith("bytes="):
                try:
                    offset = int(range_header[6:].split("-", 1)[0] or 0)
                except ValueError:
                    offset = 0
            payload = content[offset:]
            self.send_response(206 if offset else 200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(payload)))
            if offset:
                self.send_header("Content-Range", f"bytes {offset}-{len(content) - 1}/{len(content)}")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever, name="ima-dedupe-test-http", daemon=True)
    server_thread.start()
    original_media_url = ImaApi.media_url
    media_url_calls = 0
    window = None
    try:
        with tempfile.TemporaryDirectory(prefix="ima-v360-dedupe-") as temporary_dir:
            root = Path(temporary_dir)
            AUTH_DIR = root / "state"
            AUTH_DIR.mkdir()
            TASK_FILE = AUTH_DIR / "download_tasks.json"
            base = root / "downloads"
            app = QApplication.instance() or QApplication([])
            app.setFont(QFont("Microsoft YaHei UI", 9))
            window = MainWindow()
            window.api = object()
            window._auth_snapshot = lambda: ({}, 0)

            def local_media_url(_self, _knowledge_base_id, _item):
                nonlocal media_url_calls
                media_url_calls += 1
                return f"http://127.0.0.1:{server.server_port}/sample.pdf"

            ImaApi.media_url = local_media_url

            def record(title, media_id, include_md5=False):
                item = {
                    "media_id": media_id,
                    "file_size": len(content),
                    "update_time": 1_700_000_000_000,
                    "media_type_info": {"name": "PDF"},
                }
                if include_md5:
                    item["md5_sum"] = digest
                source_key = f"kb|{media_id}"
                return {
                    "key": source_key,
                    "source_key": source_key,
                    "kb": "kb",
                    "path": "/July/7.19",
                    "title": title,
                    "kind": "file",
                    "item": item,
                }

            fresh_target = base / "July" / "7.19" / "fresh.pdf"
            for run in range(3):
                jobs = window._plan_download_jobs(
                    [record("fresh.pdf", "fresh", include_md5=run == 2)], base, "smart"
                )
                window._download_worker(jobs, 1, base)

            legacy_target = base / "July" / "7.19" / "legacy.pdf"
            legacy_target.parent.mkdir(parents=True, exist_ok=True)
            legacy_target.write_bytes(content)
            manifest_path = AUTH_DIR / "download_checksums.json"
            manifest = json.loads(manifest_path.read_text("utf-8"))
            legacy_key = str(legacy_target.resolve()).replace("\\", "/")
            manifest[legacy_key] = {
                "md5": digest,
                "size": len(content),
                "updated": 1_700_000_000,
            }
            manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), "utf-8")
            for run in range(3):
                jobs = window._plan_download_jobs(
                    [record("legacy.pdf", "legacy", include_md5=run >= 1)], base, "smart"
                )
                window._download_worker(jobs, 1, base)

            final_manifest = json.loads(manifest_path.read_text("utf-8"))
            legacy_entry = final_manifest[legacy_key]
            files = [path for path in base.rglob("*") if path.is_file()]
            duplicate_files = [
                path for path in files if re.search(r" \(\d+\)$", path.stem)
            ]
            part_files = list(base.rglob("*.part"))
            result = {
                "ok": bool(
                    fresh_target.is_file()
                    and legacy_target.is_file()
                    and len(files) == 2
                    and media_url_calls == 1
                    and Handler.request_count == 1
                    and not duplicate_files
                    and not part_files
                    and legacy_entry.get("source_id") == "kb|legacy"
                    and legacy_entry.get("source_md5") == digest
                ),
                "fresh_three_runs_one_request": media_url_calls == 1 and Handler.request_count == 1,
                "old_manifest_upgraded": bool(
                    legacy_entry.get("source_id")
                    and "source_size" in legacy_entry
                    and "source_update_time" in legacy_entry
                    and "source_md5" in legacy_entry
                ),
                "later_md5_no_redownload": media_url_calls == 1,
                "no_duplicate_files": len(files) == 2 and not duplicate_files and not part_files,
            }
            if sys.stdout is not None:
                print(json.dumps(result, ensure_ascii=False))
            return 0 if result["ok"] else 1
    finally:
        ImaApi.media_url = original_media_url
        if window is not None:
            window.close()
            app.processEvents()
        server.shutdown()
        server.server_close()
        AUTH_DIR = old_auth_dir
        TASK_FILE = old_task_file


def permission_smoke_test():
    global TASK_FILE
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    old_task_file = TASK_FILE
    original_permission_details = ImaApi.media_permission_details
    calls = []
    window = None
    try:
        with tempfile.TemporaryDirectory(prefix="ima-v360-permission-") as temporary_dir:
            TASK_FILE = Path(temporary_dir) / "download_tasks.json"
            app = QApplication.instance() or QApplication([])
            app.setFont(QFont("Microsoft YaHei UI", 9))
            window = MainWindow()
            window.api = object()
            window._auth_snapshot = lambda: ({}, 0)

            def fake_permission(_self, _knowledge_base_id, item):
                media_id = str(item.get("media_id") or "")
                calls.append(media_id)
                if media_id == "allowed":
                    return {"allowed": True, "action": 1, "reason": "允许导出测试"}
                return {"allowed": False, "action": 3, "reason": "不可导出测试"}

            ImaApi.media_permission_details = fake_permission
            sample = [
                {
                    "kind": "file",
                    "path": "",
                    "full_path": "",
                    "title": "allowed.pdf",
                    "item": {"media_id": "allowed", "file_size": 100, "media_type_info": {"name": "PDF"}},
                    "kb": "kb",
                    "folder_id": "",
                },
                {
                    "kind": "file",
                    "path": "",
                    "full_path": "",
                    "title": "denied.pdf",
                    "item": {"media_id": "denied", "file_size": 200, "media_type_info": {"name": "PDF"}},
                    "kb": "kb",
                    "folder_id": "",
                },
            ]
            window._populate_scan(sample)
            window._queue_visible_permissions()
            deadline = time.time() + 3
            while time.time() < deadline and len(window.permission_cache) < 2:
                app.processEvents()
                time.sleep(0.02)
            app.processEvents()

            allowed_key = "kb|allowed"
            denied_key = "kb|denied"
            allowed_ok = bool(
                window.permission_cache.get(allowed_key, {}).get("allowed") is True
                and window.current_permission_items.get(allowed_key)
                and window.current_permission_items[allowed_key].text() == "可下载"
                and window.current_permission_items[allowed_key].toolTip() == "允许导出测试"
            )
            denied_ok = bool(
                window.permission_cache.get(denied_key, {}).get("allowed") is False
                and window.current_permission_items.get(denied_key)
                and window.current_permission_items[denied_key].text() == "不可下载"
                and window.current_permission_items[denied_key].toolTip() == "不可导出测试"
            )
            calls_after_first = len(calls)
            window._queue_visible_permissions()
            app.processEvents()
            time.sleep(0.1)
            app.processEvents()
            cache_dedup_ok = calls_after_first == 2 and len(calls) == 2

            old_generation = window.permission_generation - 1
            window._handle_event(
                "permission_result",
                (
                    old_generation,
                    allowed_key,
                    {
                        "state": "denied",
                        "allowed": False,
                        "action": 3,
                        "reason": "旧扫描结果",
                        "checked_at": time.time(),
                    },
                ),
            )
            stale_result_ignored = window.permission_cache.get(allowed_key, {}).get("allowed") is True
            window.api = None
            previous_auth_generation = window.auth_generation
            window.auth_generation += 1
            window._handle_event(
                "permission_result",
                (
                    window.permission_generation,
                    previous_auth_generation,
                    allowed_key,
                    {
                        "state": "denied",
                        "allowed": False,
                        "action": 3,
                        "reason": "旧登录状态结果",
                        "checked_at": time.time(),
                    },
                ),
            )
            stale_auth_ignored = bool(
                window.permission_cache.get(allowed_key, {}).get("allowed") is True
                and window._valid_permission_cache(allowed_key) is None
            )
            result = {
                "ok": bool(
                    allowed_ok
                    and denied_ok
                    and cache_dedup_ok
                    and stale_result_ignored
                    and stale_auth_ignored
                ),
                "allowed_state": allowed_ok,
                "denied_state": denied_ok,
                "cache_dedup": cache_dedup_ok,
                "stale_generation_ignored": stale_result_ignored,
                "stale_auth_generation_ignored": stale_auth_ignored,
            }
            if sys.stdout is not None:
                print(json.dumps(result, ensure_ascii=False))
            return 0 if result["ok"] else 1
    finally:
        ImaApi.media_permission_details = original_permission_details
        if window is not None:
            window.close()
            app.processEvents()
        TASK_FILE = old_task_file


def secure_media_smoke_test():
    api = ImaApi({})
    original_post = api.post
    original_secure_post = api.secure_post
    original_permission = api.media_permission
    try:
        permission_responses = iter(
            (
                {
                    "media_perm_info": {
                        "action": 1,
                        "toast_text": "当前内容已被设为可查看、不可导出",
                    }
                },
                {"media_perm_info": {"action": 1, "toast_text": "允许导出"}},
            )
        )
        api.post = lambda *_args, **_kwargs: next(permission_responses)
        denied = api.media_permission_details("kb", {"media_id": "denied"})
        allowed = api.media_permission_details("kb", {"media_id": "allowed"})

        api.media_permission = lambda *_args, **_kwargs: (True, "允许导出")
        api.post = lambda *_args, **_kwargs: {
            "code": 0,
            "action": 2,
            "toast_text": "请升级最新版本后再试",
        }
        secure_calls = []

        def fake_secure_post(path, body, session=None):
            secure_calls.append((path, dict(body)))
            return {
                "code": 0,
                "action": 1,
                "jump_url_info": {
                    "url": "https://download.invalid/file",
                    "headers": {"X-Ima-Sign": "test-signature"},
                },
            }

        api.secure_post = fake_secure_post
        link = api.media_url("kb", {"media_id": "media"})
        header_sanitizing = ImaApi._download_headers(
            {
                "X-Ima-Sign": "ok",
                "Bad\r\nHeader": "drop",
                "Empty": "",
            }
        )
        encrypted_key = api._crypto_public_key.encrypt(
            b"0123456789abcdef",
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        result = {
            "ok": bool(
                denied["allowed"] is False
                and allowed["allowed"] is True
                and len(secure_calls) == 1
                and isinstance(link, MediaLink)
                and str(link) == "https://download.invalid/file"
                and link.headers.get("X-Ima-Sign") == "test-signature"
                and header_sanitizing == {"X-Ima-Sign": "ok"}
                and len(encrypted_key) == 256
                and ImaApi._token_expiry("1800000000000") == 1_800_000_000
                and export_filename("测试笔记", {"media_type": 11}) == "测试笔记.html"
                and download_expected_size({"media_type": 11, "file_size": 136}) == 0
                and item_md5({"media_type_info": {"name": "笔记"}, "md5": "source"}) == "source"
            ),
            "denial_text_enforced": denied["allowed"] is False,
            "allowed_action_preserved": allowed["allowed"] is True,
            "secure_fallback": len(secure_calls) == 1,
            "media_headers_preserved": link.headers.get("X-Ima-Sign") == "test-signature",
            "header_injection_rejected": header_sanitizing == {"X-Ima-Sign": "ok"},
            "rsa_oaep_sha256": len(encrypted_key) == 256,
            "dynamic_note_export": bool(
                export_filename("测试笔记", {"media_type": 11}) == "测试笔记.html"
                and download_expected_size({"media_type": 11, "file_size": 136}) == 0
            ),
        }
        if sys.stdout is not None:
            print(json.dumps(result, ensure_ascii=False))
        return 0 if result["ok"] else 1
    finally:
        api.post = original_post
        api.secure_post = original_secure_post
        api.media_permission = original_permission
        api.s.close()


def advanced_download_smoke_test():
    global AUTH_DIR, TASK_FILE
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    old_auth_dir = AUTH_DIR
    old_task_file = TASK_FILE
    block = b"IMA-v3.6.0-range-test-"
    content = b"%PDF-1.4\n" + (block * ((5 * 1024 * 1024 // len(block)) + 1))[: 5 * 1024 * 1024]
    digest = hashlib.md5(content).hexdigest()

    class Handler(BaseHTTPRequestHandler):
        lock = threading.Lock()
        active = 0
        peak = 0
        requests = []

        def do_GET(self):
            mode = self.path.strip("/").split("/", 1)[0]
            media_id = self.path.rstrip("/").rsplit("/", 1)[-1]
            supports_range = mode in {"range", "badpiece", "badresume"}
            range_header = self.headers.get("Range", "")
            start = 0
            end = len(content) - 1
            if supports_range and range_header:
                match = re.fullmatch(r"bytes=(\d+)-(\d*)", range_header)
                if match:
                    start = int(match.group(1))
                    if match.group(2):
                        end = min(end, int(match.group(2)))
            payload = content[start : end + 1]
            response_start = start
            response_end = end
            if mode == "badpiece" and range_header and not (start == 0 and end == 0):
                response_start = 0
                response_end = max(0, len(payload) - 1)
            elif mode == "badresume" and range_header and start > 0:
                payload = content[: len(payload)]
                response_start = 0
                response_end = max(0, len(payload) - 1)
            with type(self).lock:
                type(self).active += 1
                type(self).peak = max(type(self).peak, type(self).active)
                type(self).requests.append((media_id, range_header, start, end))
            try:
                if supports_range and range_header:
                    self.send_response(206)
                    self.send_header(
                        "Content-Range", f"bytes {response_start}-{response_end}/{len(content)}"
                    )
                    self.send_header("Accept-Ranges", "bytes")
                else:
                    self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                delay = (
                    0.01
                    if media_id == "seg" and len(payload) > 1
                    else 0.006
                    if media_id == "pause"
                    else 0.001
                )
                for offset in range(0, len(payload), 64 * 1024):
                    self.wfile.write(payload[offset : offset + 64 * 1024])
                    self.wfile.flush()
                    if delay:
                        time.sleep(delay)
            except OSError:
                pass
            finally:
                with type(self).lock:
                    type(self).active = max(0, type(self).active - 1)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever, name="ima-range-test-http", daemon=True)
    server_thread.start()
    original_media_url = ImaApi.media_url
    window = None
    try:
        with tempfile.TemporaryDirectory(prefix="ima-v360-download-") as temporary_dir:
            root = Path(temporary_dir)
            AUTH_DIR = root / "state"
            AUTH_DIR.mkdir()
            TASK_FILE = AUTH_DIR / "download_tasks.json"
            base = root / "downloads"
            app = QApplication.instance() or QApplication([])
            app.setFont(QFont("Microsoft YaHei UI", 9))
            window = MainWindow()
            window._auth_snapshot = lambda: ({}, 0)

            def local_media_url(_self, _knowledge_base_id, item):
                media_id = str(item.get("media_id") or "file")
                mode = media_id if media_id in {"plain", "badpiece", "badresume"} else "range"
                return f"http://127.0.0.1:{server.server_port}/{mode}/{media_id}"

            ImaApi.media_url = local_media_url

            def record(media_id, title, include_md5=True, source_md5=None):
                source_key = f"kb|{media_id}"
                item = {
                    "media_id": media_id,
                    "file_size": len(content),
                    "update_time": 1_700_000_000_000,
                    "media_type_info": {"name": "PDF"},
                }
                if include_md5:
                    item["md5_sum"] = source_md5 or digest
                return {
                    "key": source_key,
                    "source_key": source_key,
                    "kb": "kb",
                    "path": "",
                    "title": title,
                    "kind": "file",
                    "item": item,
                }

            mismatched_source_md5 = "0" * 32
            segmented_jobs = window._plan_download_jobs(
                [record("seg", "segmented.pdf", source_md5=mismatched_source_md5)], base, "smart"
            )
            window._download_worker(segmented_jobs, 1, base, 4)
            segmented_target = Path(segmented_jobs[0]["target_path"])

            fallback_jobs = window._plan_download_jobs([record("plain", "fallback.pdf")], base, "smart")
            window._download_worker(fallback_jobs, 1, base, 4)
            fallback_target = Path(fallback_jobs[0]["target_path"])

            badpiece_jobs = window._plan_download_jobs(
                [record("badpiece", "badpiece.pdf", include_md5=False)], base, "smart"
            )
            window._download_worker(badpiece_jobs, 1, base, 4)
            badpiece_target = Path(badpiece_jobs[0]["target_path"])

            badresume_target = base / "badresume.pdf"
            badresume_target.parent.mkdir(parents=True, exist_ok=True)
            badresume_part = badresume_target.with_name(badresume_target.name + ".part")
            badresume_offset = 1024 * 1024
            badresume_part.write_bytes(content[:badresume_offset])
            badresume_jobs = window._plan_download_jobs(
                [record("badresume", "badresume.pdf", include_md5=False)], base, "smart"
            )
            window._download_worker(badresume_jobs, 1, base, 1)

            legacy_target = base / "legacy.pdf"
            legacy_target.parent.mkdir(parents=True, exist_ok=True)
            legacy_part = legacy_target.with_name(legacy_target.name + ".part")
            legacy_offset = 768 * 1024
            legacy_part.write_bytes(content[:legacy_offset])
            legacy_jobs = window._plan_download_jobs([record("legacy", "legacy.pdf")], base, "smart")
            legacy_path_selected = Path(legacy_jobs[0]["temporary_path"]) == legacy_part
            window._download_worker(legacy_jobs, 1, base, 4)

            scheduled_records = [record(media_id, f"{media_id}.pdf") for media_id in ("A", "B", "C")]
            scheduled_jobs = window._plan_download_jobs(scheduled_records, base, "smart")
            for job in scheduled_jobs:
                window.task_controls[job["key"]] = {
                    "pause": threading.Event(),
                    "cancel": threading.Event(),
                }
            window.task_controls[scheduled_jobs[1]["key"]]["cancel"].set()
            window.download_command_queue.put(("priority", (scheduled_jobs[2]["key"],)))
            window._download_worker(scheduled_jobs, 1, base, 1)

            pause_jobs = window._plan_download_jobs([record("pause", "pause.pdf")], base, "smart")
            window._prepare_queue(pause_jobs)
            pause_thread = threading.Thread(
                target=window._download_worker,
                args=(pause_jobs, 1, base, 1),
                name="ima-active-pause-test",
            )
            pause_thread.start()
            pause_part = Path(pause_jobs[0]["temporary_path"])
            pause_deadline = time.time() + 5
            while time.time() < pause_deadline and (
                not pause_part.exists() or pause_part.stat().st_size < 256 * 1024
            ):
                time.sleep(0.01)
            pause_count = window.pause_task_keys({pause_jobs[0]["key"]})
            time.sleep(0.25)
            paused_size = pause_part.stat().st_size if pause_part.exists() else 0
            time.sleep(0.2)
            paused_stable = bool(
                pause_count == 1
                and pause_thread.is_alive()
                and pause_part.exists()
                and pause_part.stat().st_size == paused_size
            )
            resume_count = window.resume_task_keys({pause_jobs[0]["key"]})
            pause_thread.join(timeout=15)
            active_pause_resume_ok = bool(
                paused_stable
                and resume_count == 1
                and not pause_thread.is_alive()
                and Path(pause_jobs[0]["target_path"]).is_file()
                and Path(pause_jobs[0]["target_path"]).read_bytes() == content
            )

            seg_ranges = sorted(
                (start, end)
                for media_id, range_header, start, end in Handler.requests
                if media_id == "seg" and range_header and not (start == 0 and end == 0)
            )
            coverage_ok = bool(seg_ranges and seg_ranges[0][0] == 0 and seg_ranges[-1][1] == len(content) - 1)
            if coverage_ok:
                coverage_ok = all(
                    seg_ranges[index][0] == seg_ranges[index - 1][1] + 1
                    for index in range(1, len(seg_ranges))
                )
            plain_requests = [entry for entry in Handler.requests if entry[0] == "plain"]
            badpiece_requests = [entry for entry in Handler.requests if entry[0] == "badpiece"]
            badresume_requests = [entry for entry in Handler.requests if entry[0] == "badresume"]
            legacy_ranges = [
                entry for entry in Handler.requests if entry[0] == "legacy" and entry[1]
            ]
            scheduled_order = [
                media_id for media_id, _range, _start, _end in Handler.requests if media_id in {"A", "B", "C"}
            ]
            speed_seen = False
            eta_seen = False
            while True:
                try:
                    event, data = window.events.get_nowait()
                except queue.Empty:
                    break
                if event != "download_progress":
                    continue
                _snapshot, current = data
                speed_seen = speed_seen or current[4] > 0
                eta_seen = eta_seen or current[5] is not None

            final_targets = [Path(job["target_path"]) for job in scheduled_jobs]
            segment_resume_clean = not list(base.rglob("*.part*"))
            manifest = json.loads((AUTH_DIR / "download_checksums.json").read_text("utf-8"))
            segmented_manifest = manifest.get(str(segmented_target.resolve()).replace("\\", "/"), {})
            source_md5_is_version_only = bool(
                segmented_manifest.get("md5") == digest
                and segmented_manifest.get("source_md5") == mismatched_source_md5
            )
            result = {
                "ok": bool(
                    segmented_target.is_file()
                    and segmented_target.read_bytes() == content
                    and source_md5_is_version_only
                    and Handler.peak >= 2
                    and coverage_ok
                    and fallback_target.is_file()
                    and fallback_target.read_bytes() == content
                    and len(plain_requests) == 2
                    and badpiece_target.is_file()
                    and badpiece_target.read_bytes() == content
                    and any(not entry[1] for entry in badpiece_requests)
                    and Path(badresume_jobs[0]["target_path"]).is_file()
                    and Path(badresume_jobs[0]["target_path"]).read_bytes() == content
                    and any(entry[2] == badresume_offset for entry in badresume_requests if entry[1])
                    and any(not entry[1] for entry in badresume_requests)
                    and legacy_path_selected
                    and Path(legacy_jobs[0]["target_path"]).read_bytes() == content
                    and any(entry[2] == legacy_offset for entry in legacy_ranges)
                    and scheduled_order[:2] == ["C", "A"]
                    and "B" not in scheduled_order
                    and final_targets[0].is_file()
                    and not final_targets[1].exists()
                    and final_targets[2].is_file()
                    and active_pause_resume_ok
                    and speed_seen
                    and eta_seen
                    and segment_resume_clean
                ),
                "segmented_parallel": Handler.peak >= 2,
                "source_md5_is_version_only": source_md5_is_version_only,
                "range_coverage": coverage_ok,
                "range_fallback": fallback_target.is_file() and len(plain_requests) == 2,
                "piece_protocol_fallback": badpiece_target.is_file() and any(
                    not entry[1] for entry in badpiece_requests
                ),
                "invalid_resume_range_restarted": bool(
                    Path(badresume_jobs[0]["target_path"]).is_file()
                    and any(entry[2] == badresume_offset for entry in badresume_requests if entry[1])
                    and any(not entry[1] for entry in badresume_requests)
                ),
                "legacy_part_resume": legacy_path_selected and any(
                    entry[2] == legacy_offset for entry in legacy_ranges
                ),
                "individual_cancel_and_priority": scheduled_order[:2] == ["C", "A"] and "B" not in scheduled_order,
                "active_pause_resume": active_pause_resume_ok,
                "realtime_speed_eta": speed_seen and eta_seen,
                "temporary_files_clean": segment_resume_clean,
            }
            if sys.stdout is not None:
                print(json.dumps(result, ensure_ascii=False))
            return 0 if result["ok"] else 1
    finally:
        ImaApi.media_url = original_media_url
        if window is not None:
            window.close()
            app.processEvents()
        server.shutdown()
        server.server_close()
        AUTH_DIR = old_auth_dir
        TASK_FILE = old_task_file


def packaged_full_flow_test():
    global AUTH_DIR, TASK_FILE
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    result_path = Path(os.environ.get("IMA_TEST_RESULT", str(HERE / "full_flow_test_result.json")))
    destination = Path(os.environ.get("IMA_TEST_DEST", str(HERE / "full_flow_test_download")))
    state_directory = os.environ.get("IMA_TEST_STATE_DIR", "").strip()
    force_capture_requested = os.environ.get("IMA_TEST_FORCE_AUTH_CAPTURE") == "1"
    result_path.parent.mkdir(parents=True, exist_ok=True)
    old_auth_dir = AUTH_DIR
    old_task_file = TASK_FILE
    if state_directory:
        AUTH_DIR = Path(state_directory).resolve()
        AUTH_DIR.mkdir(parents=True, exist_ok=True)
    TASK_FILE = result_path.with_name(f"{result_path.stem}.download_tasks.json")
    try:
        target_index = int(os.environ.get("IMA_TEST_KB_INDEX", "1"))
        target_index_valid = True
    except (TypeError, ValueError):
        target_index = -1
        target_index_valid = False
    app = QApplication.instance() or QApplication([])
    app.setFont(QFont("Microsoft YaHei UI", 9))
    dialog_errors = []
    original_critical = QMessageBox.critical
    original_information = QMessageBox.information
    QMessageBox.critical = staticmethod(
        lambda *_args: dialog_errors.append(str(_args[-1])) or QMessageBox.StandardButton.Ok
    )
    QMessageBox.information = staticmethod(
        lambda *_args: dialog_errors.append(str(_args[-1])) or QMessageBox.StandardButton.Ok
    )
    window = None
    window = MainWindow()
    started = time.time()
    result = {
        "ok": False,
        "target_index": target_index,
        "target_index_valid": target_index_valid,
        "connected": False,
        "target_in_range": False,
        "target_selected": False,
        "target_has_content": False,
        "target_export_allowed": False,
        "scan_started": False,
        "scan_has_files": False,
        "scan_kb_matches": False,
        "first_download_started": False,
        "download_task_kb_matches": False,
        "first_download_completed": False,
        "first_target_exists": False,
        "first_target_size_matches": False,
        "repeat_download_started": False,
        "repeat_download_completed": False,
        "repeat_same_target": False,
        "repeat_no_new_files": False,
        "dialogs_clear": True,
        "exception_raised": False,
        "auth_capture_tested": force_capture_requested,
        "ima_single_root": not force_capture_requested,
        "capture_instance_stopped": not force_capture_requested,
        "proxy_port_released": not force_capture_requested,
        "spawned_mitmdump_released": not force_capture_requested,
        "restored_normal_mode": not force_capture_requested,
        "forced_close_not_used": not force_capture_requested,
    }

    def destination_files():
        if not destination.is_dir():
            return set()
        return {
            path.relative_to(destination).as_posix().casefold()
            for path in destination.rglob("*")
            if path.is_file()
        }

    def current_task_key(source_key, knowledge_base_id):
        for key in reversed(tuple(window.queue_items)):
            record = window.task_records.get(key) or {}
            if (
                record.get("source_key") == source_key
                and str(record.get("kb") or "") == knowledge_base_id
            ):
                return key
        return None

    def wait_for_download(timeout):
        deadline = time.time() + timeout
        while time.time() < deadline and window.download_active and not dialog_errors:
            app.processEvents()
            time.sleep(0.05)
        app.processEvents()
        return not window.download_active and not dialog_errors

    try:
        window.connect_button.click()
        while time.time() - started < 60 and window.api is None and not dialog_errors:
            app.processEvents()
            time.sleep(0.05)
        if window.api is None:
            raise RuntimeError("连接失败")
        result["connected"] = True
        if force_capture_requested:
            audit = window.ima_capture_audit or {}
            result["ima_single_root"] = len(_ima_root_pids()) == 1
            result["capture_instance_stopped"] = bool(audit.get("capture_stopped"))
            result["proxy_port_released"] = bool(audit.get("proxy_released"))
            result["spawned_mitmdump_released"] = bool(audit.get("proxy_released"))
            result["restored_normal_mode"] = bool(audit.get("restored_normal_mode"))
            result["forced_close_not_used"] = not bool(audit.get("forced_close_used"))
            if not all(
                result[key]
                for key in (
                    "ima_single_root",
                    "capture_instance_stopped",
                    "proxy_port_released",
                    "spawned_mitmdump_released",
                    "restored_normal_mode",
                    "forced_close_not_used",
                )
            ):
                raise RuntimeError("IMA 连接实例生命周期校验失败")
        if not target_index_valid:
            raise RuntimeError("IMA_TEST_KB_INDEX 不是有效整数")
        result["target_in_range"] = 0 <= target_index < len(window.bases_data)
        if not result["target_in_range"]:
            raise RuntimeError("指定知识库索引越界")

        base = window.bases_data[target_index]
        knowledge_base_id = str(base.get("knowledge_base_id") or base.get("base_id") or base.get("id") or "")
        if not knowledge_base_id:
            raise RuntimeError("指定知识库缺少有效标识")
        window.knowledge_list.setCurrentRow(target_index)
        app.processEvents()
        result["target_selected"] = window.knowledge_list.currentRow() == target_index
        if not result["target_selected"]:
            raise RuntimeError("未能选中指定知识库")

        preview = []
        for root_folder_id in (knowledge_base_id, ""):
            try:
                preview = list(window.api.children(knowledge_base_id, root_folder_id))
            except Exception:
                preview = []
            if preview:
                break
        result["target_has_content"] = bool(preview)
        if not result["target_has_content"]:
            raise RuntimeError("指定知识库为空")

        window.scan_button.click()
        result["scan_started"] = window.scan_active
        scan_started = time.time()
        while (
            time.time() - scan_started < 60
            and window.scan_active
            and len(window.files_by_key) < 10
            and not dialog_errors
        ):
            app.processEvents()
            time.sleep(0.05)
        if not window.files_by_key:
            raise RuntimeError("指定知识库没有扫描到文件")
        result["scan_has_files"] = True
        result["scan_kb_matches"] = bool(window.scan_records) and all(
            str(scanned.get("kb") or "") == knowledge_base_id for scanned in window.scan_records
        )
        if not result["scan_kb_matches"]:
            raise RuntimeError("扫描结果不属于指定知识库")

        candidates = sorted(
            window.files_by_key.items(),
            key=lambda pair: (
                int((pair[1].get("item") or {}).get("file_size") or 0) == 0,
                int((pair[1].get("item") or {}).get("file_size") or 0),
            ),
        )
        source_key = None
        record = None
        last_permission_reason = ""
        for candidate_key, candidate_record in candidates[:50]:
            allowed, reason = window.api.media_permission(
                knowledge_base_id, candidate_record.get("item") or {}
            )
            if allowed:
                source_key, record = candidate_key, candidate_record
                result["target_export_allowed"] = True
                break
            last_permission_reason = reason
        if record is None:
            raise RuntimeError(
                f"指定知识库当前没有 IMA 允许导出的文件：{last_permission_reason or '未开放导出权限'}"
            )
        window.selected_keys = {source_key}
        window._refresh_all_check_states()
        window._refresh_visible_file_checks()
        window._update_selection_feedback()
        window.destination_edit.setText(str(destination))

        window.download_button.click()
        window.start_tasks_button.click()
        first_task_key = current_task_key(source_key, knowledge_base_id)
        result["first_download_started"] = bool(first_task_key and window.download_active)
        if not result["first_download_started"]:
            raise RuntimeError("首次下载任务未启动")
        if not wait_for_download(240):
            raise RuntimeError("首次下载未正常结束")
        if window.scan_active:
            window.cancel_scan()
            cancel_started = time.time()
            while time.time() - cancel_started < 30 and window.scan_active:
                app.processEvents()
                time.sleep(0.05)

        result["scan_kb_matches"] = result["scan_kb_matches"] and bool(window.scan_records) and all(
            str(scanned.get("kb") or "") == knowledge_base_id for scanned in window.scan_records
        )
        entry = window.task_states.get(first_task_key) or {}
        result["download_task_kb_matches"] = str(entry.get("kb") or "") == knowledge_base_id
        target = Path(entry.get("target_path") or "")
        expected = download_expected_size(record.get("item") or {})
        result["first_download_completed"] = entry.get("result") == "completed"
        result["first_target_exists"] = target.is_file()
        result["first_target_size_matches"] = bool(
            target.is_file()
            and target.stat().st_size > 0
            and (not expected or target.stat().st_size == expected)
        )
        if not all(
            (
                result["download_task_kb_matches"],
                result["first_download_completed"],
                result["first_target_exists"],
                result["first_target_size_matches"],
            )
        ):
            raise RuntimeError("首次下载结果校验失败")

        files_after_first = destination_files()
        window.selected_keys = {source_key}
        window._refresh_all_check_states()
        window._refresh_visible_file_checks()
        window._update_selection_feedback()
        window.download_button.click()
        window.start_tasks_button.click()
        repeat_task_key = current_task_key(source_key, knowledge_base_id)
        result["repeat_download_started"] = bool(repeat_task_key and window.download_active)
        if not result["repeat_download_started"]:
            raise RuntimeError("重复下载任务未启动")
        if not wait_for_download(240):
            raise RuntimeError("重复下载未正常结束")

        repeat_entry = window.task_states.get(repeat_task_key) or {}
        repeat_target = Path(repeat_entry.get("target_path") or "")
        result["download_task_kb_matches"] = result["download_task_kb_matches"] and (
            str(repeat_entry.get("kb") or "") == knowledge_base_id
        )
        result["repeat_download_completed"] = repeat_entry.get("result") == "completed"
        result["repeat_same_target"] = bool(
            target.is_file()
            and repeat_target.is_file()
            and window._path_collision_key(target) == window._path_collision_key(repeat_target)
        )
        result["repeat_no_new_files"] = destination_files() == files_after_first
        result["dialogs_clear"] = not dialog_errors
        result["ok"] = all(
            value
            for key, value in result.items()
            if key not in {"ok", "target_index", "exception_raised", "auth_capture_tested"}
        ) and not result["exception_raised"]
    except Exception as exc:
        result["ok"] = False
        result["exception_raised"] = True
        if sys.stderr is not None:
            print(f"full-flow-test failed: {friendly_error(exc)}", file=sys.stderr)
    finally:
        result["dialogs_clear"] = not dialog_errors
        if not result["dialogs_clear"]:
            result["ok"] = False
        if window is not None:
            window.connect_cancel_event.set()
            window.scan_cancel_event.set()
            window.download_cancel_event.set()
            window.pause_event.clear()
            cleanup_deadline = time.time() + 30
            while (
                time.time() < cleanup_deadline
                and (window.connect_active or window.scan_active or window.download_active)
            ):
                app.processEvents()
                time.sleep(0.05)
            if not (window.connect_active or window.scan_active or window.download_active):
                window.close()
            else:
                window.hide()
            app.processEvents()
        QMessageBox.critical = original_critical
        QMessageBox.information = original_information
        AUTH_DIR = old_auth_dir
        TASK_FILE = old_task_file
        result["connection_error_class"] = getattr(window, "connection_error_class", "")
        result["connection_transport_error_class"] = getattr(window, "connection_transport_error_class", "")
        result["connection_error_symbols"] = getattr(window, "connection_error_symbols", [])
        result["connection_transport_chain"] = getattr(window, "connection_transport_chain", [])
        result["connection_proxy_schemes"] = getattr(window, "connection_proxy_schemes", [])
        result["connection_proxy_matches"] = getattr(window, "connection_proxy_matches", False)
        result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), "utf-8")
    return 0 if result.get("ok") else 1


def acquire_single_instance():
    global _INSTANCE_MUTEX
    if os.name != "nt":
        return True
    import ctypes

    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, "Local\\IMAKnowledgeDownloader-v3")
    if not handle:
        return True
    if kernel32.GetLastError() == 183:
        kernel32.CloseHandle(handle)
        return False
    _INSTANCE_MUTEX = handle
    return True


def main():
    if "--ui-smoke-test" in sys.argv:
        return ui_smoke_test()
    if "--product-smoke-test" in sys.argv:
        return product_smoke_test()
    if "--dedupe-smoke-test" in sys.argv:
        return dedupe_smoke_test()
    if "--permission-smoke-test" in sys.argv:
        return permission_smoke_test()
    if "--secure-media-smoke-test" in sys.argv:
        return secure_media_smoke_test()
    if "--advanced-download-smoke-test" in sys.argv:
        return advanced_download_smoke_test()
    if "--full-flow-test" in sys.argv:
        return packaged_full_flow_test()
    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(QFont("Microsoft YaHei UI", 9))
    app.setApplicationName("IMA 知识库批量下载器")
    if not acquire_single_instance():
        QMessageBox.information(None, "程序已在运行", "已有一个下载器窗口正在运行，请使用现有窗口。")
        return 0
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
