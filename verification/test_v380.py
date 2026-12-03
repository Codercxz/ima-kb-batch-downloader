"""Product regression for immutable plans, recovery and desktop presentation.

Only generated fixtures are used. Real account data is never read by this test.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
os.environ['QT_QPA_PLATFORM'] = 'offscreen'

import ima_qt_downloader as product
from app_support import BandwidthLimiter, read_auth, write_auth
from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QFontDatabase


class DesktopRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        # The offscreen backend does not enumerate Windows system fonts.
        for name in ('msyh.ttc', 'segoeui.ttf'):
            font = Path(os.environ.get('WINDIR', 'C:/Windows')) / 'Fonts' / name
            if font.exists():
                QFontDatabase.addApplicationFont(str(font))
        (ROOT / 'verification' / 'isolated').mkdir(parents=True, exist_ok=True)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=ROOT / 'verification' / 'isolated')
        self.directory = Path(self.temporary.name)
        self.old_auth_dir, self.old_task_file = product.AUTH_DIR, product.TASK_FILE
        product.AUTH_DIR = self.directory / 'state'
        product.TASK_FILE = product.AUTH_DIR / 'download_tasks.json'
        self.windows = []
        self.window = self.create_window()
        self.window.destination_edit.setText(str(self.directory / 'files'))
        self.window.bases_data = [{'knowledge_base_id': 'fixture', 'title': '示例知识库'}]

    def create_window(self):
        window = product.MainWindow()
        self.windows.append(window)
        return window

    def tearDown(self):
        for window in self.windows:
            window.connect_cancel_event.set()
            window.scan_cancel_event.set()
            window.download_cancel_event.set()
            window._set_operation('idle')
            window.close()
        product.AUTH_DIR, product.TASK_FILE = self.old_auth_dir, self.old_task_file
        self.temporary.cleanup()

    def record(self, media='fixture-document', title='产品说明.pdf'):
        return {'kind': 'file', 'kb': 'fixture', 'path': '/产品资料', 'full_path': '/产品资料',
                'title': title, 'folder_id': '', 'item': {'media_id': media, 'file_size': 512,
                'media_type_info': {'name': 'PDF'}, 'update_time': 1}}

    def stage(self, record):
        key = self.window._file_key(record)
        self.window.files_by_key[key] = record
        self.window.selected_keys = {key}
        self.window.stage_selected()
        return key

    def test_plan_keeps_destination_policy_and_connections(self):
        self.window.concurrency_combo.setCurrentText('1')
        self.window.segment_combo.setCurrentIndex(self.window.segment_combo.findData(2))
        self.window.duplicate_combo.setCurrentIndex(self.window.duplicate_combo.findData('overwrite'))
        self.stage(self.record())
        first = next(iter(self.window.prepared_items))
        original = dict(self.window.task_records[first])
        self.window.destination_edit.setText(str(self.directory / 'different-files'))
        self.window.concurrency_combo.setCurrentText('8')
        self.window.segment_combo.setCurrentIndex(self.window.segment_combo.findData(8))
        self.window.duplicate_combo.setCurrentIndex(self.window.duplicate_combo.findData('rename'))
        launched = []
        self.window.api = object()
        self.window._launch_download_jobs = lambda jobs, preserve_targets=False: launched.extend(jobs)
        self.window.start_prepared_tasks()
        self.assertEqual(len(launched), 1)
        for field in ('target_path', 'destination_root', 'concurrency', 'segment_connections', 'duplicate_policy'):
            self.assertEqual(launched[0][field], original[field], field)

    def test_separate_plans_reserve_conflicting_names(self):
        self.stage(self.record('a', '同名资料.pdf'))
        self.stage(self.record('b', '同名资料.pdf'))
        targets = [record['target_path'] for key, record in self.window.task_records.items() if key in self.window.prepared_items]
        self.assertEqual(len(targets), 2)
        self.assertEqual(len(set(targets)), 2)

    def test_custom_save_path_reports_remote_updates(self):
        self.window.settings.save({'path_pattern': '{知识库}/{文件名}'})
        record = self.record()
        planned = self.window._plan_with_preferences([record])[0]
        target = Path(planned['target_path'])
        target.parent.mkdir(parents=True, exist_ok=True)
        data = b'%PDF-1.4\nfixture'
        target.write_bytes(data)
        self.window.checksum_manifest = {str(target): {
            'source_id': self.window._source_identity(record), **self.window._source_metadata(record),
            'source_version': self.window._source_version(record), 'md5': hashlib.md5(data).hexdigest(), 'size': len(data)}}
        self.window.checksum_manifest_index = self.window._build_manifest_index(self.window.checksum_manifest)
        self.window.task_records[planned['key']] = planned
        self.window._update_task_state(planned['key'], '完成', lifecycle='completed')
        self.assertEqual(self.window._record_local_state(record), '已下载')
        changed = dict(record)
        changed['item'] = {**record['item'], 'update_time': 2}
        self.assertEqual(self.window._record_local_state(changed), '有更新')

    def test_bulk_staging_refreshes_once(self):
        records = [self.record(f'fixture-{i}', f'批量资料-{i}.pdf') for i in range(512)]
        self.window.files_by_key = {self.window._file_key(record): record for record in records}
        self.window.selected_keys = set(self.window.files_by_key)
        calls = []
        refresh = self.window._refresh_download_summary
        self.window._refresh_download_summary = lambda: (calls.append(1), refresh())[1]
        self.window.stage_selected()
        self.assertEqual(self.window.prepared_model.rowCount(), 512)
        self.assertLessEqual(len(calls), 3)

    def test_first_staged_row_is_visible(self):
        self.window.show()
        self.window.api = object()
        self.stage(self.record())
        self.app.processEvents()
        rect = self.window.prepared_table.visualRect(self.window.prepared_model.index(0, 0))
        self.assertTrue(rect.isValid())
        self.assertTrue(self.window.prepared_table.viewport().rect().intersects(rect))

    def test_global_pause_prevents_misleading_single_resume(self):
        planned = self.window._plan_with_preferences([self.record()])[0]
        self.window._prepare_queue([planned])
        key = planned['key']
        self.window.task_controls[key]['pause'].set()
        self.window.pause_event.set()
        self.window._update_task_state(key, '已暂停', lifecycle='paused')
        self.assertFalse(self.window.resume_task_keys({key}))
        self.assertTrue(self.window.task_controls[key]['pause'].is_set())
        self.assertEqual(self.window.task_states[key]['lifecycle'], 'paused')

    def test_permission_failure_is_not_automatically_retryable(self):
        planned = self.window._plan_with_preferences([self.record()])[0]
        self.window._prepare_queue([planned])
        key = planned['key']
        self.window._handle_event('job_status', (key, '失败：当前内容不可导出', {
            'lifecycle': 'failed', 'stage': '', 'error_type': 'permission_denied'}))
        self.assertNotIn(key, self.window.recoverable_keys)
        self.assertFalse(self.window._task_can_retry(key))
        self.window._handle_event('permissions_rechecked', (self.window.auth_generation - 1, [(key, True, '')]))
        self.assertFalse(self.window._task_can_retry(key))
        self.window._handle_event('permissions_rechecked', (self.window.auth_generation, [(key, True, '')]))
        self.assertTrue(self.window._task_can_retry(key))

    def test_prepared_task_restores_after_restart(self):
        self.stage(self.record())
        key = next(iter(self.window.prepared_items))
        self.window._persist_task_state()
        restored = self.create_window()
        self.assertIn(key, restored.prepared_items)
        self.assertNotIn(key, restored.recoverable_keys)
        self.assertEqual(restored.task_records[key]['target_path'], self.window.task_records[key]['target_path'])

    def test_recovered_queue_can_launch(self):
        planned = self.window._plan_with_preferences([self.record()])[0]
        self.window._prepare_queue([planned])
        restored = self.create_window()
        restored.api = object()
        launched = []
        restored._launch_download_jobs = lambda jobs, preserve_targets=False: launched.extend(jobs)
        restored.resume_pending_tasks()
        self.assertEqual([job['key'] for job in launched], [planned['key']])

    def test_cancel_discards_deferred_batches(self):
        self.window.api = object()
        first, second = self.window._plan_with_preferences([self.record('a'), self.record('b')])
        def launch(jobs, preserve_targets=False):
            self.window._prepare_queue(jobs)
            self.window._set_operation('downloading')
        self.window._launch_download_jobs = launch
        self.window._start_download_jobs([first], preserve_targets=True)
        self.window._start_download_jobs([second], preserve_targets=True)
        self.assertTrue(self.window._queued_batches)
        self.window.download_cancel_event.set()
        self.window._handle_event('download_done', (True, 1, 0, 0, 1))
        self.assertFalse(self.window._queued_batches)
        self.assertEqual(self.window.task_states[second['key']]['lifecycle'], 'cancelled')

    def test_deferred_individual_controls_survive_dispatch(self):
        self.window.api = object()
        first, second = self.window._plan_with_preferences([self.record('a'), self.record('b')])
        launches = []
        def launch(jobs, preserve_targets=False):
            launches.append(jobs)
            self.window._prepare_queue(jobs)
            self.window._set_operation('downloading')
        self.window._launch_download_jobs = launch
        self.window._start_download_jobs([first], preserve_targets=True)
        self.window._start_download_jobs([second], preserve_targets=True)
        self.window.pause_task_keys({second['key']})
        control = self.window.task_controls[second['key']]
        self.window._handle_event('download_done', (False, 1, 1, 0, 0))
        self.assertIs(self.window.task_controls[second['key']], control)
        self.assertTrue(control['pause'].is_set())
        self.assertEqual(self.window.task_states[second['key']]['lifecycle'], 'paused')
        self.window.cancel_task_keys({second['key']})
        self.assertTrue(control['cancel'].is_set())

    def test_cancelled_deferred_task_is_not_started(self):
        self.window.api = object()
        first, second = self.window._plan_with_preferences([self.record('a'), self.record('b')])
        launches = []
        def launch(jobs, preserve_targets=False):
            launches.append(jobs)
            self.window._prepare_queue(jobs)
            self.window._set_operation('downloading')
        self.window._launch_download_jobs = launch
        self.window._start_download_jobs([first], preserve_targets=True)
        self.window._start_download_jobs([second], preserve_targets=True)
        self.window.cancel_task_keys({second['key']})
        self.window._handle_event('download_done', (False, 1, 1, 0, 0))
        self.assertEqual(len(launches), 1)
        self.assertEqual(self.window.task_states[second['key']]['lifecycle'], 'cancelled')

    def test_restored_single_task_can_be_resumed_or_cancelled(self):
        first, second = self.window._plan_with_preferences([self.record('a'), self.record('b')])
        self.window._prepare_queue([first, second])
        self.window.task_controls.clear()
        self.window.api = object()
        launched = []
        self.window._launch_download_jobs = lambda jobs, preserve_targets=False: launched.extend(jobs)
        self.assertEqual(self.window.cancel_task_keys({second['key']}), 1)
        self.assertTrue(self.window.resume_task_keys({first['key']}))
        self.assertEqual([job['key'] for job in launched], [first['key']])

    def test_dpapi_round_trip_and_legacy_migration(self):
        path = self.directory / 'fixture-auth.json'
        fixture = {'x-ima-cookie': 'fixture-cookie', 'x-ima-bkn': 'fixture-bkn'}
        write_auth(path, fixture)
        self.assertNotIn('fixture-cookie', path.read_text('utf8'))
        self.assertEqual(read_auth(path), fixture)
        path.write_text(json.dumps(fixture), 'utf8')
        self.assertEqual(read_auth(path), fixture)
        self.assertEqual(json.loads(path.read_text('utf8'))['protection'], 'windows-dpapi')
        self.assertFalse(path.with_suffix('.json.tmp').exists())

    def test_connection_decrypts_session_before_api_request(self):
        path = self.directory / 'fixture-auth.json'
        fixture = {'x-ima-cookie': 'fixture-cookie', 'x-ima-bkn': 'fixture-bkn'}
        write_auth(path, fixture)
        previous_file, previous_api = product.AUTH_FILE, product.ImaApi
        captured = []
        class Api:
            def __init__(self, headers):
                captured.append(dict(headers))
            def bases(self, **_args):
                return []
        try:
            product.AUTH_FILE, product.ImaApi = path, Api
            self.window._connect_worker()
            self.assertEqual(captured, [fixture])
            self.assertEqual(self.window.events.get_nowait()[0], 'connected')
        finally:
            product.AUTH_FILE, product.ImaApi = previous_file, previous_api

    def test_global_limiter_and_live_unlimited_change(self):
        limiter = BandwidthLimiter(.25)
        started = time.monotonic()
        threads = [threading.Thread(target=lambda: limiter.consume(64 * 1024, lambda: None)) for _ in range(2)]
        for thread in threads: thread.start()
        for thread in threads: thread.join()
        self.assertGreater(time.monotonic() - started, .45)
        limiter.set_rate(.001)
        thread = threading.Thread(target=lambda: limiter.consume(1024, lambda: None))
        thread.start()
        time.sleep(.05)
        limiter.set_rate(0)
        thread.join(.3)
        self.assertFalse(thread.is_alive())

    def test_queued_batches_download_with_their_own_settings(self):
        content = b'%PDF-1.4\n' + b'local-fixture-data\n' * 14000
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            def log_message(self, *_args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        original_api = product.ImaApi
        url = f'http://127.0.0.1:{server.server_port}/fixture.pdf'
        class Api:
            def __init__(self, _headers):
                self.s = type('Session', (), {'close': lambda _self: None})()
            def media_url(self, *_args):
                return url
        try:
            product.ImaApi = Api
            self.window.api = Api({})
            self.window._auth_snapshot = lambda: ({}, 0)
            first = self.record('first', '第一份资料.pdf')
            second = self.record('second', '第二份资料.pdf')
            for record in (first, second): record['item']['file_size'] = len(content)
            first_root = self.directory / 'first-root'
            second_root = self.directory / 'second-root'
            self.window.destination_edit.setText(str(first_root))
            self.window.concurrency_combo.setCurrentText('1')
            self.window.segment_combo.setCurrentIndex(self.window.segment_combo.findData(1))
            self.window._start_download_jobs([first])
            self.window.destination_edit.setText(str(second_root))
            self.window.concurrency_combo.setCurrentText('2')
            self.window.segment_combo.setCurrentIndex(self.window.segment_combo.findData(2))
            self.window._start_download_jobs([second])
            deadline = time.monotonic() + 10
            while self.window.download_active and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(.01)
            self.app.processEvents()
            self.assertFalse(self.window.download_active)
            self.assertEqual((first_root / '产品资料' / first['title']).read_bytes(), content)
            self.assertEqual((second_root / '产品资料' / second['title']).read_bytes(), content)
            self.assertTrue(all(entry['result'] == 'completed' for entry in self.window.task_states.values()))
        finally:
            product.ImaApi = original_api
            server.shutdown()
            server.server_close()

    def test_ui_snapshots(self):
        screenshots = ROOT / 'docs' / 'screenshots-v380'
        screenshots.mkdir(parents=True, exist_ok=True)
        self.stage(self.record('a', '产品说明与长文件名布局示例.pdf'))
        planned = self.window._plan_with_preferences([self.record('b', '设计讨论笔记.pdf')])[0]
        self.window._prepare_queue([planned])
        self.window._update_task_state(planned['key'], '分段下载中', lifecycle='running', stage='transferring')
        self.window.queue_items[planned['key']][3].setText('68%')
        self.window.queue_items[planned['key']][2].setText('8.2 MB / 12.0 MB')
        self.window.queue_items[planned['key']][5].setText('2.0 MB/s')
        self.window.queue_items[planned['key']][6].setText('3 秒')
        self.window.destination_edit.setText('D:\\知识库备份')
        self.window._set_operation('downloading', '正在下载 · 示例数据')
        self.window.show()
        for name, theme, page, size in (
            ('tasks-light', 'light', 1, (1100, 730)), ('tasks-dark', 'dark', 1, (1100, 730)),
            ('browse-narrow', 'light', 0, (980, 650)), ('settings-narrow', 'light', 3, (980, 650))):
            self.window.settings.save({'theme': theme})
            self.window._apply_style()
            self.window.tabs.setCurrentIndex(page)
            if page == 1: self.window.task_tabs.setCurrentIndex(1)
            self.window.resize(*size)
            self.app.processEvents()
            self.assertTrue(self.window.grab().save(str(screenshots / (name + '.png'))))
        self.window._queue_permission_checks = lambda *_args, **_kwargs: None
        self.window.knowledge_list.addItem('示例知识库')
        folder = {'kind': 'folder', 'kb': 'fixture', 'path': '', 'full_path': '/产品资料', 'title': '产品资料', 'item': {}, 'folder_id': 'fixture-folder'}
        self.window._populate_scan([folder, self.record('browse', '产品需求与设计说明.pdf')])
        self.window.api = object()
        self.window._refresh_file_table('/产品资料')
        self.window._set_operation('idle', '已连接 · 示例数据')
        self.window.tabs.setCurrentIndex(0)
        self.app.processEvents()
        self.assertGreaterEqual(self.window.file_table.columnWidth(1), 180)
        self.assertTrue(self.window.grab().save(str(screenshots / 'browse-connected-narrow.png')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
