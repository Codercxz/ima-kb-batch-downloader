"""Task lifecycle and user commands shared by the desktop views.

Network transfer remains in the existing downloader. Plans own their destination
and policy; changing preferences cannot rewrite an already submitted task.
"""
import hashlib
import json
import sys
import threading
import time
from collections import Counter, deque
from pathlib import Path

from PySide6.QtCore import QEvent, QSignalBlocker, Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QFileDialog, QMenu, QMessageBox, QSystemTrayIcon, QWidget

from app_support import atomic_json, classify_error, expand_pattern, task_metadata

ROLE_KEY = Qt.ItemDataRole.UserRole + 2
ROLE_TARGET = Qt.ItemDataRole.UserRole + 3
PLAN_FIELDS = ('concurrency', 'segment_connections', 'path_pattern', 'temporary_path')


class TaskActionsMixin:
    def _product_module(self):
        return sys.modules[type(self).__module__]

    def _set_operation(self, operation, text=None, finished=None):
        self._legacy_set_operation(operation, text, finished)
        connected = self.api is not None
        browsing = not self.connect_active
        self.top_splitter.setVisible(connected)
        self.browse_empty.setVisible(not connected)
        for control in (self.folder_tree, self.file_table, self.knowledge_list):
            control.setEnabled(browsing)
        for control in (self.select_all_button, self.clear_button, self.select_results_button, self.incremental_button):
            control.setEnabled(browsing and bool(self.files_by_key))
        self.download_button.setEnabled(browsing and bool(self.selected_keys))
        self.scan_button.setEnabled(connected and not self.connect_active and not self.scan_active)
        for control in (self.destination_edit, self.choose_button, self.concurrency_combo, self.segment_combo, self.duplicate_combo):
            control.setEnabled(not self.connect_active)
        self.resume_tasks_button.setEnabled(connected and bool(self.recoverable_keys) and not self.connect_active)
        self.start_tasks_button.setEnabled(connected and self.prepared_model.rowCount() > 0 and not self.connect_active)
        self.clear_prepared_button.setEnabled(self.prepared_model.rowCount() > 0)
        self.connection_hint.setText(text or ('已连接，可浏览知识库并加入下载任务。' if connected else '请先在 IMA 客户端登录，再点击连接。'))
        self.pause_button.setText('全部继续' if self.pause_event.is_set() else '全部暂停')
        self._update_task_buttons()

    def _task_can_retry(self, key):
        record = self.task_records.get(key) or {}
        entry = self.task_states.get(key) or {}
        if not record.get('kb') or not (record.get('item') or {}).get('media_id'):
            return False
        reason = entry.get('error_type') or (classify_error(entry.get('status')) if entry.get('result') == 'failed' else '')
        return reason not in ('permission_denied', 'source_missing')

    def _update_task_state(self, key, status, lifecycle=None, stage=None, error_type=None):
        record = self.task_records.get(key)
        if not record:
            return
        previous = self.task_states.get(key) or {}
        entry = dict(previous)
        entry.update(self._record_to_task(record))
        for field in PLAN_FIELDS:
            if field in record:
                entry[field] = record[field]
        entry.update(task_metadata(status, lifecycle, stage, error_type))
        entry.update(status=str(status), updated=int(time.time()))
        self.task_states[key] = entry
        if entry['result'] != 'completed' and entry['lifecycle'] != 'prepared' and self._task_can_retry(key):
            self.recoverable_keys.add(key)
        else:
            self.recoverable_keys.discard(key)
        batching = getattr(self, '_batching_task_updates', False)
        if not batching:
            self._rebuild_completed_source_targets()
        if entry['result'] in ('completed', 'deleted'):
            self._refresh_local_download_totals()
        items = self.queue_items.get(key) or self.completed_items.get(key) or self.prepared_items.get(key)
        if items:
            self._set_task_row_status(items, status)
        if not batching:
            self._refresh_download_summary()
            self._schedule_task_state_save()

    def _refresh_download_summary(self):
        self._legacy_refresh_download_summary()
        self.task_tabs.setTabText(0, f'待下载 ({self.prepared_model.rowCount()})')
        self.task_tabs.setTabText(1, f'下载中 ({self.queue_model.rowCount()})')
        self.task_tabs.setTabText(2, f'已结束 ({self.completed_model.rowCount()})')
        self._filter_tasks()
        self._update_task_buttons()

    def _update_task_buttons(self):
        if not hasattr(self, 'prepared_table'):
            return
        selected = self._selected_task_keys(self.queue_table)
        self.task_pause_selected.setEnabled(bool(selected) and self.download_active)
        self.task_resume_selected.setEnabled(bool(selected) and self.api is not None)
        self.task_cancel_selected.setEnabled(bool(selected))
        self.start_tasks_button.setEnabled(self.api is not None and self.prepared_model.rowCount() > 0 and not self.connect_active)
        self.clear_prepared_button.setEnabled(self.prepared_model.rowCount() > 0)
        ended = self._selected_task_keys(self.completed_table)
        self.permission_recheck_button.setEnabled(self.api is not None and any(
            (self.task_states.get(key) or {}).get('error_type') == 'permission_denied' for key in ended))
        self.relocate_button.setEnabled(len(ended) == 1 and not self.download_active)

    def _load_task_state(self):
        self._legacy_load_task_state()
        for key, entry in self.task_states.items():
            entry.update(task_metadata(entry.get('status'), entry.get('lifecycle'), entry.get('stage'), entry.get('error_type')))
            record = self.task_records.get(key)
            if record:
                for field in PLAN_FIELDS:
                    if field in entry:
                        record[field] = entry[field]
            if entry['lifecycle'] == 'prepared' and key in self.queue_items:
                row = self.queue_items.pop(key)[0].row()
                items = self.queue_model.takeRow(row)
                items[0].setCheckable(True)
                items[0].setCheckState(Qt.CheckState.Checked)
                self.prepared_model.appendRow(items)
                self.prepared_items[key] = items
            if entry['lifecycle'] == 'prepared' or entry['result'] == 'completed' or not self._task_can_retry(key):
                self.recoverable_keys.discard(key)
        self._refresh_download_summary()

    def _plan_with_preferences(self, jobs, preserve_targets=False):
        module = self._product_module()
        base_text = self.destination_edit.text().strip()
        if not base_text and not preserve_targets:
            raise ValueError('请选择保存目录')
        base = Path(base_text or '.').expanduser().resolve()
        policy = self.duplicate_combo.currentData() or 'smart'
        segment_value = self.segment_combo.currentData()
        prepared = []
        reserved = {self._path_collision_key(record['target_path']): self._source_identity(record)
                    for key, record in self.task_records.items()
                    if key in self.prepared_items or key in self.queue_items
                    if record.get('target_path')}
        for index, original in enumerate(jobs, 1):
            record = dict(original)
            record['item'] = dict(original.get('item') or {})
            record['source_key'] = record.get('source_key') or self._file_key(record)
            if not preserve_targets or not record.get('target_path'):
                pattern = self.settings.values['path_pattern']
                filename = module.export_filename(record['title'], record['item'])
                values = {
                    '知识库': module.safe_name(self._kb_title(record.get('kb'))),
                    '原目录': '/'.join(module.safe_name(part) for part in (record.get('path') or '').strip('/').split('/') if part),
                    '文件名': filename, '下载日期': time.strftime('%Y-%m-%d'),
                    '更新日期': time.strftime('%Y-%m-%d', time.localtime(module.timestamp_seconds(record['item'].get('update_time')) or time.time())),
                    '序号': f'{index:03d}',
                }
                relative = expand_pattern(pattern, values)
                components = [module.safe_filename(part) for part in relative.split('/') if part]
                target = base.joinpath(*components)
                if not target.resolve().is_relative_to(base):
                    raise ValueError('保存路径必须位于下载目录内')
                # Reuse the existing Windows filename/long-path handling.
                record['target_path'] = str(self._target_path({'path': '/'.join(components[:-1]), 'title': components[-1], 'item': record['item']}, base))
                record['destination_root'] = str(base)
                record['duplicate_policy'] = policy
                record['concurrency'] = int(self.concurrency_combo.currentText())
                record['segment_connections'] = 4 if segment_value == 'auto' else int(segment_value or 1)
                record['path_pattern'] = pattern
                if policy == 'rename' and Path(record['target_path']).exists():
                    record['target_path'] = str(self._next_available_path(Path(record['target_path']), {}, set()))
                elif policy == 'smart':
                    existing = self._manifest_entry(self.checksum_manifest_index, Path(record['target_path']))
                    if existing.get('source_id') and existing['source_id'] != self._source_identity(record):
                        record['target_path'] = str(self._next_available_path(Path(record['target_path']), {}, set()))
            target = Path(record['target_path'])
            if reserved.get(self._path_collision_key(target)) not in (None, self._source_identity(record)):
                record['target_path'] = str(self._next_available_path(target, reserved, set()))
            reserved[self._path_collision_key(record['target_path'])] = self._source_identity(record)
            if not preserve_targets or not record.get('key'):
                record['key'] = self._task_key(record['source_key'], Path(record['target_path']))
            record.setdefault('concurrency', int(self.concurrency_combo.currentText()))
            record.setdefault('segment_connections', 4 if segment_value == 'auto' else int(segment_value or 1))
            prepared.append(record)
        return self._plan_download_jobs(prepared, base, policy, preserve_targets=True)

    def stage_selected(self):
        if not self.selected_keys:
            return
        jobs = [dict(record) for key, record in self.files_by_key.items() if key in self.selected_keys]
        try:
            planned = self._plan_with_preferences(jobs)
        except (ValueError, OSError) as error:
            QMessageBox.information(self, '保存规则', str(error))
            return
        added = 0
        self._batching_task_updates = True
        blocker = QSignalBlocker(self.prepared_model)
        self.prepared_table.setSortingEnabled(False)
        try:
            for record in planned:
                key = record['key']
                if key in self.prepared_items or key in self.queue_items:
                    continue
                self._remove_completed_task(key)
                self.task_records[key] = record
                items = self._task_row(record, '待下载')
                items[0].setCheckable(True)
                items[0].setCheckState(Qt.CheckState.Checked)
                self.prepared_model.appendRow(items)
                self.prepared_items[key] = items
                self._update_task_state(key, '待下载', lifecycle='prepared', stage='planned')
                added += 1
        finally:
            self._batching_task_updates = False
            del blocker
            self.prepared_table.setSortingEnabled(True)
        self._rebuild_completed_source_targets()
        total = sum(self._product_module().download_expected_size(record.get('item') or {}) for record in planned)
        self.prepared_hint.setText(f'已加入 {added} 个任务 · 已知大小 {self._product_module().format_size(total)} · 动态导出大小以实际响应为准。任务已保存当前目录与下载参数。')
        self.tabs.setCurrentIndex(1)
        self.task_tabs.setCurrentIndex(0)
        self._persist_task_state()
        self._refresh_download_summary()

    def select_incremental(self):
        keys = {self._file_key(record) for record in self._records() if record.get('kind') == 'file' and self._record_local_state(record) in ('未下载', '有更新')}
        self.selected_keys.update(keys)
        self._refresh_all_check_states()
        self._refresh_visible_file_checks()
        self._update_selection_feedback()

    def _remove_prepared_keys(self, keys, keep_record=False):
        for key in set(keys):
            items = self.prepared_items.pop(key, None)
            if items:
                self.prepared_model.removeRow(items[0].row())
            if not keep_record:
                self.task_records.pop(key, None)
                self.task_states.pop(key, None)
                self.recoverable_keys.discard(key)
        self._persist_task_state()
        self._refresh_download_summary()

    def remove_prepared(self):
        self._remove_prepared_keys(self._selected_task_keys(self.prepared_table))

    def start_prepared_tasks(self):
        keys = [self.prepared_model.item(row, 0).data(ROLE_KEY) for row in range(self.prepared_model.rowCount())
                if self.prepared_model.item(row, 0).checkState() == Qt.CheckState.Checked]
        jobs = [self.task_records[key] for key in keys]
        if not jobs or not self.api:
            return
        self._remove_prepared_keys(keys, keep_record=True)
        self._start_download_jobs(jobs, preserve_targets=True)
        self.task_tabs.setCurrentIndex(1)

    def _start_download_jobs(self, jobs, preserve_targets=False):
        if not self.api:
            QMessageBox.information(self, '提示', '请先连接已登录 IMA。')
            return False
        try:
            planned = self._plan_with_preferences(jobs, preserve_targets)
        except (ValueError, OSError) as error:
            QMessageBox.information(self, '保存规则', str(error))
            return False
        planned = [record for record in planned if not self.download_active or record['key'] not in self.queue_items]
        if not planned:
            return False
        groups = {}
        for record in planned:
            group = (record['destination_root'], record['concurrency'], record['segment_connections'])
            groups.setdefault(group, []).append(record)
        batches = getattr(self, '_queued_batches', None)
        if batches is None:
            self._queued_batches = batches = deque()
        batches.extend(groups.values())
        if self.download_active:
            self._prepare_queue(planned)
            self.status_label.setText(f'新增 {len(planned)} 个任务，当前批次完成后按各自参数执行。')
        else:
            self._launch_download_jobs(batches.popleft(), preserve_targets=True)
        return True

    def _handle_event(self, event, data):
        if event == 'task_relocated':
            key, destination, digest, error = data
            if error:
                self.task_details.setText(error)
                return
            record = self.task_records.get(key)
            if not record:
                return
            old = Path(record.get('target_path') or '')
            saved = dict(self._manifest_entry(self.checksum_manifest_index, old))
            record['target_path'] = str(destination)
            record['destination_root'] = str(destination.parent)
            saved.update(md5=digest, size=destination.stat().st_size, source_id=self._source_identity(record), updated=int(time.time()))
            self.checksum_manifest.pop(str(old), None)
            self.checksum_manifest[str(destination)] = saved
            self._write_checksum_manifest(self.checksum_manifest)
            self._reload_checksum_manifest()
            self._update_task_state(key, '完成：已重新关联本地文件', lifecycle='completed')
            items = self.completed_items.get(key)
            if items:
                items[0].setData(str(destination), ROLE_TARGET)
            self.task_details.setText('已校验并重新关联本地文件。')
            return
        if event == 'permissions_rechecked':
            generation, results = data
            if generation != self.auth_generation:
                self.task_details.setText('连接状态已改变，请重新检测权限。')
                return
            for key, allowed, reason in results:
                if allowed:
                    self._update_task_state(key, '等待继续：权限已恢复', lifecycle='queued', error_type='')
                else:
                    self._update_task_state(key, '失败：' + reason, lifecycle='failed', error_type='permission_denied' if allowed is False else 'network')
            self.task_details.setText('权限重新检测完成；已恢复权限的任务可继续。')
            return
        self._legacy_handle_event(event, data)
        if event == 'download_done':
            batches = getattr(self, '_queued_batches', deque())
            if self.download_cancel_event.is_set() or self.pending_close:
                while batches:
                    for record in batches.popleft():
                        self._update_task_state(record['key'], '已取消，等待下次继续', lifecycle='cancelled')
                        self._move_task_to_completed(record['key'], '已取消，等待下次继续')
            elif batches:
                while batches:
                    selected = []
                    for record in batches.popleft():
                        control = self.task_controls.get(record['key']) or {}
                        if control.get('cancel') and control['cancel'].is_set():
                            self._update_task_state(record['key'], '已取消，断点已保留', lifecycle='cancelled')
                            self._move_task_to_completed(record['key'], '已取消，断点已保留')
                        else:
                            selected.append(record)
                    if selected:
                        self._launch_download_jobs(selected, preserve_targets=True)
                        break
            elif not batches:
                self._notify_result()
        if event == 'download_progress':
            key = data[1][0]
            entry = self.task_states.get(key) or {}
            items = self.queue_items.get(key)
            if items:
                self._set_task_row_status(items, entry.get('status', '等待中'))
                if entry.get('stage') != 'transferring' or entry.get('lifecycle') != 'running':
                    items[5].setText('—')
                    items[6].setText('—')
                rect = self.queue_table.visualRect(self.queue_model.index(items[0].row(), 0))
                self.queue_table.viewport().update(rect)
            return
        if event in ('job_status', 'download_done', 'scan_done', 'connected', 'permission_result'):
            self._refresh_download_summary()
            self._update_task_buttons()

    def recheck_task_permissions(self):
        keys = self._selected_task_keys(self.completed_table)
        records = [(key, dict(self.task_records[key])) for key in keys
                   if key in self.task_records and (self.task_states.get(key) or {}).get('error_type') == 'permission_denied']
        if not self.api or not records:
            return
        api = self.api
        generation = self.auth_generation
        def check():
            results = []
            for key, record in records:
                try:
                    allowed, reason = api.media_permission(record['kb'], record['item'])
                except Exception:
                    allowed, reason = None, '暂时无法检测，请检查连接后再试'
                results.append((key, allowed, reason))
            self.events.put(('permissions_rechecked', (generation, results)))
        threading.Thread(target=check, name='ima-recheck-permission', daemon=True).start()

    def relocate_file(self):
        keys = self._selected_task_keys(self.completed_table)
        if len(keys) != 1:
            return
        key = next(iter(keys))
        record = self.task_records[key]
        source = Path(record.get('target_path') or '')
        filename, _ = QFileDialog.getOpenFileName(self, '选择移动或改名后的文件', str(source.parent))
        if not filename:
            return
        destination = Path(filename).resolve()
        expected = self._manifest_entry(self.checksum_manifest_index, source)
        if not expected.get('md5'):
            self.task_details.setText('该记录没有内容摘要，无法可靠地自动关联；可重新下载。')
            return
        def verify():
            error = ''
            digest = ''
            try:
                with destination.open('rb') as handle:
                    md5 = hashlib.md5()
                    for block in iter(lambda: handle.read(1024 * 1024), b''):
                        md5.update(block)
                    digest = md5.hexdigest()
                if digest != expected['md5'] or destination.stat().st_size != int(expected.get('size') or 0):
                    error = '所选文件的大小或内容校验不匹配，未更改记录。'
            except OSError:
                error = '无法读取所选文件，未更改记录。'
            self.events.put(('task_relocated', (key, destination, digest, error)))
        self.task_details.setText('正在校验所选文件…')
        threading.Thread(target=verify, name='ima-relocate-verify', daemon=True).start()

    def export_records(self):
        filename, _ = QFileDialog.getSaveFileName(self, '导出文件记录', 'IMA文件记录.json', 'JSON 文件 (*.json)')
        if not filename:
            return
        entries = []
        for key, state in self.task_states.items():
            record = self.task_records.get(key)
            if not record:
                continue
            entry = self._record_to_task(record)
            for field in ('status', 'result', 'lifecycle', 'stage', 'error_type', 'updated', 'received_size', 'expected_size', 'deleted_size') + PLAN_FIELDS:
                if field in state:
                    entry[field] = state[field]
            entries.append(entry)
        atomic_json(filename, {'format': 'ima-task-backup', 'version': 3, 'tasks': entries})
        self.task_details.setText('已导出来源与文件记录；不包含登录信息或临时下载地址。')

    def import_records(self):
        filename, _ = QFileDialog.getOpenFileName(self, '导入 IMA 文件记录', '', 'JSON 文件 (*.json)')
        if not filename:
            return
        try:
            payload = json.loads(Path(filename).read_text('utf-8'))
            if not isinstance(payload, dict) or payload.get('format') != 'ima-task-backup' or not isinstance(payload.get('tasks'), list):
                raise ValueError('请选择本软件下载的文件记录备份')
            imported = 0
            for raw in payload['tasks']:
                if not isinstance(raw, dict):
                    continue
                record = self._task_to_record(self._record_to_task(self._task_to_record(raw)))
                key = record['key']
                if key in self.task_states:
                    continue
                # Canonical reconstruction strips unknown fields and temporary URLs.
                self.task_records[key] = record
                status = '完成：导入记录' if raw.get('result') == 'completed' else '已取消：导入后等待手动恢复'
                self.task_states[key] = self._record_to_task(record)
                items = self._task_row(record, status)
                self.completed_model.appendRow(items)
                self.completed_items[key] = items
                self._update_task_state(key, status)
                imported += 1
            self._persist_task_state()
            self.task_details.setText(f'已导入 {imported} 条记录。移动后的文件可使用重新定位文件关联。')
        except (ValueError, TypeError, OSError, KeyError):
            self.task_details.setText('无法读取备份，请检查文件格式。')

    def export_diagnostics(self):
        filename, _ = QFileDialog.getSaveFileName(self, '导出脱敏诊断', 'IMA诊断.json', 'JSON 文件 (*.json)')
        if not filename:
            return
        counts = Counter(entry.get('result', 'pending') for entry in self.task_states.values())
        atomic_json(filename, {'version': self._product_module().VERSION, 'connected': self.api is not None,
                              'scanning': self.scan_active, 'downloading': self.download_active,
                              'tasks': dict(counts), 'theme': self.settings.values['theme'],
                              'concurrency': self.concurrency_combo.currentText(), 'segments': self.segment_combo.currentData()})
        self.settings_hint.setText('已导出版本、运行状态与任务数量，不包含账号、文件名、路径或授权信息。')

    def _setup_tray(self):
        QApplication.instance().installEventFilter(self)
        if QApplication.platformName() == 'offscreen' or not QSystemTrayIcon.isSystemTrayAvailable():
            return
        from desktop_ui import line_icon
        self.tray_icon = QSystemTrayIcon(line_icon('download', '#33a06f'), self)
        self.tray_icon.setToolTip('IMA 知识库批量下载器')
        menu = QMenu(self)
        for text, callback in (('打开下载器', self._show_from_tray), ('暂停 / 继续下载', self.toggle_pause), ('退出', self._quit_from_tray)):
            action = QAction(text, menu)
            action.triggered.connect(callback)
            menu.addAction(action)
        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(lambda reason: self._show_from_tray() if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None)
        self.tray_icon.show()

    def eventFilter(self, watched, event):
        if event.type() == QEvent.Type.MouseButtonPress and event.button() == Qt.MouseButton.LeftButton and not self.isMaximized():
            if isinstance(watched, QWidget) and watched.window() is self and self.windowHandle():
                position = self.mapFromGlobal(event.globalPosition().toPoint())
                edges = Qt.Edge(0)
                if 0 <= position.x() < 6:
                    edges |= Qt.Edge.LeftEdge
                elif self.width() - 6 <= position.x() < self.width():
                    edges |= Qt.Edge.RightEdge
                if 0 <= position.y() < 6:
                    edges |= Qt.Edge.TopEdge
                elif self.height() - 6 <= position.y() < self.height():
                    edges |= Qt.Edge.BottomEdge
                if edges and self.windowHandle().startSystemResize(edges):
                    return True
        return super().eventFilter(watched, event)

    def _show_from_tray(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _quit_from_tray(self):
        self._exit_requested = True
        self.close()
        if not self.pending_close and self.isVisible():
            self._exit_requested = False

    def _notify_result(self):
        if not self.tray_icon:
            return
        attention = any(entry.get('result') == 'failed' for entry in self.task_states.values())
        if self.settings.values['notify_attention' if attention else 'notify_complete']:
            self.tray_icon.showMessage('IMA 下载任务', '任务已结束，部分文件需要处理。' if attention else '下载任务已完成。')

    def closeEvent(self, event):
        if self.tray_icon and self.settings.values['tray_on_close'] and not self._exit_requested:
            self._persist_task_state()
            self.settings.save({'window_size': [self.width(), self.height()]})
            self.hide()
            event.ignore()
            return
        self._safe_close_event(event)
        if event.isAccepted() and self.tray_icon:
            self.tray_icon.hide()
