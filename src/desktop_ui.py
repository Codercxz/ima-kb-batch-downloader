"""Bilidown-inspired desktop presentation and task preparation."""
import hashlib
import html
import json
import os
import re
import sys
import time
from pathlib import Path

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QSignalBlocker
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView, QButtonGroup, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
    QDoubleSpinBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QListWidget, QMenu, QMessageBox, QProgressBar, QPushButton, QSplitter,
    QStackedWidget, QStyledItemDelegate, QSystemTrayIcon,
    QTableView, QTabWidget, QToolButton, QTreeView, QVBoxLayout, QWidget,
)
from PySide6.QtGui import QStandardItemModel

from app_support import atomic_json, expand_pattern, task_metadata, validate_pattern

ROLE_KEY = Qt.ItemDataRole.UserRole + 2
ROLE_PATH = Qt.ItemDataRole.UserRole + 1


class FileTableView(QTableView):
    """Keep filenames readable; wide search metadata remains scrollable."""
    def fit_filename(self):
        if self.model() is None or self.model().columnCount() < 7:
            return
        header = self.horizontalHeader()
        remaining = sum(header.sectionSize(column) for column in range(self.model().columnCount())
                        if column != 1 and not self.isColumnHidden(column))
        width = max(180, self.viewport().width() - remaining)
        if self.columnWidth(1) != width:
            self.setColumnWidth(1, width)

    def viewportEvent(self, event):
        handled = super().viewportEvent(event)
        if event.type() == QEvent.Type.Resize:
            self.fit_filename()
        return handled


class FolderTreeView(QTreeView):
    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.setColumnHidden(1, self.width() < 260)


def line_icon(name, color='#626262', size=20):
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size / 24, size / 24)
    painter.setPen(QPen(QColor(color), 1.7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    def line(a, b, c, d):
        painter.drawLine(QPointF(a, b), QPointF(c, d))
    if name == 'search':
        painter.drawEllipse(QRectF(4, 3, 12, 12)); line(14, 14, 21, 21)
    elif name == 'download':
        line(12, 3, 12, 16); line(7, 11, 12, 16); line(12, 16, 17, 11)
        line(4, 18, 4, 21); line(4, 21, 20, 21); line(20, 21, 20, 18)
    elif name == 'user':
        painter.drawEllipse(QRectF(8, 3, 8, 8)); painter.drawArc(QRectF(4, 13, 16, 14), 0, 180 * 16)
    elif name == 'settings':
        painter.drawEllipse(QRectF(5, 5, 14, 14)); painter.drawEllipse(QRectF(9, 9, 6, 6))
        for x, y in ((12, 2), (12, 22), (2, 12), (22, 12)):
            line(x, y, 12 + (x - 12) * .7, 12 + (y - 12) * .7)
    elif name == 'sun':
        painter.drawEllipse(QRectF(7, 7, 10, 10))
        for x, y in ((12, 2), (12, 22), (2, 12), (22, 12), (4, 4), (20, 20), (20, 4), (4, 20)):
            line(x, y, 12 + (x - 12) * .8, 12 + (y - 12) * .8)
    elif name == 'folder':
        painter.drawRoundedRect(QRectF(3, 7, 18, 13), 2, 2); line(3, 7, 3, 4); line(3, 4, 10, 4); line(10, 4, 13, 7)
    elif name == 'pause':
        line(8, 5, 8, 19); line(16, 5, 16, 19)
    elif name == 'play':
        line(8, 4, 19, 12); line(19, 12, 8, 20); line(8, 20, 8, 4)
    elif name == 'close':
        line(6, 6, 18, 18); line(18, 6, 6, 18)
    elif name == 'minimize':
        line(6, 12, 18, 12)
    elif name == 'maximize':
        painter.drawRect(QRectF(6, 6, 12, 12))
    elif name == 'retry':
        painter.drawArc(QRectF(4, 4, 16, 16), 40 * 16, 285 * 16); line(19, 3, 19, 9); line(13, 9, 19, 9)
    elif name == 'open':
        painter.drawRect(QRectF(4, 8, 12, 12)); line(12, 4, 20, 4); line(20, 4, 20, 12); line(11, 13, 20, 4)
    elif name == 'info':
        painter.drawEllipse(QRectF(3, 3, 18, 18)); line(12, 10, 12, 17); painter.drawPoint(QPointF(12, 7))
    else:
        painter.drawRoundedRect(QRectF(5, 3, 14, 18), 1, 1)
        for y in (9, 13, 17): line(9, y, 15, y)
    painter.end()
    return QIcon(pixmap)


class TitleBar(QWidget):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.setObjectName('titleBar')
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFixedHeight(28)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 0, 0, 0)
        self.title = QLabel(window.windowTitle())
        self.title.setObjectName('windowTitle')
        layout.addWidget(self.title, 1)
        for name, label, callback in (
            ('minimize', '最小化', window.showMinimized),
            ('maximize', '最大化 / 还原', self.toggle_maximize),
            ('close', '关闭', window.close),
        ):
            button = QPushButton()
            button.setIcon(line_icon(name, size=14))
            button.setFixedSize(42, 28)
            button.setToolTip(label)
            button.setAccessibleName(label)
            button.setObjectName('windowClose' if name == 'close' else 'windowControl')
            button.clicked.connect(callback)
            layout.addWidget(button)

    def toggle_maximize(self):
        self.window.showNormal() if self.window.isMaximized() else self.window.showMaximized()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.window.windowHandle():
            self.window.windowHandle().startSystemMove()

    def mouseDoubleClickEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.toggle_maximize()


class TaskCardDelegate(QStyledItemDelegate):
    def __init__(self, window, table):
        super().__init__(table)
        self.window, self.table = window, table

    def sizeHint(self, option, index):
        return QSize(600, 88)

    def paint(self, painter, option, index):
        if index.column() != 0:
            return
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        dark = self.window.settings.values['theme'] == 'dark'
        rect = QRectF(option.rect).adjusted(1, 5, -2, -5)
        selected = bool(option.state & option.state.State_Selected)
        painter.setBrush(QColor('#2b3932' if dark and selected else '#ecf6f0' if selected else '#1e1f22' if dark else '#fdfdfd'))
        painter.setPen(QPen(QColor('#45474b' if dark else '#d6d6d6'), 1))
        painter.drawRoundedRect(rect, 8, 8)
        model = index.model()
        key = index.data(ROLE_KEY)
        entry = self.window.task_states.get(key, {})
        record = self.window.task_records.get(key, {})
        text = index.data() or ''
        status = model.index(index.row(), 4).data() or ''
        x, y = rect.left() + 15, rect.top() + 18
        if self.table is self.window.prepared_table:
            checked = index.data(Qt.ItemDataRole.CheckStateRole) == Qt.CheckState.Checked
            painter.setBrush(QColor('#33a06f') if checked else Qt.BrushStyle.NoBrush)
            painter.setPen(QColor('#33a06f' if checked else '#b2b2b2'))
            painter.drawRoundedRect(QRectF(x, y, 13, 13), 2, 2)
            if checked:
                painter.setPen(QPen(QColor('white'), 1.5))
                painter.drawLine(QPointF(x + 3, y + 6), QPointF(x + 6, y + 10))
                painter.drawLine(QPointF(x + 6, y + 10), QPointF(x + 11, y + 3))
        else:
            line_icon('file', '#a9afb7' if dark else '#82888c').paint(painter, int(x), int(y), 20, 20)
        x += 32
        painter.setPen(QColor('#e5e5e5' if dark else '#232323'))
        font = option.font
        font.setPointSize(10)
        painter.setFont(font)
        available = max(40, int(rect.width()) - 230)
        painter.drawText(QRectF(x, y - 2, available, 22), self.window.fontMetrics().elidedText(str(text), Qt.TextElideMode.ElideRight, available))
        font.setPointSize(9)
        painter.setFont(font)
        painter.setPen(QColor('#a9afb7' if dark else '#9499a0'))
        folder = self.window._kb_title(record.get('kb')) + ' / ' + (record.get('path') or '').strip('/')
        size = model.index(index.row(), 2).data() or ''
        source_width = max(40, int(rect.width()) - (360 if self.table is self.window.queue_table else 160))
        painter.drawText(QRectF(x, y + 22, source_width, 20), self.window.fontMetrics().elidedText(f'{folder}  ·  {size}', Qt.TextElideMode.ElideRight, source_width))
        if self.table is self.window.queue_table:
            percent_text = model.index(index.row(), 3).data() or '0'
            metrics = ' · '.join(str(model.index(index.row(), column).data() or '—') for column in (3, 5, 6))
            painter.drawText(QRectF(rect.right() - 300, y + 22, 274, 20), Qt.AlignmentFlag.AlignRight, metrics)
            try: percent = min(100, max(0, float(percent_text.rstrip('%'))))
            except ValueError: percent = 0
            track = QRectF(x, rect.bottom() - 14, max(40, rect.width() - 155), 4)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor('#3b3d40' if dark else '#ececec'))
            painter.drawRoundedRect(track, 2, 2)
            painter.setBrush(QColor('#33a06f'))
            painter.drawRoundedRect(QRectF(track.x(), track.y(), track.width() * percent / 100, 4), 2, 2)
        painter.setPen(QColor('#cf9e70' if dark else '#a5681e') if entry.get('result') == 'failed' else QColor('#a9afb7' if dark else '#82888c'))
        compact = {'permission_denied': '需要授权', 'network': '网络异常', 'auth_expired': '需要连接', 'disk': '检查保存目录', 'checksum': '校验失败', 'source_missing': '源不可用'}.get(entry.get('error_type'), status)
        painter.drawText(QRectF(rect.right() - 180, y, 100, 20), Qt.AlignmentFlag.AlignRight, self.window.fontMetrics().elidedText(str(compact), Qt.TextElideMode.ElideRight, 100))
        names = self.window._task_inline_icons(self.table, key)
        for slot, name in enumerate(names):
            line_icon(name, '#a9afb7' if dark else '#82888c', 16).paint(painter, int(rect.right() - 26 - slot * 28), int(y), 16, 16)
        painter.restore()

    def editorEvent(self, event, model, option, index):
        if event.type() == QEvent.Type.MouseButtonRelease and event.button() == Qt.MouseButton.LeftButton:
            if self.table is self.window.prepared_table and event.position().x() < option.rect.left() + 42:
                current = index.data(Qt.ItemDataRole.CheckStateRole)
                model.setData(index, Qt.CheckState.Unchecked if current == Qt.CheckState.Checked else Qt.CheckState.Checked, Qt.ItemDataRole.CheckStateRole)
                return True
            offset = option.rect.right() - event.position().x()
            if offset < 74:
                self.window._inline_task_action(self.table, index.data(ROLE_KEY), 0 if offset < 43 else 1)
                return True
        return super().editorEvent(event, model, option, index)


class DesktopUiMixin:
    def _build_ui(self):
        self.setWindowIcon(line_icon('download', '#33a06f'))
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(1, 1, 1, 1); outer.setSpacing(0)
        self.rail = QFrame(); self.rail.setObjectName('appRail'); self.rail.setFixedWidth(50)
        rail_layout = QVBoxLayout(self.rail); rail_layout.setContentsMargins(7, 11, 7, 10); rail_layout.setSpacing(6)
        avatar = QLabel('IMA'); avatar.setObjectName('avatar'); avatar.setFixedSize(35, 35); avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        rail_layout.addWidget(avatar)
        self.nav_buttons = {}; self.nav_group = QButtonGroup(self)
        for page, name, text in ((0, 'search', '知识库'), (1, 'download', '下载任务'), (2, 'user', '连接 IMA')):
            rail_layout.addWidget(self._nav_button(page, name, text))
        rail_layout.addStretch(1)
        self.theme_button = QPushButton(); self.theme_button.setObjectName('railButton'); self.theme_button.setFixedSize(35, 35)
        self.theme_button.setIcon(line_icon('sun')); self.theme_button.setToolTip('切换浅色 / 深色'); self.theme_button.setAccessibleName('切换外观')
        self.theme_button.clicked.connect(self.toggle_theme); rail_layout.addWidget(self.theme_button)
        rail_layout.addWidget(self._nav_button(3, 'settings', '设置'))
        outer.addWidget(self.rail)
        content = QWidget(); content_layout = QVBoxLayout(content); content_layout.setContentsMargins(0, 0, 0, 0); content_layout.setSpacing(0)
        self.title_bar = TitleBar(self); content_layout.addWidget(self.title_bar)
        self.tabs = QStackedWidget(); content_layout.addWidget(self.tabs, 1); outer.addWidget(content, 1)
        self._build_browse_page(); self._build_download_page(); self._build_connection_page(); self._build_settings_page()
        self.status_label = QLabel('请先连接已登录的 IMA'); self.status_label.setObjectName('subtle'); self.status_label.setWordWrap(True)
        self.status_label.setContentsMargins(20, 3, 20, 8); content_layout.addWidget(self.status_label)
        self.busy_bar = QProgressBar(); self.busy_bar.setRange(0, 0); self.busy_bar.setFixedHeight(3); content_layout.addWidget(self.busy_bar)
        self.tabs.currentChanged.connect(self._page_changed)
        self._connect_ui_actions()
        self._set_task_display(self.settings.values.get('task_cards', True))
        self.tabs.setCurrentIndex(2)

    def _nav_button(self, page, icon, text):
        button = QPushButton(); button.setObjectName('railButton'); button.setFixedSize(35, 35); button.setCheckable(True)
        button.setIcon(line_icon(icon)); button.setToolTip(text); button.setAccessibleName(text)
        button.clicked.connect(lambda _checked=False, page=page: self.tabs.setCurrentIndex(page))
        self.nav_group.addButton(button); self.nav_buttons[page] = button
        return button

    def _page_changed(self, index):
        self.nav_buttons[index].setChecked(True)

    @staticmethod
    def _page():
        page = QWidget(); layout = QVBoxLayout(page); layout.setContentsMargins(20, 18, 20, 12); layout.setSpacing(12)
        return page, layout

    @staticmethod
    def _button(text, primary=False, link=False):
        button = QPushButton(text)
        button.setObjectName('primaryAction' if primary else 'linkAction' if link else 'secondaryAction')
        return button

    def _build_browse_page(self):
        page, layout = self._page()
        actions = QHBoxLayout()
        self.scan_button = self._button('扫描所选知识库', link=True)
        self.cancel_scan_button = self._button('取消扫描', link=True)
        self.select_all_button = self._button('全选', link=True)
        self.clear_button = self._button('清空选择', link=True)
        self.incremental_button = self._button('选择新增 / 更新', link=True)
        self.download_button = self._button('加入待下载', primary=True)
        for button in (self.scan_button, self.cancel_scan_button, self.select_all_button, self.clear_button, self.incremental_button): actions.addWidget(button)
        actions.addStretch(1); actions.addWidget(self.download_button); layout.addLayout(actions)
        self.top_splitter = QSplitter(Qt.Orientation.Horizontal)
        panel, box = self._panel('知识库')
        self.knowledge_list = QListWidget(); box.addWidget(self.knowledge_list); self.top_splitter.addWidget(panel)
        panel, box = self._panel('文件夹')
        self.folder_model = QStandardItemModel(self); self.folder_model.setHorizontalHeaderLabels(['文件夹', '读取状态'])
        self.folder_tree = FolderTreeView(); self.folder_tree.setModel(self.folder_model); self.folder_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.folder_tree.setHeaderHidden(True)
        self.folder_tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.folder_tree.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.folder_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch); self.folder_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        box.addWidget(self.folder_tree); self.top_splitter.addWidget(panel)
        panel, box = self._panel('当前目录文件')
        self.file_summary = QLabel('请选择知识库并扫描目录'); self.file_summary.setObjectName('subtle'); box.addWidget(self.file_summary)
        filters = QHBoxLayout(); filters.setSpacing(5)
        self.search_edit = QLineEdit(); self.search_edit.setPlaceholderText('搜索文件名或所在文件夹'); self.search_edit.setClearButtonEnabled(True); filters.addWidget(self.search_edit, 1)
        self.filter_scope_combo = QComboBox(); self.filter_scope_combo.addItem('当前文件夹', 'current'); self.filter_scope_combo.addItem('全部已扫描', 'all')
        self.filter_type_combo = QComboBox()
        for text, value in (('全部类型', 'all'), ('PDF', 'pdf'), ('Word', 'word'), ('Excel', 'excel'), ('PPT', 'ppt'), ('其他', 'other')): self.filter_type_combo.addItem(text, value)
        self.filter_download_combo = QComboBox()
        for text, value in (('全部状态', 'all'), ('未下载', 'pending'), ('已下载', 'downloaded')): self.filter_download_combo.addItem(text, value)
        for combo in (self.filter_scope_combo, self.filter_type_combo, self.filter_download_combo): filters.addWidget(combo)
        self.select_results_button = self._button('勾选结果', link=True); self.clear_filters_button = self._button('清除筛选', link=True)
        filters.addWidget(self.select_results_button); filters.addWidget(self.clear_filters_button); box.addLayout(filters)
        self.file_model = QStandardItemModel(self); self.file_model.setHorizontalHeaderLabels(['选择', '文件名', '类型', '大小', '所在文件夹', '本地状态', '导出权限', '排序时间'])
        self.file_table = self._table(self.file_model, FileTableView)
        self.file_table.setColumnHidden(7, True)
        for column, width in ((0, 38), (1, 220), (2, 50), (3, 75), (4, 110), (5, 75), (6, 85)):
            self.file_table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.Interactive)
            self.file_table.setColumnWidth(column, width)
        self.file_table.horizontalHeader().moveSection(4, 6)
        self.filter_scope_combo.currentIndexChanged.connect(self._update_file_columns)
        self._update_file_columns()
        box.addWidget(self.file_table); self.top_splitter.addWidget(panel)
        self.top_splitter.setSizes(self.settings.values.get('browse_sizes', [180, 260, 640])); self.top_splitter.setChildrenCollapsible(False)
        self.top_splitter.splitterMoved.connect(lambda *_: self._save_preferences())
        layout.addWidget(self.top_splitter, 1)
        self.browse_empty = QWidget()
        empty_layout = QVBoxLayout(self.browse_empty)
        empty_layout.addStretch(1)
        hint = QLabel('连接已登录的 IMA，即可浏览和选择知识库资料')
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint.setObjectName('subtle')
        empty_layout.addWidget(hint)
        connect_link = self._button('前往连接 IMA', link=True)
        connect_link.clicked.connect(lambda: self.tabs.setCurrentIndex(2))
        empty_layout.addWidget(connect_link, alignment=Qt.AlignmentFlag.AlignHCenter)
        empty_layout.addStretch(2)
        layout.addWidget(self.browse_empty, 1)
        self.selection_label = QLabel('已选择 0 个文件'); self.selection_label.setObjectName('subtle'); layout.addWidget(self.selection_label)
        self.tabs.addWidget(page)

    def _table(self, model, table_class=QTableView):
        table = table_class(); table.setModel(model); table.setShowGrid(False)
        table.setSortingEnabled(True); table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        table.verticalHeader().hide(); table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        table.verticalHeader().setDefaultSectionSize(34)
        return table

    def _update_file_columns(self, *_args):
        self.file_table.setColumnHidden(4, self.filter_scope_combo.currentData() == 'current')
        self.file_table.fit_filename()

    def _folder_status_tooltip(self, item):
        if item.column() != 1:
            return
        sibling = self.folder_model.itemFromIndex(item.index().siblingAtColumn(0))
        if sibling:
            blocker = QSignalBlocker(self.folder_model)
            sibling.setToolTip(str(sibling.data(ROLE_PATH) or sibling.text()) + '\n' + item.text())
            del blocker

    def _build_download_page(self):
        page, layout = self._page()
        self.task_tabs = QTabWidget(); self.task_tabs.setDocumentMode(True)
        self.prepared_model = QStandardItemModel(self); self.queue_model = QStandardItemModel(self); self.completed_model = QStandardItemModel(self)
        headers = ['文件名', '所属文件夹', '已下载 / 预计大小', '进度', '状态', '速度', '剩余时间']
        for model in (self.prepared_model, self.queue_model, self.completed_model): model.setHorizontalHeaderLabels(headers)
        self.prepared_table = self._table(self.prepared_model); self.queue_table = self._table(self.queue_model); self.completed_table = self._table(self.completed_model)
        self.start_tasks_button = self._button('开始下载', primary=True); self.clear_prepared_button = self._button('移除所选', link=True)
        self.pause_button = self._button('全部暂停'); self.cancel_button = self._button('取消下载', link=True)
        self.task_resume_selected = self._button('继续所选', link=True); self.task_pause_selected = self._button('暂停所选', link=True); self.task_cancel_selected = self._button('取消所选', link=True)
        self.resume_tasks_button = self._button('重试失败 / 继续未完成'); self.open_folder_button = self._button('打开保存目录', link=True)
        self.open_file_button = self._button('定位所选文件', link=True); self.clear_completed_button = self._button('移除已结束记录', link=True)
        self.permission_recheck_button = self._button('重新检测权限', link=True)
        self.export_button = self._button('导出记录', link=True); self.import_button = self._button('导入 / 迁移', link=True)
        self.relocate_button = self._button('重新定位文件', link=True)
        self.prepared_hint = QLabel('保存目录由设置页提供；每个任务保留自己的参数'); self.prepared_hint.setObjectName('subtle'); self.prepared_hint.setWordWrap(True)
        self.task_empty_labels = {}
        groups = (
            ('待下载', self.prepared_table, [self.clear_prepared_button, self.start_tasks_button]),
            ('下载中', self.queue_table, [self.pause_button, self.task_pause_selected, self.task_resume_selected, self.task_cancel_selected, self.cancel_button]),
            ('已结束', self.completed_table, [self.resume_tasks_button, self.permission_recheck_button, self.open_file_button, self.relocate_button, self.clear_completed_button]),
        )
        for title, table, buttons in groups:
            tab = QWidget(); tab_layout = QVBoxLayout(tab); tab_layout.setContentsMargins(0, 8, 0, 0); tab_layout.setSpacing(10)
            action_layout = QHBoxLayout()
            for button in buttons: action_layout.addWidget(button)
            action_layout.addStretch(1); tab_layout.addLayout(action_layout)
            if table is self.prepared_table: tab_layout.addWidget(self.prepared_hint)
            empty = QLabel({'待下载': '还没有待下载任务\n到知识库选择资料并加入待下载', '下载中': '当前没有正在执行的任务', '已结束': '下载完成后，可在这里查看文件和处理结果'}[title])
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            empty.setObjectName('subtle')
            self.task_empty_labels[table] = empty
            tab_layout.addWidget(empty, 1)
            tab_layout.addWidget(table, 1); self.task_tabs.addTab(tab, title)
        filters = QHBoxLayout()
        self.task_search = QLineEdit(); self.task_search.setPlaceholderText('搜索任务、知识库或保存路径'); self.task_search.setClearButtonEnabled(True)
        self.task_filter = QComboBox()
        for text, value in (('全部状态', 'all'), ('已完成', 'completed'), ('需要处理', 'failed'), ('需要授权', 'permission_denied'), ('网络异常', 'network'), ('已取消', 'cancelled'), ('本地已删除', 'deleted'), ('本地文件丢失', 'missing')): self.task_filter.addItem(text, value)
        filters.addWidget(self.task_search, 1); filters.addWidget(self.task_filter); filters.addWidget(self.import_button); filters.addWidget(self.export_button); filters.addWidget(self.open_folder_button)
        layout.addLayout(filters); layout.addWidget(self.task_tabs, 1)
        self.download_page_summary = QLabel('尚无任务记录'); self.download_page_summary.setObjectName('subtle'); self.download_page_summary.setWordWrap(True)
        layout.addWidget(self.download_page_summary)
        self.task_queue_stat = QLabel(); self.task_success_stat = QLabel(); self.task_failed_stat = QLabel(); self.task_cancelled_stat = QLabel(); self.task_deleted_stat = QLabel()
        for label in (self.task_queue_stat, self.task_success_stat, self.task_failed_stat, self.task_cancelled_stat, self.task_deleted_stat): label.hide()
        self.overall_progress = QProgressBar(); self.overall_progress.setRange(0, 1000); self.overall_progress.setFixedHeight(5)
        self.progress_label = QLabel('尚未开始下载'); self.progress_label.setObjectName('subtle'); self.progress_label.setWordWrap(True)
        layout.addWidget(self.overall_progress); layout.addWidget(self.progress_label)
        self.task_details = QLabel('选择任务可查看原因和完整路径'); self.task_details.setObjectName('subtle'); self.task_details.setWordWrap(True); layout.addWidget(self.task_details)
        self.tabs.addWidget(page)
        self.task_search.textChanged.connect(self._filter_tasks); self.task_filter.currentIndexChanged.connect(self._filter_tasks)
        self.task_tabs.currentChanged.connect(lambda *_: self._filter_tasks())

    def _build_connection_page(self):
        page, layout = self._page(); layout.addStretch(1)
        title = QLabel('连接已登录的 IMA'); title.setObjectName('connectionTitle'); title.setAlignment(Qt.AlignmentFlag.AlignCenter); layout.addWidget(title)
        self.connection_hint = QLabel('请先在 IMA 客户端登录账号，再连接并选择知识库。'); self.connection_hint.setObjectName('subtle'); self.connection_hint.setAlignment(Qt.AlignmentFlag.AlignCenter); self.connection_hint.setWordWrap(True); layout.addWidget(self.connection_hint)
        row = QHBoxLayout(); row.addStretch(1); self.connect_button = self._button('连接已登录 IMA', primary=True); row.addWidget(self.connect_button); row.addStretch(1); layout.addLayout(row)
        hint = QLabel('文件由腾讯直接传输到本机 · 本地登录状态使用 Windows 加密'); hint.setObjectName('subtle'); hint.setAlignment(Qt.AlignmentFlag.AlignCenter); layout.addWidget(hint); layout.addStretch(2)
        self.tabs.addWidget(page)

    def _build_settings_page(self):
        page, layout = self._page()
        def row(title, *widgets):
            line = QHBoxLayout(); line.setSpacing(12); label = QLabel(title); label.setFixedWidth(68); line.addWidget(label)
            for widget in widgets: line.addWidget(widget)
            line.addStretch(1); line.setContentsMargins(0, 6, 0, 6); layout.addLayout(line)
        self.destination_edit = QLineEdit(str(self.settings.values['destination'])); self.destination_edit.setMinimumWidth(300)
        self.choose_button = self._button('更改', link=True)
        self.naming_button = self._button('高级 / 命名', link=True)
        row('存储', self.destination_edit, self.choose_button, self.naming_button)
        self.concurrency_combo = QComboBox(); self.concurrency_combo.addItems(['1', '2', '3', '4', '6', '8']); self.concurrency_combo.setCurrentText(self.settings.values['concurrency'])
        row('并发', self.concurrency_combo, QLabel('个文件'))
        self.segment_combo = QComboBox()
        for title, value in (('自动（最多4）', 'auto'), ('1', 1), ('2', 2), ('4', 4), ('8', 8)): self.segment_combo.addItem(title, value)
        self.segment_combo.setCurrentIndex(max(0, self.segment_combo.findData(self.settings.values['segments'])))
        row('单文件', self.segment_combo, QLabel('连接数增加不一定更快'))
        self.duplicate_combo = QComboBox()
        for title, value in (('智能处理（推荐）', 'smart'), ('直接跳过', 'skip'), ('覆盖原文件', 'overwrite'), ('自动重命名', 'rename')): self.duplicate_combo.addItem(title, value)
        self.duplicate_combo.setCurrentIndex(max(0, self.duplicate_combo.findData(self.settings.values['duplicate'])))
        row('同名', self.duplicate_combo)
        self.rate_spin = QDoubleSpinBox(); self.rate_spin.setRange(0, 1024); self.rate_spin.setDecimals(1); self.rate_spin.setSuffix(' MiB/s'); self.rate_spin.setSpecialValueText('不限速'); self.rate_spin.setValue(self.settings.values['rate_mib'])
        row('限速', self.rate_spin, QLabel('所有文件和分段共用；可在下载中调整'))
        self.notify_complete_check = QCheckBox('下载完成'); self.notify_attention_check = QCheckBox('需要处理')
        self.notify_complete_check.setChecked(self.settings.values['notify_complete']); self.notify_attention_check.setChecked(self.settings.values['notify_attention'])
        row('通知', self.notify_complete_check, self.notify_attention_check)
        self.tray_check = QCheckBox('关闭窗口后在托盘继续运行'); self.tray_check.setChecked(self.settings.values['tray_on_close']); row('退出', self.tray_check)
        self.cards_check = QCheckBox('轻量任务条目（关闭后使用紧凑表格）'); self.cards_check.setChecked(self.settings.values['task_cards']); row('任务显示', self.cards_check)
        self.diagnostic_button = self._button('导出脱敏诊断', link=True); self.reset_button = self._button('恢复默认设置', link=True); row('维护', self.diagnostic_button, self.reset_button)
        self.settings_hint = QLabel('设置自动保存。已有任务保留提交时的目录、同名策略和命名规则。'); self.settings_hint.setObjectName('subtle'); self.settings_hint.setWordWrap(True); layout.addWidget(self.settings_hint)
        layout.addStretch(1); self.tabs.addWidget(page)

    def _connect_ui_actions(self):
        self.connect_button.clicked.connect(self.connect_ima); self.scan_button.clicked.connect(self.scan_selected); self.cancel_scan_button.clicked.connect(self.cancel_scan)
        self.select_all_button.clicked.connect(lambda: self.set_all_selected(True)); self.clear_button.clicked.connect(lambda: self.set_all_selected(False))
        self.incremental_button.clicked.connect(self.select_incremental); self.download_button.clicked.connect(self.stage_selected)
        self.start_tasks_button.clicked.connect(self.start_prepared_tasks); self.clear_prepared_button.clicked.connect(self.remove_prepared)
        self.pause_button.clicked.connect(self.toggle_pause); self.cancel_button.clicked.connect(self.cancel_download)
        self.task_pause_selected.clicked.connect(lambda: self.pause_task_keys(self._selected_task_keys(self.queue_table)))
        self.task_resume_selected.clicked.connect(lambda: self.resume_task_keys(self._selected_task_keys(self.queue_table)))
        self.task_cancel_selected.clicked.connect(lambda: self.cancel_task_keys(self._selected_task_keys(self.queue_table)))
        self.resume_tasks_button.clicked.connect(self.resume_pending_tasks); self.permission_recheck_button.clicked.connect(self.recheck_task_permissions)
        self.open_folder_button.clicked.connect(self.open_download_folder); self.open_file_button.clicked.connect(lambda: self.open_selected_file_path())
        self.clear_completed_button.clicked.connect(self.clear_completed_tasks); self.choose_button.clicked.connect(self.choose_destination)
        self.export_button.clicked.connect(self.export_records); self.import_button.clicked.connect(self.import_records); self.relocate_button.clicked.connect(self.relocate_file)
        self.naming_button.clicked.connect(self.edit_naming); self.diagnostic_button.clicked.connect(self.export_diagnostics); self.reset_button.clicked.connect(self.reset_preferences)
        self.destination_edit.textChanged.connect(self._save_preferences)
        for combo in (self.concurrency_combo, self.segment_combo, self.duplicate_combo): combo.currentIndexChanged.connect(self._save_preferences)
        self.rate_spin.valueChanged.connect(self._save_preferences)
        for check in (self.notify_complete_check, self.notify_attention_check, self.tray_check, self.cards_check): check.toggled.connect(self._save_preferences)
        self.cards_check.toggled.connect(self._set_task_display)
        self.search_edit.textChanged.connect(self._schedule_file_filter)
        for combo in (self.filter_scope_combo, self.filter_type_combo, self.filter_download_combo): combo.currentIndexChanged.connect(self._schedule_file_filter)
        self.select_results_button.clicked.connect(self._select_filtered_results); self.clear_filters_button.clicked.connect(self._clear_file_filters)
        self.knowledge_list.currentRowChanged.connect(self._knowledge_base_changed)
        self.folder_model.itemChanged.connect(self._folder_check_changed); self.file_model.itemChanged.connect(self._file_check_changed)
        self.folder_model.itemChanged.connect(self._folder_status_tooltip)
        self.folder_tree.selectionModel().currentChanged.connect(self._folder_current_changed); self.folder_tree.doubleClicked.connect(self._folder_double_clicked)
        self.folder_tree.customContextMenuRequested.connect(self._show_folder_context_menu); self.file_table.customContextMenuRequested.connect(self._show_file_context_menu)
        self.file_table.verticalScrollBar().valueChanged.connect(self._queue_visible_permissions)
        self.queue_table.customContextMenuRequested.connect(self._show_queue_context_menu); self.completed_table.customContextMenuRequested.connect(self._show_completed_context_menu)
        for table in (self.prepared_table, self.queue_table, self.completed_table):
            table.selectionModel().selectionChanged.connect(lambda _a, _b, table=table: self._task_selection_changed(table))
            table.doubleClicked.connect(lambda index, table=table: self.open_selected_file_path(index, table))

    def _set_task_display(self, cards):
        for table in (self.prepared_table, self.queue_table, self.completed_table):
            table.setItemDelegate(TaskCardDelegate(self, table) if cards else QStyledItemDelegate(table))
            table.horizontalHeader().setVisible(not cards)
            for column in range(1, 7): table.setColumnHidden(column, bool(cards))
            table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            table.verticalHeader().setDefaultSectionSize(88 if cards else 34)
            table.viewport().update()

    def _task_selection_changed(self, table):
        self._update_task_action_state(table)
        self._update_task_buttons()
        keys = self._selected_task_keys(table)
        if keys:
            key = next(iter(keys)); record = self.task_records.get(key, {}); entry = self.task_states.get(key, {})
            self.task_details.setText(f"{entry.get('status', '')}  ·  {record.get('target_path', '')}")

    @staticmethod
    def _selected_task_keys(table):
        return {table.model().item(index.row(), 0).data(ROLE_KEY) for index in table.selectionModel().selectedRows(0)}

    def _task_inline_icons(self, table, key):
        if table is self.prepared_table: return ['close']
        if table is self.queue_table:
            if not self.download_active:
                return ['play', 'close']
            control = self.task_controls.get(key, {})
            return ['play' if control.get('pause') and control['pause'].is_set() else 'pause', 'close']
        entry = self.task_states.get(key, {})
        if entry.get('result') == 'completed': return ['folder', 'open']
        return ['info' if entry.get('error_type') == 'permission_denied' else 'retry']

    def _inline_task_action(self, table, key, slot):
        if table is self.prepared_table:
            self._remove_prepared_keys({key}); return
        if table is self.queue_table:
            if slot: self.cancel_task_keys({key})
            else:
                control = self.task_controls.get(key, {})
                self.resume_task_keys({key}) if not self.download_active or (control.get('pause') and control['pause'].is_set()) else self.pause_task_keys({key})
        elif self.task_states.get(key, {}).get('result') == 'completed':
            self.open_task_file(key) if slot else self.open_task_file_location(key)
        elif self.task_states.get(key, {}).get('error_type') == 'permission_denied':
            self.task_details.setText('IMA 当前不允许导出此文件。权限变更后可重新检测；不会绕过权限。')
        else: self.retry_completed_tasks({key})

    def _kb_title(self, identifier):
        for base in self.bases_data:
            if self._knowledge_base_id(base) == str(identifier):
                return base.get('title') or base.get('name') or (base.get('basic_info') or {}).get('name') or base.get('knowledge_base_name') or '知识库'
        return '知识库'

    def _filter_tasks(self, *_args):
        query = self.task_search.text().strip().casefold(); category = self.task_filter.currentData()
        for table in (self.prepared_table, self.queue_table, self.completed_table):
            model = table.model()
            for row in range(model.rowCount()):
                key = model.item(row, 0).data(ROLE_KEY); entry = self.task_states.get(key, {})
                text = ' '.join(str(entry.get(field) or '') for field in ('title', 'path', 'target_path', 'status')) + ' ' + self._kb_title(entry.get('kb'))
                match = not query or all(word in text.casefold() for word in query.split())
                if table is self.completed_table and category != 'all':
                    if category == 'missing': match = match and entry.get('result') == 'completed' and not Path(entry.get('target_path') or '').is_file()
                    else: match = match and (entry.get('result') == category or entry.get('error_type') == category)
                table.setRowHidden(row, not match)
            visible = any(not table.isRowHidden(row) for row in range(model.rowCount()))
            table.setVisible(visible)
            self.task_empty_labels[table].setVisible(not visible)

    def _save_preferences(self, *_args):
        if not hasattr(self, 'destination_edit'): return
        values = {
            'destination': self.destination_edit.text(), 'concurrency': self.concurrency_combo.currentText(),
            'segments': self.segment_combo.currentData(), 'duplicate': self.duplicate_combo.currentData(),
            'rate_mib': self.rate_spin.value(), 'tray_on_close': self.tray_check.isChecked(),
            'notify_complete': self.notify_complete_check.isChecked(), 'notify_attention': self.notify_attention_check.isChecked(),
            'task_cards': self.cards_check.isChecked(), 'browse_sizes': self.top_splitter.sizes(),
        }
        try:
            self.settings.save(values); self.bandwidth_limiter.set_rate(values['rate_mib'])
        except OSError:
            self.settings_hint.setText('设置暂时无法保存，请检查本地应用数据目录权限。')

    def toggle_theme(self):
        self.settings.save({'theme': 'dark' if self.settings.values['theme'] == 'light' else 'light'})
        self._apply_style()

    def reset_preferences(self):
        from app_support import DEFAULT_SETTINGS
        self.destination_edit.setText(DEFAULT_SETTINGS['destination']); self.concurrency_combo.setCurrentText('4')
        self.segment_combo.setCurrentIndex(0); self.duplicate_combo.setCurrentIndex(0); self.rate_spin.setValue(0)
        self.settings.save({'path_pattern': DEFAULT_SETTINGS['path_pattern']})

    def edit_naming(self):
        dialog = QDialog(self); dialog.setWindowTitle('自定义保存规则'); dialog.resize(650, 280)
        box = QVBoxLayout(dialog); box.setContentsMargins(20, 18, 20, 18); box.setSpacing(12)
        row = QHBoxLayout(); edit = QLineEdit(self.settings.values['path_pattern'])
        for field in ('知识库', '原目录', '文件名', '下载日期', '更新日期', '序号'):
            button = self._button(field, link=True); button.clicked.connect(lambda _checked=False, field=field: edit.insert('{' + field + '}')); row.addWidget(button)
        box.addLayout(row); box.addWidget(edit); preview = QLabel(); preview.setWordWrap(True); box.addWidget(preview)
        sample = {'知识库': '工作资料', '原目录': '项目文档', '文件名': '项目说明.pdf', '下载日期': time.strftime('%Y-%m-%d'), '更新日期': time.strftime('%Y-%m-%d'), '序号': '001'}
        def update():
            try: preview.setText('预览：' + str(Path(self.destination_edit.text()) / expand_pattern(edit.text(), sample)))
            except ValueError as error: preview.setText(str(error))
        edit.textChanged.connect(update); update()
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel); box.addWidget(buttons)
        def accept():
            try: self.settings.save({'path_pattern': validate_pattern(edit.text())}); dialog.accept()
            except ValueError as error: preview.setText(str(error))
        buttons.accepted.connect(accept); buttons.rejected.connect(dialog.reject); dialog.exec()

    def _apply_style(self):
        dark = self.settings.values['theme'] == 'dark'
        main, shell, text, subtle, line, field = ('#1e1f22', '#2b2d30', '#e5e5e5', '#a9afb7', '#45474b', '#2b2d30') if dark else ('#fdfdfd', '#e6e6e6', '#232323', '#858a90', '#d6d6d6', '#ffffff')
        selected = '#2b3932' if dark else '#e7f3ec'
        check_asset = (Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent)) / 'assets' / 'check.svg').as_posix()
        self.setStyleSheet(f'''
            QMainWindow, QDialog, QWidget {{ background: {main}; color: {text}; font-family: "Microsoft YaHei UI"; font-size: 13px; }}
            QLabel {{ background: transparent; }} QLabel#subtle {{ color: {subtle}; font-size: 12px; }}
            QFrame#appRail, QWidget#titleBar {{ background: {shell}; }} QLabel#windowTitle {{ font-size: 11px; color: {subtle}; }}
            QLabel#avatar {{ background: #33a06f; color: white; border-radius: 17px; font-size: 11px; }}
            QPushButton {{ border: 1px solid {line}; border-radius: 16px; padding: 6px 12px; background: {field}; font-size: 12px; }}
            QPushButton:hover {{ background: {selected}; }} QPushButton:disabled {{ color: {subtle}; border-color: {shell}; }}
            QPushButton#primaryAction {{ background: #33a06f; border-color: #33a06f; color: white; }}
            QPushButton#primaryAction:disabled {{ background: {shell}; color: {subtle}; border-color: {shell}; }}
            QPushButton#linkAction {{ border: none; background: transparent; color: #33a06f; padding: 5px 3px; }}
            QPushButton#linkAction:disabled {{ color: {subtle}; }}
            QPushButton#railButton {{ background: transparent; border: none; border-radius: 7px; padding: 0; }}
            QPushButton#railButton:checked {{ background: {selected}; }}
            QPushButton#windowControl, QPushButton#windowClose {{ background: transparent; border: none; border-radius: 0; padding: 0; }}
            QPushButton#windowControl:hover {{ background: {line}; }} QPushButton#windowClose:hover {{ background: #ff6565; }}
            QLabel#connectionTitle {{ font-size: 20px; }}
            QLineEdit, QComboBox, QDoubleSpinBox {{ background: {field}; border: 1px solid {line}; border-radius: 5px; padding: 5px 8px; min-height: 22px; font-size: 12px; }}
            QLineEdit:focus {{ border-color: #33a06f; }} QComboBox::drop-down {{ border: none; width: 22px; }}
            QTabWidget::pane {{ border: none; }} QTabBar::tab {{ background: transparent; border: none; padding: 8px 0 12px; margin-right: 28px; font-size: 15px; }}
            QTabBar::tab:selected {{ color: #33a06f; border-bottom: 2px solid #33a06f; }}
            QFrame#cardPanel {{ border: none; background: transparent; }} QLabel#panelTitle {{ font-size: 12px; color: {subtle}; }}
            QTreeView, QTableView, QListWidget {{ border: none; background: {main}; alternate-background-color: {main}; selection-background-color: {selected}; selection-color: {text}; outline: none; }}
            QTreeView::item, QListWidget::item {{ padding: 6px 4px; }} QTableView::item {{ padding: 5px; }}
            QHeaderView::section {{ background: {main}; color: {subtle}; border: none; border-bottom: 1px solid {line}; padding: 8px 5px; font-size: 12px; }}
            QCheckBox {{ background: transparent; spacing: 7px; }}
            QCheckBox::indicator {{ width: 13px; height: 13px; border: 1px solid {line}; border-radius: 2px; }} QCheckBox::indicator:checked {{ background: #33a06f; border-color: #33a06f; image: url("{check_asset}"); }}
            QProgressBar {{ background: {shell}; border: none; border-radius: 3px; color: transparent; }} QProgressBar::chunk {{ background: #33a06f; border-radius: 3px; }}
            QScrollBar:vertical {{ width: 8px; background: transparent; }} QScrollBar::handle:vertical {{ background: {line}; min-height: 25px; border-radius: 4px; }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }} QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
            QMenu, QToolTip {{ background: {field}; color: {text}; border: 1px solid {line}; padding: 5px; }} QMenu::item {{ padding: 6px 18px; }} QMenu::item:selected {{ background: {selected}; }}
            QSplitter::handle {{ background: transparent; width: 7px; }}
        ''')
        for button, name in ((self.nav_buttons[0], 'search'), (self.nav_buttons[1], 'download'), (self.nav_buttons[2], 'user'), (self.nav_buttons[3], 'settings'), (self.theme_button, 'sun')):
            button.setIcon(line_icon(name, '#cdcdcd' if dark else '#626262'))
        for table in (self.prepared_table, self.queue_table, self.completed_table): table.viewport().update()
