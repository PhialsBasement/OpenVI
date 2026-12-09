"""RPF9 explorer: browse every archive, folder and nested archive of the game and view each member with
the toolset's decoders (textures, models, collision, navmeshes, animations, PSO / parsed resources,
scripts, particle effects, motions and the other resource readers).

usage: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 rpf9_explorer.py [PATH]
PATH (optional) opens at archive/folder/member, as rpf9_fs.py paths.
"""
import contextlib
import io
import json
import os
import sys
import traceback

import tempfile

from PySide6.QtCore import QObject, QRunnable, QSortFilterProxyModel, Qt, QThreadPool, QUrl, Signal
from PySide6.QtGui import QAction, QDesktopServices, QKeySequence
from PySide6.QtWidgets import (QApplication, QDialog, QFileDialog, QLineEdit, QListWidget, QMainWindow,
                               QMenu, QMessageBox, QSplitter, QTabWidget, QToolBar, QTreeView, QVBoxLayout,
                               QWidget)

import explorer_preview as preview
import explorer_tools
import rpf9_build
import rpf9_fs
from explorer_mesh import use_core_profile
from explorer_model import ArchiveModel, NAME
from explorer_panes import JsonTree, MeshPane, ScriptPane, TextureGallery, monospace_text
from explorer_search import SearchIndex

SEARCH_LIMIT = 5000
MESH_VERSIONS = rpf9_fs.MODEL_VERSIONS + (rpf9_fs.BOUNDS_VERSION, rpf9_fs.NAVMESH_VERSION)
TAB_ORDER = ('Info', 'Hex', 'Decoded', 'Textures', '3D', 'Script', 'Text')
PREFERRED_TABS = ('Textures', '3D', 'Script', 'Decoded', 'Text', 'Info')


# --- background work -------------------------------------------------------------------------------
class Signals(QObject):
    done = Signal(object)
    failed = Signal(str)
    progress = Signal(str)


RUNNING = set()     # Python references keep tasks and their signal objects alive until they finish


class Task(QRunnable):
    """Runs function(*args) off the GUI thread; done(result) or failed(traceback text)."""

    def __init__(self, function, *args):
        super().__init__()
        self.setAutoDelete(False)
        self.function, self.args = function, args
        self.signals = Signals(QApplication.instance())     # owned by the app until delivered
        RUNNING.add(self)
        self.signals.done.connect(self.finish)
        self.signals.failed.connect(self.finish)

    def finish(self, _):
        self.signals.deleteLater()
        RUNNING.discard(self)

    def run(self):
        try:
            result = self.function(*self.args)
        except Exception:                     # report anything to the window instead of dying silently
            self.signals.failed.emit(traceback.format_exc(limit=8))
            return
        self.signals.done.emit(result)


class Worker:
    """A Browser of its own (own file handles) and a single-thread pool, so its reads never race."""

    def __init__(self, names):
        self.browser = rpf9_fs.Browser(names)
        self.pool = QThreadPool()
        self.pool.setMaxThreadCount(1)

    def start(self, function, *args, done=None, failed=None):
        task = Task(function, *args)
        if done:
            task.signals.done.connect(done)
        if failed:
            task.signals.failed.connect(failed)
        self.pool.start(task)
        return task


# --- window ----------------------------------------------------------------------------------------
class SearchDialog(QDialog):
    chosen = Signal(str, object)       # path, file offset of the member (labels can repeat in a folder)

    def __init__(self, parent, find):
        super().__init__(parent)
        self.setWindowTitle('Find in all archives')
        self.resize(900, 600)
        self.find = find
        self.edit = QLineEdit()
        self.edit.setPlaceholderText('part of a name or path, then Enter')
        self.edit.returnPressed.connect(self.search)
        self.results = QListWidget()
        self.results.itemActivated.connect(self.activated)
        self.found = []
        layout = QVBoxLayout(self)
        layout.addWidget(self.edit)
        layout.addWidget(self.results)

    def activated(self, item):
        row = self.results.row(item)
        if row < len(self.found):
            path, entry = self.found[row]
            self.chosen.emit(path, entry.offset)

    def search(self):
        self.results.clear()
        rows = self.find(self.edit.text(), SEARCH_LIMIT)
        if rows is None:
            self.results.addItem('(the name index is still being built; try again in a moment)')
            return
        self.found = rows
        self.results.addItems([path for path, _ in rows])
        if len(rows) >= SEARCH_LIMIT:
            self.results.addItem(f'(first {SEARCH_LIMIT} shown)')


class Explorer(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('RPF9 Explorer')
        self.resize(1600, 950)
        self.browser = rpf9_fs.Browser()
        self.preview_worker = Worker(self.browser.names)
        self.tool_pool = QThreadPool()
        self.pso_names = preview.load_pso_names()
        self.name_tables = preview.NameTables()
        self.token = 0
        self.current = None              # (item, Preview)
        self.index = None
        self.build_tree()
        self.build_tabs()
        self.build_toolbar()
        splitter = QSplitter()
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(self.filter)
        left_layout.addWidget(self.tree)
        splitter.addWidget(left)
        splitter.addWidget(self.tabs)
        splitter.setSizes([560, 1040])
        self.setCentralWidget(splitter)
        self.statusBar().showMessage(f'{len(self.browser.paths)} archives under {rpf9_fs.GAME}')
        self.build_index()

    # --- layout ------------------------------------------------------------------------------------
    def build_tree(self):
        self.model = ArchiveModel(self.browser, self)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setFilterKeyColumn(NAME)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.proxy.setRecursiveFilteringEnabled(True)
        self.tree = QTreeView()
        self.tree.setModel(self.proxy)
        self.tree.setUniformRowHeights(True)
        self.tree.setColumnWidth(0, 300)
        self.tree.setColumnWidth(1, 150)
        self.tree.selectionModel().currentChanged.connect(self.selected)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self.context_menu)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText('filter loaded rows by name')
        self.filter.textChanged.connect(self.proxy.setFilterFixedString)

    def build_tabs(self):
        self.info = monospace_text()
        self.hex = monospace_text()
        self.decoded = JsonTree()
        self.gallery = TextureGallery()
        self.mesh = MeshPane()
        self.mesh.lod_changed.connect(self.change_lod)
        self.script = ScriptPane()
        self.script.requested.connect(self.run_script_tool)
        self.text = monospace_text()
        self.tabs = QTabWidget()
        for widget, title in ((self.info, 'Info'), (self.hex, 'Hex'), (self.decoded, 'Decoded'),
                              (self.gallery, 'Textures'), (self.mesh, '3D'), (self.script, 'Script'),
                              (self.text, 'Text')):
            self.tabs.addTab(widget, title)

    def build_toolbar(self):
        bar = QToolBar()
        self.addToolBar(bar)
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText('go to archive/folder/member')
        self.path_edit.returnPressed.connect(lambda: self.navigate(self.path_edit.text()))
        bar.addWidget(self.path_edit)
        find = QAction('Find…', self)
        find.setShortcut(QKeySequence.Find)
        find.triggered.connect(self.open_search)
        bar.addAction(find)
        names = QAction('Decrypt name tables', self)
        names.triggered.connect(self.decrypt_names)
        bar.addAction(names)
        export = QMenu('Export', self)
        for title, handler in self.export_actions():
            export.addAction(title, handler)
        button = QAction('Export', self)
        button.setMenu(export)
        bar.addAction(button)
        self.menuBar().addMenu(export)

    def export_actions(self):
        return [('Extract raw…', self.export_raw), ('Textures as DDS…', self.export_dds),
                ('Textures as PNG…', self.export_png), ('Meshes as OBJ (current LOD)…', self.export_obj),
                ('Animations as JSON…', self.export_animations), ('Decoded view as JSON…', self.export_decoded),
                ('Script text…', self.export_script), ('Bink 2 video as .bk2…', self.export_bink),
                ('Open Bink 2 video in external player', self.open_bink)]

    # --- selection ---------------------------------------------------------------------------------
    def item_at(self, proxy_index):
        return self.model.item(self.proxy.mapToSource(proxy_index))

    def selected(self, proxy_index, _previous=None):
        if not proxy_index.isValid():
            return
        item = self.item_at(proxy_index)
        self.path_edit.setText(item.path)
        self.token += 1
        self.current = None
        self.clear_panes()
        if item.entry is None:
            count = len(item.children) if item.children is not None else 'not loaded'
            self.info.setPlainText(f'{item.path}\n{item.content_type}\nchildren: {count}')
            self.show_tabs({'Info'})
            return
        if self.model.is_expandable(item):
            self.info.setPlainText(preview.info_text(item.label, item.path, item.entry, 'rpf9 (nested archive)'))
            self.show_tabs({'Info'})
            return
        self.info.setPlainText(preview.info_text(item.label, item.path, item.entry, self.model.type_of(item))
                               + '\n\nloading…')
        self.show_tabs({'Info'})
        token = self.token
        self.preview_worker.start(self.load_preview, item, self.model.type_of(item),
                                  done=lambda result: self.show_preview(token, item, result),
                                  failed=lambda error: self.show_failure(token, error))

    def load_preview(self, item, content_type):
        """Worker thread: read through the worker's own archive and decode everything."""
        data = self.preview_worker.browser.archive(item.archive_root).read(item.entry)
        return preview.build_preview(data, item.entry, item.label, item.path, content_type, self.pso_names,
                                     self.find_member)

    def find_member(self, name_hash, version):
        """Worker thread: [(bytes, entry)] of the members with this entry name hash and version, once the
        index is built."""
        found = self.index.by_name(name_hash, version) if self.index is not None else []
        return [(self.preview_worker.browser.archive(archive).read(entry), entry) for archive, entry in found]

    def clear_panes(self):
        for edit in (self.hex, self.text):
            edit.setPlainText('')
        self.decoded.show_object(None)
        self.gallery.show_textures([])
        self.mesh.show_meshes([], 1)
        self.script.clear()

    def show_tabs(self, enabled):
        for i in range(self.tabs.count()):
            self.tabs.setTabEnabled(i, self.tabs.tabText(i) in enabled or self.tabs.tabText(i) in ('Info',))
        if not self.tabs.isTabEnabled(self.tabs.currentIndex()) or self.tabs.tabText(
                self.tabs.currentIndex()) == 'Info':
            for title in PREFERRED_TABS:
                i = TAB_ORDER.index(title)
                if self.tabs.isTabEnabled(i):
                    self.tabs.setCurrentIndex(i)
                    break

    def show_failure(self, token, error):
        if token == self.token:
            self.info.appendPlainText('\nreading failed:\n' + error)

    def show_preview(self, token, item, result):
        if token != self.token:
            return
        self.current = (item, result)
        info = result.info
        if result.errors:
            info += '\n\ndecoder errors:\n' + '\n'.join(f'  {k}: {v}' for k, v in result.errors.items())
        if result.has_name_table:
            info += '\n\ncarries an encrypted name table (toolbar: Decrypt name tables)'
        self.info.setPlainText(info)
        self.hex.setPlainText(result.hex)
        enabled = {'Hex'}
        if result.decoded is not None:
            self.decoded.show_object(result.decoded)
            enabled.add('Decoded')
        gallery = []
        if result.textures:
            gallery = [(name, f'{t.width}x{t.height}x{t.depth} {t.kind}, DXGI {t.dxgi}, {t.levels} mips', image)
                       for name, t, image in result.textures]
        elif result.image is not None:
            gallery = [(item.label, f'{result.image.width}x{result.image.height} {result.image.mode}',
                        result.image)]
        if gallery:
            self.gallery.show_textures(gallery)
            enabled.add('Textures')
        if result.meshes:
            self.mesh.show_meshes(result.meshes, result.lods)
            enabled.add('3D')
        if result.is_script:
            enabled.add('Script')
        if result.text is not None:
            self.text.setPlainText(result.text)
            enabled.add('Text')
        self.show_tabs(enabled)

    def change_lod(self, lod):
        if self.current is None:
            return
        item, result = self.current
        token = self.token
        self.preview_worker.start(preview.meshes, result.data, item.entry, lod,
                                  done=lambda meshes: token == self.token and self.mesh.show_meshes(
                                      meshes, result.lods, lod),
                                  failed=lambda error: self.statusBar().showMessage('LOD failed: ' + error))

    # --- scripts and name tables -------------------------------------------------------------------
    def run_script_tool(self, kind):
        if self.current is None or not self.current[1].is_script:
            return
        item, result = self.current
        function = explorer_tools.disassemble if kind == 'disassemble' else explorer_tools.decompile
        self.script.show_text(kind, f'running {kind}…')
        task = Task(function, result.data, item.entry.offset)
        token = self.token
        task.signals.done.connect(lambda text: token == self.token and self.script.show_text(kind, text))
        task.signals.failed.connect(lambda error: token == self.token and self.script.show_text(kind, error))
        self.tool_pool.start(task)

    def decrypt_names(self):
        if self.current is None:
            return
        item, result = self.current
        self.statusBar().showMessage('decrypting name tables (first use builds the cipher)…')
        token = self.token

        def done(tables):
            if token != self.token:
                return
            if not tables:
                self.statusBar().showMessage('this member has no encrypted name table')
                return
            lines = []
            for kind, names in tables:
                lines.append(f'== kind {kind:#x}')
                lines += names if isinstance(names, list) else [f'({names})']
            self.text.setPlainText('\n'.join(lines))
            self.tabs.setTabEnabled(TAB_ORDER.index('Text'), True)
            self.tabs.setCurrentIndex(TAB_ORDER.index('Text'))
            self.statusBar().showMessage(f'{len(tables)} name tables')

        self.preview_worker.start(self.name_tables.names, result.data, done=done,
                                  failed=lambda error: self.statusBar().showMessage('decrypt failed: ' + error))

    # --- navigation and search ---------------------------------------------------------------------
    def navigate(self, path, offset=None):
        self.filter.clear()
        index = self.model.index_of_path(path, offset)
        if not index.isValid():
            self.statusBar().showMessage(f'not found: {path}')
            return
        proxy_index = self.proxy.mapFromSource(index)
        parent = proxy_index.parent()
        while parent.isValid():
            self.tree.expand(parent)
            parent = parent.parent()
        self.tree.setCurrentIndex(proxy_index)
        self.tree.scrollTo(proxy_index)

    def build_index(self):
        worker = Worker(self.browser.names)
        self.index_worker = worker
        self.statusBar().showMessage('building the name index…')
        worker.start(SearchIndex, worker.browser,
                     done=self.index_ready, failed=lambda e: self.statusBar().showMessage('index failed: ' + e))

    def index_ready(self, index):
        self.index = index
        self.statusBar().showMessage(f'name index ready: {len(index.rows):,} members (Ctrl+F)')

    def open_search(self):
        dialog = SearchDialog(self, lambda text, limit: self.index.find(text, limit) if self.index else None)
        dialog.chosen.connect(self.navigate)
        dialog.show()

    def context_menu(self, position):
        menu = QMenu(self)
        for title, handler in self.export_actions():
            menu.addAction(title, handler)
        menu.exec(self.tree.viewport().mapToGlobal(position))

    # --- export ------------------------------------------------------------------------------------
    def selected_item(self):
        index = self.tree.currentIndex()
        return self.item_at(index) if index.isValid() else None

    def ask_directory(self, title):
        return QFileDialog.getExistingDirectory(self, title) or None

    def run_export(self, title, function, *args):
        """Runs an rpf9_fs command with a fresh Browser off the GUI thread; reports its summary line."""
        def job():
            browser = rpf9_fs.Browser(self.browser.names)
            log = io.StringIO()
            with contextlib.redirect_stderr(log):
                function(browser, *args)
            return log.getvalue().strip().splitlines()[-1:] or ['done']

        self.statusBar().showMessage(f'{title}…')
        task = Task(job)
        task.signals.done.connect(lambda lines: self.statusBar().showMessage(f'{title}: {lines[0]}'))
        task.signals.failed.connect(lambda error: QMessageBox.warning(self, title, error))
        self.tool_pool.start(task)

    def export_raw(self):
        item = self.selected_item()
        target = item and self.ask_directory('Extract to')
        if target:
            self.run_export('extract', rpf9_fs.cmd_extract, item.path, target)

    def export_dds(self):
        item = self.selected_item()
        if not item or not item.entry or item.entry.resource_version != rpf9_fs.TEXTURE_DICTIONARY_VERSION:
            self.statusBar().showMessage('select a texture dictionary (resource version 5)')
            return
        target = self.ask_directory('Write DDS files to')
        if target:
            self.run_export('DDS', rpf9_fs.cmd_dds, item.path, target)

    def export_png(self):
        if self.current is None or not (self.current[1].textures or self.current[1].image):
            self.statusBar().showMessage('select a texture dictionary or image first')
            return
        target = self.ask_directory('Write PNG files to')
        if not target:
            return
        item, result = self.current
        images = [(name, image) for name, _, image in result.textures or []] or [(item.label, result.image)]
        written = 0
        for name, image in images:
            if hasattr(image, 'save'):
                safe = ''.join(c if c.isalnum() or c in '._-' else '_' for c in name) or 'texture'
                image.save(os.path.join(target, safe + '.png'))
                written += 1
        self.statusBar().showMessage(f'PNG: {written} written, {len(images) - written} without a preview')

    def export_obj(self):
        item = self.selected_item()
        if not item or not item.entry or item.entry.resource_version not in MESH_VERSIONS:
            self.statusBar().showMessage('select a model, bounds or navmesh resource (2, 3, 4, 6, 79)')
            return
        target = self.ask_directory('Write OBJ files to')
        if target:
            self.run_export('OBJ', rpf9_fs.cmd_obj, item.path, target, self.mesh.lod.value())

    def export_animations(self):
        item = self.selected_item()
        if not item or not item.entry or item.entry.resource_version not in rpf9_fs.ANIMATION_VERSIONS:
            self.statusBar().showMessage('select an animation dictionary (67 or 78)')
            return
        target = self.ask_directory('Write animation JSON to')
        if target:
            self.run_export('animations', rpf9_fs.cmd_anim, item.path, target)

    def export_decoded(self):
        if self.current is None or self.current[1].decoded is None:
            self.statusBar().showMessage('nothing decoded for this selection')
            return
        path, _ = QFileDialog.getSaveFileName(self, 'Save decoded view', self.current[0].label + '.json')
        if path:
            with open(path, 'w') as out:
                json.dump(self.current[1].decoded, out, indent=1)
            self.statusBar().showMessage(f'saved {path}')

    def current_bink(self):
        if self.current is None or preview.bink2_header(self.current[1].data) is None:
            self.statusBar().showMessage('select a Bink 2 video (KB2)')
            return None
        return self.current

    def export_bink(self):
        current = self.current_bink()
        if current is None:
            return
        item, result = current
        stem = item.label[:-4] if item.label.lower().endswith('.bk2') else item.label
        path, _ = QFileDialog.getSaveFileName(self, 'Save Bink 2 video', stem + '.bk2')
        if path:
            with open(path, 'wb') as out:
                out.write(result.data)
            self.statusBar().showMessage(f'saved {path}')

    def open_bink(self):
        """Writes the video to a temporary .bk2 and opens it with the desktop's handler (a Bink 2 player)."""
        current = self.current_bink()
        if current is None:
            return
        item, result = current
        handle, path = tempfile.mkstemp(suffix='.bk2', prefix='rpf9_')
        with os.fdopen(handle, 'wb') as out:
            out.write(result.data)
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(path)):
            self.statusBar().showMessage(f'no application opens .bk2; the video is at {path}')

    def export_script(self):
        kind = 'disassemble' if self.script.tabs.currentIndex() == 0 else 'decompile'
        text = self.script.texts[kind].toPlainText()
        if not text:
            self.statusBar().showMessage('run the disassembler or decompiler first')
            return
        path, _ = QFileDialog.getSaveFileName(self, 'Save script text')
        if path:
            with open(path, 'w') as out:
                out.write(text)
            self.statusBar().showMessage(f'saved {path}')


def main():
    use_core_profile()
    app = QApplication(sys.argv)
    try:
        window = Explorer()
    except rpf9_build.MissingSetting as error:
        sys.exit(f'rpf9_explorer: {error}')
    window.show()
    if len(sys.argv) > 1:
        window.navigate(sys.argv[1])
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
