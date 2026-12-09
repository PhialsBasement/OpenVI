"""Panes of the RPF9 explorer's preview area."""
import json

from PIL import Image
from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QFont, QImage, QPixmap
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPlainTextEdit, QPushButton,
                               QScrollArea, QSpinBox, QSplitter, QTabWidget, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from explorer_mesh import MeshView

THUMBNAIL_PX = 128
TREE_CHUNK = 500          # children added per expansion step of the decoded tree


def monospace_text():
    edit = QPlainTextEdit()
    edit.setReadOnly(True)
    edit.setLineWrapMode(QPlainTextEdit.NoWrap)
    font = QFont('monospace')
    font.setStyleHint(QFont.Monospace)
    edit.setFont(font)
    return edit


def qimage(image):
    """QImage copy of a PIL image."""
    rgba = image.convert('RGBA')
    return QImage(rgba.tobytes(), rgba.width, rgba.height, rgba.width * 4, QImage.Format_RGBA8888).copy()


class PayloadItem(QTreeWidgetItem):
    """Tree row holding its unexpanded Python value (setData would convert it and overflow on u64s)."""

    def __init__(self, parent, texts, payload=None):
        super().__init__(parent, texts)
        self.payload = payload


class JsonTree(QTreeWidget):
    """Decoded structure as a tree; children are created when a node is first expanded."""

    def __init__(self):
        super().__init__()
        self.setHeaderLabels(['Key', 'Value'])
        self.setColumnWidth(0, 320)
        self.setUniformRowHeights(True)
        self.itemExpanded.connect(self.expand)

    def show_object(self, value):
        self.clear()
        if value is None:
            return
        self.add_children(self.invisibleRootItem(), value)
        if self.topLevelItemCount() == 1:
            self.topLevelItem(0).setExpanded(True)

    @staticmethod
    def summary(value):
        if isinstance(value, dict):
            return f'{{{len(value)}}}'
        if isinstance(value, list):
            return f'[{len(value)}]'
        return json.dumps(value) if not isinstance(value, str) else value

    def add_children(self, parent, value, start=0):
        pairs = list(value.items()) if isinstance(value, dict) else list(enumerate(value))
        for key, child in pairs[start:start + TREE_CHUNK]:
            nested = isinstance(child, (dict, list)) and child
            item = PayloadItem(parent, [str(key), self.summary(child)], child if nested else None)
            if nested:
                item.setChildIndicatorPolicy(QTreeWidgetItem.ShowIndicator)
        if len(pairs) > start + TREE_CHUNK:
            more = PayloadItem(parent, [f'... {len(pairs) - start - TREE_CHUNK:,} more', 'expand to load'],
                               ('more', value, start + TREE_CHUNK))
            more.setChildIndicatorPolicy(QTreeWidgetItem.ShowIndicator)

    def expand(self, item):
        payload = getattr(item, 'payload', None)
        if payload is None or item.childCount():
            return
        if isinstance(payload, tuple) and payload and payload[0] == 'more':
            parent = item.parent() or self.invisibleRootItem()
            parent.removeChild(item)
            self.add_children(parent, payload[1], payload[2])
            return
        self.add_children(item, payload)


class TextureGallery(QSplitter):
    """Thumbnails of a texture dictionary (or one image) and the selected texture at full size."""

    def __init__(self):
        super().__init__(Qt.Vertical)
        self.list = QListWidget()
        self.list.setViewMode(QListWidget.IconMode)
        self.list.setIconSize(QSize(THUMBNAIL_PX, THUMBNAIL_PX))
        self.list.setResizeMode(QListWidget.Adjust)
        self.list.setWordWrap(True)
        self.list.currentRowChanged.connect(self.select)
        self.label = QLabel()
        self.label.setAlignment(Qt.AlignCenter)
        self.caption = QLabel()
        scroll = QScrollArea()
        scroll.setWidget(self.label)
        scroll.setWidgetResizable(True)
        bottom = QWidget()
        layout = QVBoxLayout(bottom)
        layout.addWidget(self.caption)
        layout.addWidget(scroll)
        self.addWidget(self.list)
        self.addWidget(bottom)
        self.entries = []

    def show_textures(self, entries):
        """entries: [(name, description, PIL image or error text)]."""
        self.list.clear()
        self.entries = entries
        for name, description, image in entries:
            item = QListWidgetItem(name)
            item.setToolTip(description)
            if isinstance(image, Image.Image):
                thumb = image.copy()
                thumb.thumbnail((THUMBNAIL_PX, THUMBNAIL_PX))
                item.setIcon(QPixmap.fromImage(qimage(thumb)))
            self.list.addItem(item)
        if entries:
            self.list.setCurrentRow(0)
        else:
            self.label.clear()
            self.caption.clear()

    def select(self, row):
        if not 0 <= row < len(self.entries):
            return
        name, description, image = self.entries[row]
        self.caption.setText(f'{name}   {description}')
        if isinstance(image, Image.Image):
            self.label.setPixmap(QPixmap.fromImage(qimage(image)))
        else:
            self.label.setText(f'no preview: {image}')


class MeshPane(QWidget):
    """3D view with a LOD selector and a list of the meshes shown."""
    lod_changed = Signal(int)

    def __init__(self):
        super().__init__()
        self.view = MeshView()
        self.lod = QSpinBox()
        self.lod.setPrefix('LOD ')
        self.lod.valueChanged.connect(self.lod_changed.emit)
        self.list = QListWidget()
        self.list.itemChanged.connect(self.toggled)
        self.info = QLabel()
        side = QWidget()
        side_layout = QVBoxLayout(side)
        side_layout.addWidget(self.lod)
        side_layout.addWidget(self.info)
        side_layout.addWidget(self.list)
        layout = QHBoxLayout(self)
        splitter = QSplitter()
        splitter.addWidget(self.view)
        splitter.addWidget(side)
        splitter.setStretchFactor(0, 4)
        layout.addWidget(splitter)

    def show_meshes(self, meshes, lods, lod=0):
        self.lod.blockSignals(True)
        self.lod.setRange(0, max(lods - 1, 0))
        self.lod.setValue(lod)
        self.lod.blockSignals(False)
        self.list.blockSignals(True)
        self.list.clear()
        vertices = triangles = 0
        for name, positions, tris in meshes:
            item = QListWidgetItem(f'{name}  ({len(positions):,} v, {len(tris):,} t)')
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            item.setCheckState(Qt.Checked)
            self.list.addItem(item)
            vertices += len(positions)
            triangles += len(tris)
        self.list.blockSignals(False)
        self.info.setText(f'{len(meshes)} meshes, {vertices:,} vertices, {triangles:,} triangles\n'
                          'left drag orbit, right drag pan, wheel zoom')
        self.view.set_meshes(meshes)

    def toggled(self, item):
        self.view.set_visible(self.list.row(item), item.checkState() == Qt.Checked)


class ScriptPane(QWidget):
    """Disassembly and decompiled source of a script program, produced on request."""
    requested = Signal(str)          # 'disassemble' or 'decompile'

    def __init__(self):
        super().__init__()
        self.tabs = QTabWidget()
        self.texts = {}
        for kind, title in (('disassemble', 'Disassembly'), ('decompile', 'Decompiled')):
            page = QWidget()
            layout = QVBoxLayout(page)
            button = QPushButton(f'{title} (scrasm_dis)' if kind == 'disassemble' else f'{title} (scrdec)')
            button.clicked.connect(lambda _=False, k=kind: self.requested.emit(k))
            text = monospace_text()
            layout.addWidget(button)
            layout.addWidget(text)
            self.tabs.addTab(page, title)
            self.texts[kind] = text
        QVBoxLayout(self).addWidget(self.tabs)

    def clear(self):
        for text in self.texts.values():
            text.setPlainText('')

    def show_text(self, kind, text):
        self.texts[kind].setPlainText(text)
