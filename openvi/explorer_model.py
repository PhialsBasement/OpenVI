"""Lazy Qt tree model over every RPF9 archive, its folders and nested archives (rpf9_fs.Browser).

Children load when a row is expanded; the content type of a member is read only when its row is shown.
The model belongs to the GUI thread; workers read through their own Browser (an entry's offsets are
absolute in its .rpf, so the same Entry reads correctly through any Archive of that file).
"""
import zlib

from PySide6.QtCore import QAbstractItemModel, QModelIndex, Qt

from rpf9_fs import Node

COLUMNS = ('Name', 'Type', 'Size', 'Version')
NAME, TYPE, SIZE, VERSION = range(len(COLUMNS))


class Item:
    """One row: the archive root, a folder (entry None) or a member (entry set)."""

    def __init__(self, parent, label, node=None, entry=None, archive_name=None):
        self.parent, self.label, self.node, self.entry = parent, label, node, entry
        self.archive_name = archive_name
        self.children = None          # None until loaded
        self.row = 0
        self.content_type = None
        self.expandable = None

    @property
    def archive_root(self):
        item = self
        while item.parent is not None and item.parent.parent is not None:
            item = item.parent
        return item.label

    @property
    def path(self):
        parts, item = [], self
        while item.parent is not None:
            parts.append(item.label)
            item = item.parent
        return '/'.join(reversed(parts))


class ArchiveModel(QAbstractItemModel):
    def __init__(self, browser, parent=None):
        super().__init__(parent)
        self.browser = browser
        self.root = Item(None, '')
        self.root.children = []
        for row, name in enumerate(sorted(browser.paths)):
            item = Item(self.root, name, archive_name=name)
            item.row, item.expandable, item.content_type = row, True, 'archive'
            self.root.children.append(item)

    # --- structure ---------------------------------------------------------------------------------
    def item(self, index):
        return index.internalPointer() if index.isValid() else self.root

    def index(self, row, column, parent=QModelIndex()):
        children = self.item(parent).children
        if children is None or not 0 <= row < len(children):
            return QModelIndex()
        return self.createIndex(row, column, children[row])

    def parent(self, index):
        if not index.isValid():
            return QModelIndex()
        parent = index.internalPointer().parent
        if parent is None or parent is self.root:
            return QModelIndex()
        return self.createIndex(parent.row, 0, parent)

    def rowCount(self, parent=QModelIndex()):
        if parent.column() > 0:
            return 0
        children = self.item(parent).children
        return len(children) if children is not None else 0

    def columnCount(self, parent=QModelIndex()):
        return len(COLUMNS)

    def hasChildren(self, parent=QModelIndex()):
        item = self.item(parent)
        if item.children is not None:
            return bool(item.children)
        return self.is_expandable(item)

    def canFetchMore(self, parent):
        item = self.item(parent)
        return item.children is None and self.is_expandable(item)

    def fetchMore(self, parent):
        item = self.item(parent)
        children = self.load_children(item)
        self.beginInsertRows(parent, 0, max(len(children) - 1, 0))
        item.children = children
        self.endInsertRows()

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return COLUMNS[section]
        return None

    # --- content -----------------------------------------------------------------------------------
    def node_of(self, item):
        """rpf9_fs.Node of an item (archive root, folder or member)."""
        if item.node is None and item.archive_name is not None:
            item.node = Node(self.browser.archive(item.archive_name), 0)
        return item.node

    def is_expandable(self, item):
        if item.expandable is None:
            if item.entry is None:
                item.expandable = True
            else:
                item.expandable = item.node.archive.is_archive(item.entry)
        return item.expandable

    def load_children(self, item):
        node = self.node_of(item)
        listed = self.browser.children(node)
        children = []
        for row, (label, entry) in enumerate(listed):
            child = Item(item, label, self.browser.child_node(node, label, entry), entry)
            child.row = row
            if entry is None:
                child.content_type, child.expandable = 'folder', True
            children.append(child)
        return children

    def type_of(self, item):
        if item.content_type is None:
            try:
                item.content_type = item.node.archive.content_type(item.entry)
            except (ValueError, OSError, zlib.error):
                item.content_type = 'unreadable'
        return item.content_type

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or role not in (Qt.DisplayRole, Qt.ToolTipRole):
            return None
        item = index.internalPointer()
        column = index.column()
        if role == Qt.ToolTipRole:
            return item.path
        if column == NAME:
            return item.label
        if column == TYPE:
            return self.type_of(item) if item.entry is not None else item.content_type
        if item.entry is None:
            return None
        if column == SIZE:
            return f'{item.entry.decoded:,}'
        if column == VERSION:
            return item.entry.resource_version
        return None

    def index_of_path(self, path, offset=None):
        """Index of a path like archive/folder/member, loading rows on the way; invalid when absent.
        offset picks among members of one folder that share a label (their file offsets differ)."""
        index, item = QModelIndex(), self.root
        parts = [p for p in path.strip('/').split('/') if p]
        for depth, part in enumerate(parts):
            if item.children is None:
                self.fetchMore(index)
            last = depth == len(parts) - 1
            match = next((c for c in item.children or [] if c.label == part and (
                not last or offset is None or (c.entry is not None and c.entry.offset == offset))), None)
            if match is None:
                return QModelIndex()
            item, index = match, self.createIndex(match.row, 0, match)
        return index
