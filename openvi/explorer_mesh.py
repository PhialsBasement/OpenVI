"""OpenGL view of explorer_preview.meshes output: orbit (left drag), pan (right drag), zoom (wheel).

Z is up, as in the game. Faces are shaded from screen-space derivatives, so no normals are needed;
meshes without triangles are drawn as points.
"""
import ctypes
import math

import numpy as np
from OpenGL import GL
from PySide6.QtCore import Qt
from PySide6.QtGui import QSurfaceFormat
from PySide6.QtOpenGLWidgets import QOpenGLWidget

VERTEX_SHADER = """#version 330 core
layout(location = 0) in vec3 position;
uniform mat4 mvp;
out vec3 world;
void main() { world = position; gl_Position = mvp * vec4(position, 1.0); gl_PointSize = 2.0; }
"""
FRAGMENT_SHADER = """#version 330 core
in vec3 world;
uniform vec3 colour;
uniform int points;
out vec4 frag;
void main() {
    if (points == 1) { frag = vec4(colour, 1.0); return; }
    vec3 n = normalize(cross(dFdx(world), dFdy(world)));
    float light = 0.35 + 0.65 * abs(dot(n, normalize(vec3(0.4, 0.3, 0.85))));
    frag = vec4(colour * light, 1.0);
}
"""
PALETTE = [(0.85, 0.85, 0.80), (0.55, 0.75, 0.95), (0.95, 0.65, 0.45), (0.60, 0.90, 0.60),
           (0.90, 0.80, 0.40), (0.80, 0.60, 0.90), (0.50, 0.85, 0.85), (0.95, 0.55, 0.65)]
COLLISION_COLOUR = (0.95, 0.35, 0.25)
BACKGROUND = (0.13, 0.14, 0.16)
FIELD_OF_VIEW_DEG = 45.0
ORBIT_DEG_PER_PIXEL = 0.4
ZOOM_STEP = 1.15
MIN_PITCH_DEG, MAX_PITCH_DEG = -89.0, 89.0


def use_core_profile():
    """Call before the QApplication exists: request an OpenGL 3.3 core context."""
    fmt = QSurfaceFormat()
    fmt.setVersion(3, 3)
    fmt.setProfile(QSurfaceFormat.CoreProfile)
    fmt.setDepthBufferSize(24)
    fmt.setSamples(4)
    QSurfaceFormat.setDefaultFormat(fmt)


def perspective(fov_deg, aspect, near, far):
    f = 1.0 / math.tan(math.radians(fov_deg) / 2)
    return np.array([[f / aspect, 0, 0, 0], [0, f, 0, 0],
                     [0, 0, (far + near) / (near - far), 2 * far * near / (near - far)], [0, 0, -1, 0]], np.float32)


def look_at(eye, target, up):
    forward = target - eye
    forward /= np.linalg.norm(forward)
    side = np.cross(forward, up)
    side /= np.linalg.norm(side)
    upward = np.cross(side, forward)
    view = np.eye(4, dtype=np.float32)
    view[0, :3], view[1, :3], view[2, :3] = side, upward, -forward
    view[:3, 3] = -view[:3, :3] @ eye
    return view


class MeshView(QOpenGLWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.meshes, self.buffers, self.pending = [], [], None
        self.visible = []
        self.program = None
        self.target, self.distance = np.zeros(3, np.float32), 10.0
        self.yaw, self.pitch = 45.0, 25.0
        self.last = None

    # --- data --------------------------------------------------------------------------------------
    def set_meshes(self, meshes):
        """meshes: [(name, positions (n, 3), triangles (t, 3))]."""
        self.meshes = [(n, np.asarray(p, np.float32).reshape(-1, 3), np.asarray(t, np.uint32).reshape(-1, 3))
                       for n, p, t in meshes]
        self.visible = [True] * len(self.meshes)
        self.pending = True
        self.fit()
        self.update()

    def set_visible(self, index, shown):
        self.visible[index] = shown
        self.update()

    def fit(self):
        points = [p[np.isfinite(p).all(axis=1)] for _, p, _ in self.meshes if len(p)]
        points = [p for p in points if len(p)]
        if not points:
            self.target, self.distance = np.zeros(3, np.float32), 10.0
            return
        allp = np.concatenate(points)
        low, high = allp.min(axis=0), allp.max(axis=0)
        self.target = ((low + high) / 2).astype(np.float32)
        radius = float(np.linalg.norm(high - low)) / 2 or 1.0
        self.distance = radius / math.sin(math.radians(FIELD_OF_VIEW_DEG / 2)) * 1.1

    # --- GL ----------------------------------------------------------------------------------------
    def initializeGL(self):
        self.program = GL.glCreateProgram()
        for kind, source in ((GL.GL_VERTEX_SHADER, VERTEX_SHADER), (GL.GL_FRAGMENT_SHADER, FRAGMENT_SHADER)):
            shader = GL.glCreateShader(kind)
            GL.glShaderSource(shader, source)
            GL.glCompileShader(shader)
            if not GL.glGetShaderiv(shader, GL.GL_COMPILE_STATUS):
                raise RuntimeError(GL.glGetShaderInfoLog(shader).decode())
            GL.glAttachShader(self.program, shader)
        GL.glLinkProgram(self.program)
        GL.glEnable(GL.GL_DEPTH_TEST)
        GL.glEnable(GL.GL_PROGRAM_POINT_SIZE)

    def upload(self):
        for vao, vbo, ebo, _, _ in self.buffers:
            GL.glDeleteVertexArrays(1, [vao])
            GL.glDeleteBuffers(2, [vbo, ebo])
        self.buffers = []
        for _, positions, triangles in self.meshes:
            vao = GL.glGenVertexArrays(1)
            GL.glBindVertexArray(vao)
            vbo, ebo = GL.glGenBuffers(2)
            GL.glBindBuffer(GL.GL_ARRAY_BUFFER, vbo)
            GL.glBufferData(GL.GL_ARRAY_BUFFER, positions.nbytes, positions, GL.GL_STATIC_DRAW)
            GL.glEnableVertexAttribArray(0)
            GL.glVertexAttribPointer(0, 3, GL.GL_FLOAT, GL.GL_FALSE, 12, ctypes.c_void_p(0))
            GL.glBindBuffer(GL.GL_ELEMENT_ARRAY_BUFFER, ebo)
            if len(triangles):
                GL.glBufferData(GL.GL_ELEMENT_ARRAY_BUFFER, triangles.nbytes, triangles, GL.GL_STATIC_DRAW)
            self.buffers.append((vao, vbo, ebo, len(triangles) * 3, len(positions)))
        GL.glBindVertexArray(0)
        self.pending = False

    def camera(self):
        yaw, pitch = math.radians(self.yaw), math.radians(self.pitch)
        offset = np.array([math.cos(pitch) * math.cos(yaw), math.cos(pitch) * math.sin(yaw), math.sin(pitch)],
                          np.float32)
        eye = self.target + offset * self.distance
        aspect = max(self.width(), 1) / max(self.height(), 1)
        near = max(self.distance / 1000, 0.01)
        return perspective(FIELD_OF_VIEW_DEG, aspect, near, self.distance * 100) @ look_at(
            eye, self.target, np.array([0, 0, 1], np.float32))

    def paintGL(self):
        GL.glClearColor(*BACKGROUND, 1.0)
        GL.glClear(GL.GL_COLOR_BUFFER_BIT | GL.GL_DEPTH_BUFFER_BIT)
        if self.pending:
            self.upload()
        if not self.buffers:
            return
        GL.glUseProgram(self.program)
        GL.glUniformMatrix4fv(GL.glGetUniformLocation(self.program, 'mvp'), 1, GL.GL_TRUE, self.camera())
        colour_at = GL.glGetUniformLocation(self.program, 'colour')
        points_at = GL.glGetUniformLocation(self.program, 'points')
        for i, ((name, _, _), (vao, _, _, indices, vertices)) in enumerate(zip(self.meshes, self.buffers)):
            if not self.visible[i]:
                continue
            colour = COLLISION_COLOUR if name.startswith('collision') else PALETTE[i % len(PALETTE)]
            GL.glUniform3f(colour_at, *colour)
            GL.glBindVertexArray(vao)
            if indices:
                GL.glUniform1i(points_at, 0)
                GL.glDrawElements(GL.GL_TRIANGLES, indices, GL.GL_UNSIGNED_INT, ctypes.c_void_p(0))
            else:
                GL.glUniform1i(points_at, 1)
                GL.glDrawArrays(GL.GL_POINTS, 0, vertices)
        GL.glBindVertexArray(0)

    # --- input -------------------------------------------------------------------------------------
    def mousePressEvent(self, event):
        self.last = event.position()

    def mouseMoveEvent(self, event):
        if self.last is None:
            return
        delta = event.position() - self.last
        self.last = event.position()
        if event.buttons() & Qt.LeftButton:
            self.yaw -= delta.x() * ORBIT_DEG_PER_PIXEL
            self.pitch = min(MAX_PITCH_DEG, max(MIN_PITCH_DEG, self.pitch + delta.y() * ORBIT_DEG_PER_PIXEL))
        elif event.buttons() & (Qt.RightButton | Qt.MiddleButton):
            yaw = math.radians(self.yaw)
            right = np.array([-math.sin(yaw), math.cos(yaw), 0], np.float32)
            scale = self.distance / max(self.height(), 1)
            self.target += (-delta.x() * right + delta.y() * np.array([0, 0, 1], np.float32)) * scale
        self.update()

    def wheelEvent(self, event):
        self.distance *= ZOOM_STEP ** (-event.angleDelta().y() / 120)
        self.update()
