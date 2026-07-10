
from PyQt6.QtGui import QIcon, QPixmap, QPainter, QColor, QPainterPath, QPen
from PyQt6.QtCore import Qt, QRectF


def create_app_icon(size: int = 64) -> QIcon:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    s = size / 64.0
    cx, cy = size / 2, size / 2

    shield = QPainterPath()
    shield.moveTo(cx,          cy - 30*s)
    shield.lineTo(cx + 22*s,   cy - 20*s)
    shield.lineTo(cx + 22*s,   cy +  5*s)
    shield.quadTo(cx + 22*s,   cy + 22*s, cx,        cy + 30*s)
    shield.quadTo(cx - 22*s,   cy + 22*s, cx - 22*s, cy +  5*s)
    shield.lineTo(cx - 22*s,   cy - 20*s)
    shield.closeSubpath()

    painter.setBrush(QColor("#3A7BD5"))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawPath(shield)

    pen = QPen(QColor("white"))
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setWidthF(3 * s)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)

    painter.drawArc(QRectF(cx - 7*s, cy - 10*s, 14*s, 14*s), 30*16, 120*16)
    painter.drawArc(QRectF(cx - 13*s, cy - 17*s, 26*s, 26*s), 30*16, 120*16)

    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("white"))
    painter.drawRoundedRect(QRectF(cx - 7*s, cy + 8*s, 14*s, 11*s), 2*s, 2*s)

    pen2 = QPen(QColor("white"))
    pen2.setWidthF(2.5 * s)
    pen2.setCapStyle(Qt.PenCapStyle.RoundCap)
    painter.setPen(pen2)
    painter.setBrush(Qt.BrushStyle.NoBrush)

    arch = QPainterPath()
    arch.moveTo(cx - 4*s, cy + 8*s)
    arch.lineTo(cx - 4*s, cy + 4*s)
    arch.quadTo(cx, cy, cx + 4*s, cy + 4*s)
    arch.lineTo(cx + 4*s, cy + 8*s)
    painter.drawPath(arch)

    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#3A7BD5"))
    painter.drawEllipse(QRectF(cx - 2*s, cy + 12*s, 4*s, 4*s))
    painter.drawRoundedRect(QRectF(cx - 1.5*s, cy + 15*s, 3*s, 3*s), 1*s, 1*s)

    painter.end()
    return QIcon(pixmap)