"""Fig. 1 (system architecture) and Fig. 2 (write/read flowchart), version 2.

Black and white, no fills, standard shapes, large fonts.
At the printed width of 180 mm, 1 unit = 0.18 mm, so 19-unit text prints at ~9.7 pt.
Output: SVG, PDF and 600-dpi PNG for each figure.
"""
import math
import pathlib
import subprocess

OUT = pathlib.Path(__file__).parent
FONT = "Liberation Sans, Arial, Helvetica, sans-serif"
K = "#000"
F_MAIN, F_SMALL, F_TITLE = 19, 16.5, 21


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def text(x, y, lines, size=F_MAIN, weight="normal", anchor="middle", style="normal", lh=1.22):
    lines = [lines] if isinstance(lines, str) else lines
    y0 = y - (len(lines) - 1) * size * lh / 2 + size * 0.35
    s = (f'<text x="{x}" y="{y0:.1f}" font-family="{FONT}" font-size="{size}" font-weight="{weight}" '
         f'font-style="{style}" text-anchor="{anchor}" fill="{K}">')
    for i, ln in enumerate(lines):
        s += f'<tspan x="{x}" dy="{0 if i == 0 else size * lh:.1f}">{esc(ln)}</tspan>'
    return s + "</text>"


def rect(x, y, w, h, lines=None, rx=4, size=F_MAIN, weight="normal", sw=1.6, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    s = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="none" stroke="{K}" stroke-width="{sw}"{d}/>'
    if lines:
        s += text(x + w / 2, y + h / 2, lines, size, weight)
    return s


def oval(cx, cy, w, h, label, size=F_MAIN):
    return (f'<ellipse cx="{cx}" cy="{cy}" rx="{w / 2}" ry="{h / 2}" fill="none" stroke="{K}" stroke-width="1.6"/>'
            + text(cx, cy, label, size, "bold"))


def diamond(cx, cy, w, h, lines, size=F_SMALL):
    pts = f"{cx},{cy - h / 2} {cx + w / 2},{cy} {cx},{cy + h / 2} {cx - w / 2},{cy}"
    return f'<polygon points="{pts}" fill="none" stroke="{K}" stroke-width="1.6"/>' + text(cx, cy, lines, size)


def cylinder(x, y, w, h, lines, size=F_MAIN, ry=14):
    cx = x + w / 2
    s = (f'<ellipse cx="{cx}" cy="{y + ry}" rx="{w / 2}" ry="{ry}" fill="none" stroke="{K}" stroke-width="1.6"/>'
         f'<path d="M{x},{y + ry} L{x},{y + h - ry} A{w / 2},{ry} 0 0 0 {x + w},{y + h - ry} L{x + w},{y + ry}" '
         f'fill="none" stroke="{K}" stroke-width="1.6"/>')
    return s + text(cx, y + h / 2 + ry / 2, lines, size)


def actor(cx, top, label, size=F_MAIN):
    """Simple person icon (outline only)."""
    s = (f'<circle cx="{cx}" cy="{top + 12}" r="12" fill="none" stroke="{K}" stroke-width="1.6"/>'
         f'<line x1="{cx}" y1="{top + 24}" x2="{cx}" y2="{top + 58}" stroke="{K}" stroke-width="1.6"/>'
         f'<line x1="{cx - 20}" y1="{top + 36}" x2="{cx + 20}" y2="{top + 36}" stroke="{K}" stroke-width="1.6"/>'
         f'<line x1="{cx}" y1="{top + 58}" x2="{cx - 16}" y2="{top + 84}" stroke="{K}" stroke-width="1.6"/>'
         f'<line x1="{cx}" y1="{top + 58}" x2="{cx + 16}" y2="{top + 84}" stroke="{K}" stroke-width="1.6"/>')
    return s + text(cx, top + 104, label, size, "bold")


def node(cx, cy, r, lines, size=F_SMALL):
    return (f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{K}" stroke-width="1.6"/>'
            + text(cx, cy, lines, size))


def line(points, arrow=True, both=False, sw=1.6, dash=None):
    pts = " ".join(f"{x},{y}" for x, y in points)
    m = ' marker-end="url(#ah)"' if arrow else ""
    m += ' marker-start="url(#ah)"' if both else ""
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return f'<polyline points="{pts}" fill="none" stroke="{K}" stroke-width="{sw}"{m}{d}/>'


def step(cx, cy, n, size=17):
    """Circled step number (outline only)."""
    return (f'<circle cx="{cx}" cy="{cy}" r="13" fill="#ffffff" stroke="{K}" stroke-width="1.6"/>'
            + text(cx, cy, str(n), size, "bold"))


def svg(w, h, body):
    defs = ('<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
            'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#000"/></marker></defs>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">'
            f'<rect width="{w}" height="{h}" fill="#ffffff"/>{defs}{body}</svg>')


# ---------------------------------------------------------------- Fig. 1
def fig1():
    W, H = 1000, 640
    b = []
    # people
    b.append(actor(70, 70, "Data owner"))
    b.append(actor(70, 400, "Reader"))
    # client library
    b.append(rect(170, 40, 300, 560, rx=10, dash="7 5"))
    b.append(text(320, 66, "Client library", F_TITLE, "bold"))
    mods = [("Encrypt", "AES-256-GCM, fresh key"),
            ("Build manifest", "file ID, version, owner, nonce, hash"),
            ("Sign", "Ed25519"),
            ("Batch", "Merkle tree of b manifests"),
            ("Verify on read", "hash, signature, version, tag")]
    for i, (t, d) in enumerate(mods):
        y = 92 + i * 100
        b.append(rect(195, y, 250, 80))
        b.append(text(320, y + 27, t, F_MAIN, "bold"))
        b.append(text(320, y + 55, d, F_SMALL - 1.5))
    for i in range(4):
        y = 172 + i * 100
        b.append(line([(320, y), (320, y + 20)]))
    # owner/reader to client
    b.append(line([(100, 150), (190, 150)]))
    b.append(line([(195, 532), (100, 480)]))
    # cloud storage
    b.append(cylinder(600, 40, 340, 190, ["Cloud storage", "(untrusted provider)"], F_MAIN))
    b.append(text(770, 192, "ciphertext + manifest + proof", F_SMALL - 1.5, style="italic"))
    # fabric network
    b.append(rect(560, 300, 420, 300, rx=10, dash="7 5"))
    b.append(text(770, 326, "Hyperledger Fabric network", F_TITLE, "bold"))
    b.append(node(640, 400, 46, ["Peer", "Org1"]))
    b.append(node(900, 400, 46, ["Peer", "Org2"]))
    b.append(node(770, 400, 46, ["Raft", "orderers"]))
    b.append(line([(686, 400), (724, 400)], both=True))
    b.append(line([(816, 400), (854, 400)], both=True))
    b.append(rect(590, 470, 360, 50, ["ManifestCC smart contract"], size=F_MAIN, weight="bold"))
    b.append(text(770, 552, "checks owner, version and nonce;", F_SMALL - 1.5))
    b.append(text(770, 576, "stores digests and access log", F_SMALL - 1.5))
    # numbered flows
    b.append(line([(445, 132), (600, 132)]))
    b.append(step(522, 112, 1))
    b.append(text(522, 156, "upload", F_SMALL - 1.5, style="italic"))
    b.append(line([(445, 432), (560, 432)]))
    b.append(step(502, 412, 2))
    b.append(text(502, 456, "anchor", F_SMALL - 1.5, style="italic"))
    b.append(line([(600, 190), (470, 300)][::-1] if False else [(640, 230), (640, 262), (470, 262)]))
    b.append(step(555, 262, 3))
    b.append(text(555, 290, "download", F_SMALL - 1.5, style="italic"))
    b.append(line([(560, 520), (445, 520)], both=True))
    b.append(step(502, 545, 4))
    b.append(text(502, 578, "verify, log", F_SMALL - 1.5, style="italic"))
    return svg(W, H, "".join(b))


# ---------------------------------------------------------------- Fig. 2
def fig2():
    W, H = 1000, 1060
    b = []
    # ---- (a) write path, centre x = 240
    cx = 235
    b.append(text(cx, 22, "(a) Write", F_TITLE, "bold"))
    y = 70
    b.append(oval(cx, y, 140, 46, "Start"))
    boxes = [["Encrypt file with a", "new AES-256-GCM key"],
             ["Build manifest: file ID,", "version, owner, nonce, hash"],
             ["Sign manifest", "with Ed25519"],
             ["Store ciphertext and", "manifest in the cloud"],
             ["Add manifest to batch;", "send Merkle root to Fabric"]]
    prev = y + 23
    for i, bl in enumerate(boxes):
        top = 125 + i * 105
        b.append(line([(cx, prev), (cx, top)]))
        b.append(rect(cx - 160, top, 320, 72, bl, size=F_SMALL))
        prev = top + 72
    dy = 125 + 5 * 105 + 60
    b.append(line([(cx, prev), (cx, dy - 62)]))
    b.append(diamond(cx, dy, 280, 124, ["Smart contract:", "owner, version,", "nonce OK?"]))
    b.append(line([(cx + 140, dy), (412, dy), (412, dy + 120)]))
    b.append(text(392, dy - 12, "No", F_SMALL, style="italic"))
    b.append(rect(352, dy + 120, 120, 60, ["Rejected"], size=F_SMALL, weight="bold"))
    b.append(line([(cx, dy + 62), (cx, dy + 120)]))
    b.append(text(cx + 22, dy + 92, "Yes", F_SMALL, style="italic"))
    b.append(rect(cx - 110, dy + 120, 220, 60, ["Record new version"], size=F_SMALL))
    b.append(line([(cx, dy + 180), (cx, dy + 215)]))
    b.append(oval(cx, dy + 238, 140, 46, "End"))

    # ---- (b) read path, centre x = 720
    cx = 700
    b.append(text(cx + 60, 22, "(b) Read", F_TITLE, "bold"))
    b.append(oval(cx, 70, 140, 46, "Start"))
    b.append(line([(cx, 93), (cx, 125)]))
    b.append(rect(cx - 150, 125, 300, 72, ["Download ciphertext,", "manifest and proof"], size=F_SMALL))
    checks = [["Hash of", "ciphertext", "matches?"], ["Signature", "and file ID", "valid?"],
              ["Latest", "version on", "ledger?"], ["GCM tag", "valid?"]]
    prev = 197
    bus = 895
    for i, c in enumerate(checks):
        cy = 290 + i * 160
        b.append(line([(cx, prev), (cx, cy - 62)]))
        b.append(diamond(cx, cy, 230, 124, c))
        b.append(line([(cx + 115, cy), (bus, cy)], arrow=False))
        b.append(text(cx + 140, cy - 12, "No", F_SMALL, style="italic"))
        b.append(text(cx + 20, cy + 82, "Yes", F_SMALL, style="italic"))
        prev = cy + 62
    # reject column
    b.append(line([(bus, 290), (bus, 900)]))
    b.append(rect(bus - 70, 900, 140, 82, ["Reject;", "log reason"], size=F_SMALL, weight="bold"))
    end_y = 290 + 3 * 160 + 62
    b.append(line([(cx, end_y), (cx, 900)]))
    b.append(rect(cx - 100, 900, 200, 82, ["Return file;", "log access"], size=F_SMALL, weight="bold"))
    b.append(line([(cx, 982), (cx, 1000)]))
    b.append(oval(cx, 1025, 140, 46, "End"))
    b.append(line([(bus, 982), (bus, 1025), (cx + 70, 1025)]))
    # divider
    b.append(f'<line x1="485" y1="40" x2="485" y2="1040" stroke="{K}" stroke-width="1" stroke-dasharray="4 5"/>')
    return svg(W, H, "".join(b))


def render(name, content):
    p = OUT / f"{name}.svg"
    p.write_text(content, encoding="utf-8")
    subprocess.run(["rsvg-convert", "-f", "pdf", "-o", str(OUT / f"{name}.pdf"), str(p)], check=True)
    subprocess.run(["rsvg-convert", "-w", "4252", "-b", "white", "-o", str(OUT / f"{name}.png"), str(p)], check=True)


if __name__ == "__main__":
    render("Fig1_architecture", fig1())
    render("Fig2_workflow", fig2())
    print("done")
