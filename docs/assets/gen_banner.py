"""Generate the README banner in light and dark variants.

GitHub renders SVG from the repo but will not load web fonts, so every text
node uses a generic family stack. Text is kept short and large so that font
substitution on the reader's machine cannot break the layout.
"""
import pathlib

W, H = 1280, 340

THEMES = {
    "light": {
        "bg": "#EAE6DC", "grid": "#DFDACE", "ink": "#1F1C17", "muted": "#7D756A",
        "rule": "#D4CDBE", "iron": "#35302A", "iron2": "#4A443B", "iron3": "#39342C",
        "iron_line": "#211D18", "slot_text": "#D8D0BD", "accent": "#0F4C4A", "chip": "#FBFAF7",
    },
    "dark": {
        "bg": "#17150F", "grid": "#211E16", "ink": "#F2EEE3", "muted": "#938B7D",
        "rule": "#2F2A21", "iron": "#0E0C08", "iron2": "#2A251E", "iron3": "#1A1712",
        "iron_line": "#000000", "slot_text": "#B8AF9C", "accent": "#6FBFB8", "chip": "#221E17",
    },
}

MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
SANS = "-apple-system, BlinkMacSystemFont, Segoe UI, Roboto, Helvetica, Arial, sans-serif"

SEV = [("#B23A2E", "3", "critical"), ("#CC6A1F", "8", "high"),
       ("#B8912A", "9", "medium"), ("#4A7FA6", "3", "low")]

# label, number of drive bays (0 = a switch), severity dot colour
UNITS = [("DB NODE 01", 2, "#CC6A1F"), ("DB NODE 02", 2, "#CC6A1F"),
         ("RoCE SWITCH", 0, "#B8912A"), ("CELL 01", 5, "#B23A2E"),
         ("CELL 02", 5, "#B23A2E"), ("CELL 03", 5, "#B23A2E")]


def banner(t):
    p = []
    a = p.append
    a(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
      f'viewBox="0 0 {W} {H}" role="img" aria-label="ExaGuard — Oracle Exadata security assessment">')
    a('<defs>')
    a(f'<pattern id="g" width="26" height="26" patternUnits="userSpaceOnUse">'
      f'<path d="M26 0H0V26" fill="none" stroke="{t["grid"]}" stroke-width="1"/></pattern>')
    a('</defs>')
    a(f'<rect width="{W}" height="{H}" fill="{t["bg"]}"/>')
    a(f'<rect width="{W}" height="{H}" fill="url(#g)"/>')

    # ---- wordmark ----
    a('<g transform="translate(72,74)">')
    a(f'<rect x="0" y="0" width="38" height="38" rx="8" fill="none" stroke="{t["ink"]}" stroke-width="3"/>')
    a(f'<rect x="8" y="7.5" width="22" height="5.6" rx="2.2" fill="{t["ink"]}"/>')
    a(f'<rect x="8" y="16.2" width="22" height="5.6" rx="2.2" fill="{t["accent"]}"/>')
    a(f'<rect x="8" y="24.9" width="22" height="5.6" rx="2.2" fill="{t["ink"]}"/>')
    a('</g>')
    a(f'<text x="126" y="106" font-family="{MONO}" font-size="40" font-weight="700" '
      f'letter-spacing="-1.6" fill="{t["ink"]}">exaguard</text>')

    # ---- headline ----
    a(f'<text x="72" y="168" font-family="{MONO}" font-size="27" font-weight="600" '
      f'letter-spacing="-1" fill="{t["ink"]}">Exadata is not a Linux box</text>')
    a(f'<text x="72" y="201" font-family="{MONO}" font-size="27" font-weight="600" '
      f'letter-spacing="-1" fill="{t["ink"]}">with a database on it.</text>')
    a(f'<text x="72" y="236" font-family="{SANS}" font-size="15.5" fill="{t["muted"]}">'
      f'26 controls for the storage cells, the fabric and the service processors</text>')
    a(f'<text x="72" y="257" font-family="{SANS}" font-size="15.5" fill="{t["muted"]}">'
      f'a generic CIS scan never reaches &#8212; with a free local LLM advisor.</text>')

    # ---- severity strip ----
    x = 72
    a(f'<line x1="72" y1="281" x2="640" y2="281" stroke="{t["rule"]}" stroke-width="1"/>')
    for colour, num, label in SEV:
        a(f'<circle cx="{x+5}" cy="303" r="5" fill="{colour}"/>')
        a(f'<text x="{x+18}" y="308" font-family="{MONO}" font-size="14" font-weight="600" '
          f'fill="{t["ink"]}">{num}</text>')
        a(f'<text x="{x+34}" y="308" font-family="{MONO}" font-size="13" fill="{t["muted"]}">{label}</text>')
        x += 50 + len(label) * 8
    a(f'<text x="{x+14}" y="308" font-family="{MONO}" font-size="13" fill="{t["muted"]}">'
      f'on the sample rack</text>')

    # ---- rack ----
    rx, ry, rw = 952, 34, 268
    uh, gap = 32, 6
    rh = len(UNITS) * (uh + gap) + 26
    a(f'<g transform="translate({rx},{ry})">')
    a(f'<rect x="0" y="0" width="{rw}" height="{rh}" rx="12" fill="{t["iron"]}" '
      f'stroke="{t["iron_line"]}" stroke-width="2"/>')
    a(f'<rect x="8" y="9" width="{rw-16}" height="{rh-18}" rx="7" fill="{t["iron3"]}"/>')
    y = 18
    for label, bays, dot in UNITS:
        a(f'<rect x="16" y="{y}" width="{rw-32}" height="{uh}" rx="5" fill="{t["iron2"]}" '
          f'stroke="{t["iron_line"]}" stroke-width="1"/>')
        if bays:
            a(f'<text x="27" y="{y+14}" font-family="{MONO}" font-size="9.5" '
              f'fill="{t["slot_text"]}">{label}</text>')
            bw = (rw - 54 - (bays - 1) * 4) / bays
            for i in range(bays):
                a(f'<rect x="{27+i*(bw+4):.1f}" y="{y+19}" width="{bw:.1f}" height="{uh-26}" '
                  f'rx="2" fill="{t["iron3"]}"/>')
        else:
            a(f'<text x="27" y="{y+uh/2+3.4:.0f}" font-family="{MONO}" font-size="9.5" '
              f'fill="{t["slot_text"]}">{label}</text>')
            for i in range(8):
                a(f'<rect x="{132+i*12}" y="{y+uh/2-3.5:.0f}" width="8" height="7" rx="1.5" '
                  f'fill="{t["iron3"]}"/>')
        a(f'<circle cx="{rw-27}" cy="{y+10}" r="4" fill="{dot}"/>')
        y += uh + gap
    a('</g>')
    a(f'<text x="{rx+rw/2}" y="{ry+rh+22}" text-anchor="middle" font-family="{MONO}" '
      f'font-size="11" letter-spacing="1.4" fill="{t["muted"]}">EXADATA X8M-2</text>')
    a('</svg>')
    return "\n".join(p)


HERE = pathlib.Path(__file__).resolve().parent

for name, theme in THEMES.items():
    path = HERE / f"banner-{name}.svg"
    path.write_text(banner(theme), encoding="utf-8")
    print(name, "->", path.relative_to(HERE.parents[1]))
