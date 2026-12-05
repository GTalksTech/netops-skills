"""Generate docs/assets/install-demo.svg: an animated terminal for the README.

Pure SVG + CSS keyframes (no JS), so GitHub renders it through <img>.
Edit SCRIPT below and re-run:  py docs/assets/make_install_demo.py
"""
from pathlib import Path
from xml.sax.saxutils import escape

W, PAD, LH, FS = 860, 28, 24, 15
CW = FS * 0.6          # monospace char width
TOP = 92               # first script baseline (welcome line sits above)
LOOP = 24.0            # seconds per loop
TYPE_CPS = 26          # typing speed, chars/second
END = 97               # % of the loop where everything clears

C = {"prompt": "#d97757", "cmd": "#e6edf3", "ok": "#3fb950", "dim": "#8b949e",
     "skill": "#79c0ff", "warn": "#d29922", "text": "#c9d1d9", "cc": "#d97757"}

# (kind, spans or text, pause_after_seconds)
#   type = typed at the prompt; tool = a "●" tool line; out = a "⎿" result line; more = continuation
SCRIPT = [
    ("type", "/plugin marketplace add GTalksTech/netops-skills", 0.4),
    ("out",  [("ok", "✓ "), ("text", "Added marketplace "), ("skill", "netops-skills")], 0.8),
    ("type", "/plugin install network-ops@netops-skills", 0.4),
    # Exact Claude Code text (v2.1.332, screenshot 2026-12-05)
    ("out",  [("ok", "✓ "), ("text", "Installed network-ops. Plugin is now active.")], 1.2),
    # Output below is from a real lab run: lab v2 reviews/2026-10-31-0917-health.md
    ("type", "is the network ok at hq?", 0.6),
    ("tool", [("text", "Skill("), ("skill", "network-health-check"), ("text", ")"),
              ("dim", "  read-only · site hq · 9 devices")], 1.0),
    ("out",  [("ok", "✓ "), ("dim", "reachable 9/9 · OSPF all FULL · HSRP on STP root · NTP 8/8")], 0.6),
    ("more", [("warn", "▲ High "), ("text", "hq-dist-sw-02 Et1/3: 1,272 collisions, full-duplex trunk")], 0.4),
    ("more", [("dim", "report → reviews/2026-10-31-0917-health.md")], 0.3),
    ("idle", None, 4.0),
]

PREFIX = {"tool": ("ok", "● "), "out": ("dim", "  ⎿  "), "more": ("dim", "     ")}


def pct(s):
    return s / LOOP * 100


def build():
    t, els, y = 0.4, [], TOP
    for i, (kind, body, pause) in enumerate(SCRIPT):
        a = pct(t)
        if kind in ("type", "idle"):
            body = body or ""
            n, dur = len(body), len(body) / TYPE_CPS
            b = pct(t + dur)
            x0 = PAD + 2 * CW
            nxt = pct(t + dur + pause) if kind == "type" else END
            if n:
                els.append(f"""
<style>@keyframes t{i}{{0%,{a:.2f}%{{width:0}}{b:.2f}%,{END}%{{width:{x0 + n * CW + 2:.0f}px}}100%{{width:0}}}}
#c{i} rect{{animation:t{i} {LOOP}s steps({n},end) infinite}}</style>
<clipPath id="c{i}"><rect x="0" y="{y - LH + 6}" height="{LH}" width="0"/></clipPath>""")
            clip = f' clip-path="url(#c{i})"' if n else ""
            # prompt shows when this line starts; cursor rides the typing, then blinks until output
            els.append(f"""
<style>@keyframes p{i}{{0%,{a:.2f}%{{opacity:0}}{a + 0.01:.2f}%,{END}%{{opacity:1}}100%{{opacity:0}}}}
#p{i}{{opacity:0;animation:p{i} {LOOP}s linear infinite}}
@keyframes k{i}{{0%,{a:.2f}%{{opacity:0;transform:translateX(0)}}{a + 0.01:.2f}%{{opacity:1;transform:translateX(0)}}
{b:.2f}%{{transform:translateX({n * CW:.1f}px)}}{nxt:.2f}%{{opacity:1;transform:translateX({n * CW:.1f}px)}}{nxt + 0.01:.2f}%,100%{{opacity:0;transform:translateX({n * CW:.1f}px)}}}}
#k{i}{{opacity:0;animation:k{i} {LOOP}s steps({max(n, 1)},end) infinite}}</style>
<text id="p{i}" x="{PAD}" y="{y}" fill="{C['prompt']}">❯</text>
<text x="{PAD}" y="{y}"{clip}><tspan fill="{C['cmd']}">  {escape(body)}</tspan></text>
<g id="k{i}"><rect class="cur" x="{x0:.1f}" y="{y - FS + 2}" width="{CW:.1f}" height="{FS + 3}" fill="{C['cmd']}"/></g>""")
            t += dur
        else:
            pk, ps = PREFIX[kind]
            spans = f'<tspan fill="{C[pk]}">{escape(ps)}</tspan>' + "".join(
                f'<tspan fill="{C[k]}">{escape(s)}</tspan>' for k, s in body)
            els.append(f"""
<style>@keyframes o{i}{{0%,{a:.2f}%{{opacity:0}}{a + 0.3:.2f}%,{END}%{{opacity:1}}100%{{opacity:0}}}}
#o{i}{{opacity:0;animation:o{i} {LOOP}s linear infinite}}</style>
<text id="o{i}" x="{PAD}" y="{y}">{spans}</text>""")
        t += pause
        nxt_kind = SCRIPT[i + 1][0] if i + 1 < len(SCRIPT) else None
        y += LH + (12 if kind != "type" and nxt_kind in ("type", "idle") else 0)
    assert t <= LOOP * END / 100, f"script runs {t:.1f}s, raise LOOP"
    H = y - LH + 22
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-labelledby="ttl">
<title id="ttl">Installing netops-skills in Claude Code, then asking "is the network ok at hq?"</title>
<style>text{{font:{FS}px ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace;white-space:pre}}
@keyframes blink{{50%{{fill-opacity:0}}}}.cur{{animation:blink 1s steps(1) infinite}}
@media (prefers-reduced-motion:reduce){{*{{animation:none!important}}[id^=o],[id^=p]{{opacity:1!important}}
clipPath rect{{width:{W}px!important}}[id^=k]{{opacity:0!important}}}}</style>
<rect width="{W}" height="{H}" rx="10" fill="#0d1117" stroke="#30363d"/>
<path d="M0 10a10 10 0 0 1 10-10h{W - 20}a10 10 0 0 1 10 10v24h-{W}z" fill="#161b22"/>
<circle cx="20" cy="17" r="6" fill="#ff5f57"/><circle cx="40" cy="17" r="6" fill="#febc2e"/><circle cx="60" cy="17" r="6" fill="#28c840"/>
<text x="{W / 2}" y="22" text-anchor="middle" fill="{C['dim']}" style="font-size:13px">claude — ~/netops-lab</text>
<text x="{PAD}" y="60"><tspan fill="{C['cc']}">✻ </tspan><tspan fill="{C['text']}">Claude Code</tspan><tspan fill="{C['dim']}">  ·  network-ops from G Talks Tech</tspan></text>
{''.join(els)}
</svg>
"""


if __name__ == "__main__":
    out = Path(__file__).with_name("install-demo.svg")
    out.write_text(build(), encoding="utf-8")
    print(out.name)
