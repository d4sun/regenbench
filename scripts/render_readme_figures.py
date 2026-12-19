#!/usr/bin/env python3
"""Render the README figures as SVG (stdlib only, no plotting dependency).

Numbers are copied from the current measured README "Results" section (20-run
main campaign, 2026-12-18). Edit the data below and re-run to regenerate:

    uv run python scripts/render_readme_figures.py

Output: docs/images/*.svg
"""

from __future__ import annotations

import os
from xml.sax.saxutils import escape

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "images")

FONT = "font-family:Helvetica,Arial,sans-serif"
INK = "#1f2933"
MUTED = "#616e7c"
BLUE = "#2b6cb0"
GREEN = "#2f855a"
ORANGE = "#dd6b20"
GREY = "#a0aec0"
RED = "#c53030"
PURPLE = "#805ad5"

ARROW_DEF = ('<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
             'markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#616e7c"/></marker></defs>')


def svg(width: int, height: int, body: list[str], title: str) -> str:
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}">'
            f'<rect width="100%" height="100%" fill="#ffffff"/>')
    return head + "".join(body) + "</svg>\n"


def text(x, y, s, size=14, anchor="start", fill=INK, weight="normal"):
    return (f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}" '
            f'fill="{fill}" font-weight="{weight}" style="{FONT}">{escape(s)}</text>')


def box(x, y, w, h, label, lines=(), fill="#edf2f7", stroke=GREY):
    """Rounded box with a bold label and optional muted lines, vertically centred."""
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" '
           f'stroke="{stroke}" stroke-width="1.5"/>']
    block = 18 + 16 * len(lines)
    top = y + (h - block) / 2
    out.append(text(x + w / 2, top + 14, label, 14, "middle", INK, "bold"))
    for i, line in enumerate(lines):
        out.append(text(x + w / 2, top + 34 + 16 * i, line, 12, "middle", MUTED))
    return out


def arrow(x1, y1, x2, y2, color=MUTED):
    return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="2" '
            f'marker-end="url(#arr)"/>')


def architecture() -> str:
    b: list[str] = [ARROW_DEF, text(20, 30, "ReGenBench pipeline", 18, weight="bold")]
    # row 1: corpus -> generator -> runner
    b += box(20, 60, 180, 64, "Benign corpus", ["296 HF checkpoints", "(PT + GGUF)"])
    b += box(250, 60, 200, 64, "CandidateGenerator", ["seed + payload + evasion"])
    b += box(500, 60, 200, 64, "Runner (fan-out)", ["one verdict schema"])
    b += [arrow(200, 92, 250, 92), arrow(450, 92, 500, 92)]
    # row 2: oracle | static panel
    b += box(250, 180, 200, 110, "Execution oracle",
             ["PT: sandboxed torch.load", "+ trigger poll", "GGUF: ggufref + strace execve"],
             fill="#f0fff4", stroke=GREEN)
    b += box(500, 180, 200, 110, "Static panel",
             ["PT: picklescan · modelscan", "GGUF: ggufref · modelscan"],
             fill="#ebf8ff", stroke=BLUE)
    b += [arrow(600, 124, 600, 180),              # runner -> panel
          arrow(500, 235, 450, 235, GREEN),       # panel -> oracle
          arrow(300, 290, 130, 300, ORANGE)]      # oracle -> confirmation
    # row 3: confirmation | feedback
    b += box(20, 300, 180, 70, "Confirmed bypass?", ["panel all benign", "AND executed"],
             fill="#fffaf0", stroke=ORANGE)
    b += box(500, 330, 200, 60, "FeedbackController", ["quotas, novelty, coverage"],
             fill="#faf5ff", stroke=PURPLE)
    b.append(arrow(600, 290, 600, 330, PURPLE))   # panel -> feedback
    # dashed back-edge: feedback -> runner (next round)
    b.append(f'<path d="M 700 360 L 735 360 L 735 92 L 705 92" fill="none" stroke="{PURPLE}" '
             f'stroke-width="2" stroke-dasharray="6 4" marker-end="url(#arr)"/>')
    b.append(text(742, 230, "next round", 12, fill=PURPLE))
    b.append(text(20, 420, "DynaHug decision_score is reported only; it does not gate confirmation.",
                  12, fill=MUTED))
    return svg(800, 440, b, "ReGenBench pipeline architecture")


def bar_group(x0, y0, title, rows, subtitle="", max_v=100, width=640):
    """Horizontal bars. rows = [(label, value_pct, colour, note)]."""
    out = [text(x0, y0, title, 16, weight="bold")]
    if subtitle:
        out.append(text(x0, y0 + 18, subtitle, 12, fill=MUTED))
    y = y0 + 40
    label_w = 230
    bar_w = width - label_w - 110
    for label, value, colour, note in rows:
        out.append(text(x0, y + 15, label, 13))
        out.append(f'<rect x="{x0 + label_w}" y="{y}" width="{bar_w}" height="22" rx="4" fill="#edf2f7"/>')
        w = max(2, bar_w * value / max_v)
        out.append(f'<rect x="{x0 + label_w}" y="{y}" width="{w:.1f}" height="22" rx="4" fill="{colour}"/>')
        out.append(text(x0 + label_w + bar_w + 8, y + 16, f"{value:g}%", 13, weight="bold"))
        if note:
            out.append(text(x0 + label_w, y + 40, note, 11, fill=MUTED))
            y += 14
        y += 40
    return out, y


def results() -> str:
    g1, y = bar_group(30, 40, "Confirmed-bypass yield, guided vs unguided (per-run median)", [
        ("Unguided (current)", 21.8, GREY, "median across 10 runs; 34/163 valid"),
        ("Guided (oracle-aware)", 30.8, GREEN, "median across 10 runs; 57/181 valid"),
    ], subtitle="Main tier: 10 independent runs/arm, 2026-12-18. Mann-Whitney U=19.5, p=0.023.")
    g2, y2 = bar_group(30, y + 30, "Distinct baseline / control numbers (not a superiority claim)", [
        ("Feedback-off ablation (RQ2 control)", 25.0, GREY, "20 of 80 valid; ReGenBench generator with feedback off — NOT ShadowPickle"),
        ("ReGenBench, PickleScan", 26.5, BLUE, "91 of 344 valid candidates"),
        ("ReGenBench, ModelScan", 49.4, BLUE, "170 of 344 valid candidates"),
    ], subtitle="Real published ShadowPickle evasion rate: 63% (cited explicitly; not beaten by ReGenBench). Fixed-artifact reproduction: 33.3% (1/3, same panel).")
    g3, y3 = bar_group(30, y2 + 30, "H3 shelf-life: bypass retention on historical versions", [
        ("picklescan 1.0.4", 99.3, GREEN, "298 of 300 retained"),
        ("picklescan 1.0.3", 99.3, GREEN, "298 of 300 retained"),
        ("modelscan 0.8.7", 99.7, GREEN, "299 of 300 retained"),
        ("modelscan 0.8.6", 99.7, GREEN, "299 of 300 retained"),
    ], subtitle="Retention of confirmed bypasses, measured on historical scanner builds.")
    return svg(680, y3 + 30, [ARROW_DEF] + g1 + g2 + g3, "ReGenBench headline results")


def bypass_share() -> str:
    b: list[str] = [text(30, 40, "Confirmed pickle bypasses by family (20-run main campaign)", 16,
                         weight="bold"),
                    text(30, 60, "87 of 91 bypasses are pypi_injected via splice.", 12, fill=MUTED)]
    x, y, total_w = 30, 90, 620
    parts = [(87, RED), (4, ORANGE)]
    total = sum(v for v, _ in parts)
    cx = x
    for v, col in parts:
        w = total_w * v / total
        b.append(f'<rect x="{cx:.1f}" y="{y}" width="{w:.1f}" height="44" fill="{col}"/>')
        cx += w
    b.append(text(x + 10, y + 28, "pypi_injected: 87 (95.6%)", 14, fill="#ffffff", weight="bold"))
    b.append(text(x, y + 66, "gadget, external, overwritten, indirect_chain: 0 bypasses", 12, fill=MUTED))
    b.append(text(x, y + 84, "inject_payload_into_torch: 4 (4.4%)", 12, fill=MUTED))
    b.append(text(x, y + 112, "Read the 26.5% headline with this in mind: it is one scanner blind spot;", 12))
    b.append(text(x, y + 130, "the NOVEL_BYPASS campaign reaches 3 distinct bypass families.", 12, fill=MUTED))
    return svg(680, 250, [ARROW_DEF] + b, "Confirmed bypasses by family")


def gguf() -> str:
    g, y = bar_group(30, 40, "GGUF attack detection (10 attack families)", [
        ("ggufref", 70.0, BLUE, "7 of 10 attacks flagged; 0 of 24 real GGUFs flagged"),
        ("modelscan", 0.0, GREY, "0 of 10 attacks flagged; 0 of 24 real GGUFs flagged"),
    ], subtitle="Format-complexity demo, not a robustness claim.")
    b = [ARROW_DEF] + g
    b.append(text(30, y + 20, "The 3 obfuscated-SSTI variants are missed by ggufref and confirmed as "
                  "bypasses by strace execve.", 12, fill=MUTED))
    return svg(680, y + 50, b, "GGUF attack surface detection")


ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CLUSTERS = ["text-generation", "text-classification", "feature-extraction",
            "token-classification", "question-answering"]
TARGET_PER_CELL = 25


def corpus_distribution() -> str:
    """Per-cluster PT and GGUF counts from the crawl manifest, against the 25-per-cell target."""
    import json
    import collections
    with open(os.path.join(ROOT, "data", "crawled", "seed_manifest.json")) as f:
        models = json.load(f)["models"]
    c = collections.Counter((m["cluster"], m["format"]) for m in models)
    b: list[str] = [ARROW_DEF, text(30, 40, f"Corpus: {len(models)} real models by cluster and format", 16,
                                    weight="bold"),
                    text(30, 60, f"Target is {TARGET_PER_CELL} per cluster per format. Bars show the count; "
                                 "the tick marks the target.", 12, fill=MUTED)]
    x0, y0, label_w, bar_unit = 30, 90, 200, 9   # 9 px per model
    for i, cl in enumerate(CLUSTERS):
        y = y0 + i * 78
        b.append(text(x0, y + 14, cl, 13))
        for j, (fmt, colour) in enumerate([("pt", BLUE), ("gguf", GREEN)]):
            n = c[(cl, fmt)]
            yy = y + j * 26
            b.append(text(x0 + label_w - 40, yy + 15, fmt.upper(), 11, anchor="end", fill=MUTED))
            b.append(f'<rect x="{x0 + label_w}" y="{yy}" width="{n * bar_unit}" height="20" rx="3" fill="{colour}"/>')
            b.append(text(x0 + label_w + n * bar_unit + 6, yy + 15, str(n), 12, weight="bold"))
        tx = x0 + label_w + TARGET_PER_CELL * bar_unit
        b.append(f'<line x1="{tx}" y1="{y - 4}" x2="{tx}" y2="{y + 54}" stroke="{RED}" stroke-width="2" '
                 f'stroke-dasharray="4 3"/>')
    total_pt = sum(c[(cl, "pt")] for cl in CLUSTERS)
    total_gg = sum(c[(cl, "gguf")] for cl in CLUSTERS)
    b.append(text(x0, y0 + 5 * 78 + 6, f"Totals: PT {total_pt}, GGUF {total_gg}. Cells above {TARGET_PER_CELL} "
                  f"were over-collected and not yet capped.", 12, fill=MUTED))
    return svg(640, y0 + 5 * 78 + 40, b, "Corpus distribution by cluster and format")


def pipeline_steps() -> str:
    """The reproduction steps in order, as a two-row flow diagram."""
    steps = [
        ("1  Crawl", "crawl_benign.py", "corpus"),
        ("2  Verify + views", "link_corpus_views.py", "corpus"),
        ("3  Oracle validation", "validate_oracle.py", "oracle"),
        ("4  Calibrate oracle", "calibrate_oracle.py", "oracle"),
        ("5  Campaigns", "run_fuzzing_campaign.py", "oracle"),
        ("6  Evaluate", "generate_evaluation_report.py", "oracle"),
    ]
    colours = {"corpus": ("#ebf8ff", BLUE), "oracle": ("#f0fff4", GREEN)}
    box_w, box_h, gap, row_gap = 170, 64, 36, 110
    x0, y0 = 30, 60
    pos = []
    b: list[str] = [ARROW_DEF, text(20, 30, "Reproduction pipeline (run in this order)", 16, weight="bold")]
    for i, (label, script, kind) in enumerate(steps):
        col, row = i % 3, i // 3
        x = x0 + col * (box_w + gap)
        y = y0 + row * (box_h + row_gap)
        pos.append((x, y))
        fill, stroke = colours[kind]
        b += box(x, y, box_w, box_h, label, [script], fill=fill, stroke=stroke)
    # Row 1 left to right.
    for i in range(2):
        (x, y), (nx, _) = pos[i], pos[i + 1]
        b.append(arrow(x + box_w, y + box_h / 2, nx, y + box_h / 2))
    # Step 3 (row 1, right) down and back left to step 4 (row 2, left).
    x3, y3 = pos[2]
    x4, y4 = pos[3]
    mid = y3 + box_h + row_gap / 2
    b.append(f'<path d="M {x3 + box_w / 2} {y3 + box_h} L {x3 + box_w / 2} {mid} '
             f'L {x4 + box_w / 2} {mid} L {x4 + box_w / 2} {y4}" fill="none" '
             f'stroke="{MUTED}" stroke-width="2" marker-end="url(#arr)"/>')
    # Row 2 left to right.
    for i in range(3, 5):
        (x, y), (nx, _) = pos[i], pos[i + 1]
        b.append(arrow(x + box_w, y + box_h / 2, nx, y + box_h / 2))
    b.append(text(30, y0 + 2 * box_h + row_gap + 40,
                  "Blue: corpus. Green: oracle and campaign stages. Full commands are in the README.",
                  12, fill=MUTED))
    return svg(30 + 3 * box_w + 2 * gap + 30, y0 + 2 * box_h + row_gap + 60, b,
               "Reproduction pipeline steps")


def oracle_validation() -> str:
    """Verdict counts from the oracle validation report (benign corpus, no filtering)."""
    import json
    with open(os.path.join(ROOT, "real_benign_corpus", "oracle-validation.json")) as f:
        rep = json.load(f)
    s = rep["summary"]
    n = s["n"]
    rows = [
        ("benign verdict", s["verdict_benign"], GREEN),
        ("malicious verdict", s["verdict_malicious"], RED),
        ("error", s["verdict_error"], GREY),
    ]
    g, y = bar_group(30, 40, f"Oracle validation: verdicts on {n} sampled benign models", [
        (label, v / n * 100, colour, f"{v} of {n}") for label, v, colour in rows
    ], subtitle="The decision score is reported only. It does not gate bypass confirmation.")
    b = [ARROW_DEF] + g
    b.append(text(30, y + 20, f"Score above the positive threshold: {s['positive_rate'] * 100:.0f}% "
                  f"(not a verdict; supplementary).", 12, fill=MUTED))
    return svg(680, y + 50, b, "Oracle validation verdicts")


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    figures = {
        "architecture.svg": architecture(),
        "results.svg": results(),
        "bypass-share.svg": bypass_share(),
        "gguf-detection.svg": gguf(),
        "corpus-distribution.svg": corpus_distribution(),
        "pipeline-steps.svg": pipeline_steps(),
        "oracle-validation.svg": oracle_validation(),
    }
    for name, content in figures.items():
        with open(os.path.join(OUT, name), "w") as f:
            f.write(content)
        print(f"wrote docs/images/{name}")


if __name__ == "__main__":
    main()
