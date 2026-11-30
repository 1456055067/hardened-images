#!/usr/bin/env python3
"""Render docs/images.md: a Critical/High/Medium/Low scoreboard for published images.

Input is a directory of scanner reports named ``<tag>__<arch>__<scanner>.json``
(scanner = grype | trivy), plus an optional ``meta.json``:

    {"image": "ghcr.io/o/ubuntu-hardened",
     "digests": {"26.04": "sha256:..."},
     "scanned_at": "2026-11-30T12:00:00Z",
     "versions": {"grype": "0.122.1", "trivy": "0.76.2"}}

Standard library only, so CI needs nothing beyond Python.
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ("Critical", "High", "Medium", "Low")
REPO = "https://github.com/1456055067/hardened-images"


@dataclass
class Finding:
    vuln_id: str
    severity: str  # one of SEVERITIES, or "Other" (negligible/unknown)
    package: str
    version: str
    fixed_in: str  # "" when no fix is available
    url: str


@dataclass
class Report:
    tag: str
    arch: str
    scanner: str
    findings: list[Finding] = field(default_factory=list)

    def counts(self) -> Counter:
        return Counter(f.severity for f in self.findings)

    def fixable(self) -> Counter:
        return Counter(f.severity for f in self.findings if f.fixed_in)

    @property
    def gate_ok(self) -> bool:
        fx = self.fixable()
        return fx["Critical"] == 0 and fx["High"] == 0


def norm_sev(s: str) -> str:
    s = (s or "").strip().capitalize()
    return s if s in SEVERITIES else "Other"


def parse_grype(doc: dict) -> list[Finding]:
    out = []
    for m in doc.get("matches") or []:
        v, a = m["vulnerability"], m["artifact"]
        fix = v.get("fix") or {}
        fixed = ", ".join(fix.get("versions") or []) if fix.get("state") == "fixed" else ""
        out.append(Finding(v["id"], norm_sev(v.get("severity")), a["name"], a.get("version", ""),
                           fixed, v.get("dataSource") or ""))
    return out


def parse_trivy(doc: dict) -> list[Finding]:
    out = []
    for r in doc.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            out.append(Finding(v["VulnerabilityID"], norm_sev(v.get("Severity")), v["PkgName"],
                               v.get("InstalledVersion", ""), v.get("FixedVersion") or "",
                               v.get("PrimaryURL") or ""))
    return out


PARSERS = {"grype": parse_grype, "trivy": parse_trivy}


def load(indir: Path) -> list[Report]:
    reports = []
    for p in sorted(indir.glob("*__*__*.json")):
        tag, arch, scanner = p.stem.split("__")
        if scanner not in PARSERS:
            continue
        try:
            doc = json.loads(p.read_text())
        except json.JSONDecodeError as e:
            sys.exit(f"{p}: invalid JSON: {e}")
        reports.append(Report(tag, arch, scanner, PARSERS[scanner](doc)))
    if not reports:
        sys.exit(f"no reports found in {indir}")
    return reports


# --------------------------------------------------------------------------
# History: one record per site build, carried forward via the published site.
# --------------------------------------------------------------------------
HISTORY_MAX = 730  # ~2 years of daily runs


def worst_counts(reports: list[Report], tag: str) -> dict[str, int]:
    rs = [r for r in reports if r.tag == tag]
    return {s: max(r.counts()[s] for r in rs) for s in SEVERITIES}


def make_record(reports: list[Report], meta: dict) -> dict:
    rec = {"at": meta.get("scanned_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "images": {}}
    for tag in sorted({r.tag for r in reports}):
        rs = [r for r in reports if r.tag == tag]
        rec["images"][tag] = {
            "digest": meta.get("digests", {}).get(tag, ""),
            "worst": worst_counts(reports, tag),
            "fixable": {s: max(r.fixable()[s] for r in rs) for s in SEVERITIES},
            "by": {f"{r.scanner}/{r.arch}": {s: r.counts()[s] for s in SEVERITIES} for r in rs},
        }
    return rec


def update_history(prev_path: Path | None, record: dict) -> list[dict]:
    history: list[dict] = []
    if prev_path and prev_path.exists() and prev_path.stat().st_size:
        doc = json.loads(prev_path.read_text())
        history = doc.get("records", []) if isinstance(doc, dict) else []
    history = [h for h in history if h.get("at") != record["at"]]
    history.append(record)
    history.sort(key=lambda h: h["at"])
    return history[-HISTORY_MAX:]


# --------------------------------------------------------------------------
# Trend chart: server-rendered SVG (works without JS), enhanced by
# docs/javascripts/trend.js with a crosshair tooltip.
# --------------------------------------------------------------------------
CW = 640                          # viewBox width; height varies per panel
ML, MR, MT, MB = 40, 118, 10, 34  # margins; right margin holds direct labels
PANELS = (                        # (severities, plot height): each panel has its own y-axis
    (("Critical", "High"), 96),
    (("Medium", "Low"), 132),
)


def parse_ts(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def nice_max(v: int) -> tuple[int, int]:
    """Return (axis max, tick step) with 4-5 clean ticks."""
    if v <= 4:
        return 4, 2
    raw = v / 4
    mag = 10 ** (len(str(int(raw))) - 1)
    step = next(m * mag for m in (1, 2, 2.5, 5, 10) if m * mag >= raw)
    step = int(step) if step >= 1 else 1
    top = step * -(-v // step)
    if top == v:
        top += step
    return int(top), step


def fmt_tick(n: int) -> str:
    return f"{n / 1000:g}K" if n >= 10000 else f"{n:,}"


def trend_svg(tag: str, history: list[dict], sevs: tuple[str, ...], ph: int,
              ymax: int, ystep: int, x_axis: bool) -> str:
    pts = [(parse_ts(h["at"]), h["images"][tag]["worst"]) for h in history if tag in h.get("images", {})]
    if not pts:
        return ""
    ch = MT + ph + (MB if x_axis else 6)
    pw = CW - ML - MR
    t0, t1 = pts[0][0].timestamp(), pts[-1][0].timestamp()
    span = (t1 - t0) or 1.0

    def X(t: datetime) -> float:
        return ML + (pw / 2 if t1 == t0 else (t.timestamp() - t0) / span * pw)

    def Y(v: float) -> float:
        return MT + ph - v / ymax * ph

    o: list[str] = []
    o.append(f'<svg class="trend-svg" viewBox="0 0 {CW} {ch}" role="img" '
             f'aria-label="{" and ".join(sevs)} vulnerabilities over time for {esc(tag)}" tabindex="0" '
             f'data-ml="{ML}" data-mt="{MT}" data-pw="{pw}" data-ph="{ph}">')
    # grid + y ticks
    for v in range(0, ymax + 1, ystep):
        y = Y(v)
        o.append(f'<line class="trend-grid" x1="{ML}" x2="{ML + pw}" y1="{y:.1f}" y2="{y:.1f}"/>')
        o.append(f'<text class="trend-tick" x="{ML - 6}" y="{y + 4:.1f}" text-anchor="end">{fmt_tick(v)}</text>')
    # x ticks (bottom panel only): up to 5 evenly spaced dates
    if x_axis:
        idx = sorted({round(i * (len(pts) - 1) / 4) for i in range(5)}) if len(pts) > 1 else [0]
        for i in idx:
            t = pts[i][0]
            o.append(f'<text class="trend-tick" x="{X(t):.1f}" y="{ch - 7}" text-anchor="middle">'
                     f'{t.strftime("%b")} {t.day}</text>')
    # lines: most severe drawn last, on top
    for sev in reversed(sevs):
        if len(pts) > 1:
            d = " ".join(f"{X(t):.1f},{Y(c[sev]):.1f}" for t, c in pts)
            o.append(f'<polyline class="trend-line trend-{sev.lower()}" points="{d}"/>')
    # end dots
    tl, last = pts[-1]
    for sev in reversed(sevs):
        o.append(f'<circle class="trend-dot trend-dot-{sev.lower()}" cx="{X(tl):.1f}" cy="{Y(last[sev]):.1f}" r="4"/>')
    # direct labels at the end: merge equal values, then de-overlap
    groups: dict[int, list[str]] = {}
    for sev in sevs:
        groups.setdefault(last[sev], []).append(sev)
    labels = sorted(((Y(v), v, names) for v, names in groups.items()), key=lambda x: x[0])
    placed: list[float] = []
    for y, v, names in labels:
        # 22 units clears the label height at both the desktop and phone font sizes
        ly = y if not placed else max(y, placed[-1] + 22)
        placed.append(ly)
    # push back up if the stack overflowed the bottom
    over = placed[-1] - (MT + ph) if placed else 0
    if over > 0:
        placed = [p - over for p in placed]
    lx = X(tl) + 10
    for (y, v, names), ly in zip(labels, placed):
        if abs(ly - y) > 2:
            o.append(f'<line class="trend-leader" x1="{X(tl) + 5:.1f}" y1="{y:.1f}" x2="{lx - 2:.1f}" y2="{ly:.1f}"/>')
        o.append(f'<text class="trend-label" x="{lx:.1f}" y="{ly:.1f}"><tspan class="trend-label-v">{v:,}</tspan>'
                 f'<tspan class="trend-label-n"> {" · ".join(names)}</tspan></text>')
    o.append(f'<rect class="trend-hit" x="{ML}" y="{MT}" width="{pw}" height="{ph}"/>')
    o.append("</svg>")
    return "".join(o)


def render_trend(history: list[dict], tags: list[str]) -> list[str]:
    out: list[str] = []
    w = out.append
    # One y-scale per panel, shared across images so the charts compare.
    scales = []
    for sevs, _ in PANELS:
        peak = max((h["images"][t]["worst"][s] for h in history for t in tags
                    if t in h.get("images", {}) for s in sevs), default=0)
        scales.append(nice_max(peak))
    first = parse_ts(history[0]["at"])
    w("## Trend\n")
    w(f"Highest count per severity across scanners and architectures, one point per site build "
      f"(daily and after every publish). Critical and High get their own axis so small changes "
      f"stay visible. History starts {first:%Y-%m-%d}; [raw data](data/scoreboard-history.json).\n")
    w('<div class="trend-legend" aria-hidden="true">' + "".join(
        f'<span class="trend-key"><span class="trend-swatch trend-swatch-{s.lower()}"></span>{s}</span>'
        for s in SEVERITIES) + "</div>\n")
    w('<div class="trend-grid-wrap">')
    for tag in tags:
        series = [{"t": h["at"], **h["images"][tag]["worst"]} for h in history if tag in h.get("images", {})]
        w(f'<figure class="trend-chart" data-series=\'{esc(json.dumps(series, separators=(",", ":")))}\'>'
          f'<figcaption><code>{esc(tag)}</code></figcaption>'
          + "".join(
              f'<div class="trend-panel-title">{" · ".join(sevs)}</div>'
              + trend_svg(tag, history, sevs, ph, ymax, ystep, x_axis=(i == len(PANELS) - 1))
              for i, ((sevs, ph), (ymax, ystep)) in enumerate(zip(PANELS, scales)))
          + '<div class="trend-tip" hidden></div></figure>')
    w("</div>\n")
    # table view: always reachable without hover
    w('??? note "Trend data as a table"\n')
    w("    | Scanned (UTC) | Image | Critical | High | Medium | Low |")
    w("    |---|---|--:|--:|--:|--:|")
    for h in reversed(history[-60:]):
        for tag in tags:
            if tag in h.get("images", {}):
                c = h["images"][tag]["worst"]
                w(f"    | {h['at'].replace('T', ' ').rstrip('Z')} | `{tag}` | "
                  + " | ".join(f"{c[s]:,}" for s in SEVERITIES) + " |")
    if len(history) > 60:
        w(f"\n    Showing the latest 60 of {len(history)} builds; the full series is in the raw data.")
    w("")
    return out


def badge(sev: str, n: int) -> str:
    cls = sev.lower() if n else "zero"
    return f'<span class="sev sev-{cls}" title="{sev}">{n}</span>'


def esc(s: str) -> str:
    return html.escape(s, quote=True).replace("|", "&#124;")


def render(reports: list[Report], meta: dict, history: list[dict] | None = None) -> str:
    image = meta.get("image", "ghcr.io/1456055067/ubuntu-hardened")
    scanned = meta.get("scanned_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    versions = meta.get("versions", {})
    digests = meta.get("digests", {})
    tags = sorted({r.tag for r in reports})
    L: list[str] = []
    w = L.append

    w("---\nicon: lucide/shield-check\n---\n")
    w("# Images\n")
    w(f"Vulnerability scoreboard for the published images, rescanned with fresh CVE data on every "
      f"site build. Scanned **{scanned}** with Grype {versions.get('grype', '')} and Trivy "
      f"{versions.get('trivy', '')}, with the project's [VEX statements]({REPO}/blob/main/policy/vex.openvex.json) "
      f"applied.\n")
    w('!!! info "How to read this"\n'
      "    Counts are **all** known vulnerabilities, including ones Ubuntu has not fixed yet. "
      "The number in brackets is how many have a fix available. The publish gate fails only on "
      "*fixable* Critical or High findings, so an image can show unfixed findings and still pass.\n")

    # --- Summary cards: worst case across arch + scanner, per tag ---------
    w('<div class="scorecards" markdown>\n')
    for tag in tags:
        rs = [r for r in reports if r.tag == tag]
        worst = Counter()
        for sev in SEVERITIES:
            worst[sev] = max(r.counts()[sev] for r in rs)
        ok = all(r.gate_ok for r in rs)
        state = ("pass", "Gate: pass") if ok else ("fail", "Gate: fail")
        dig = digests.get(tag, "")
        w(f'<div class="scorecard scorecard-{state[0]}">')
        w(f'<div class="scorecard-title"><code>{esc(tag)}</code></div>')
        w('<div class="scorecard-sevs">' + "".join(
            f'<div class="scorecard-sev scorecard-sev-{s.lower()}">'
            f'<div class="scorecard-num{"" if worst[s] else " sev-zero"}">'
            f'{worst[s]}</div><div class="scorecard-label">{s}</div></div>' for s in SEVERITIES) + "</div>")
        w(f'<div class="scorecard-gate gate-{state[0]}">{state[1]}</div>')
        if dig:
            w(f'<div class="scorecard-digest" title="{esc(dig)}"><code>{esc(dig[:19])}…</code></div>')
        w("</div>")
    w("</div>\n")
    w('<p class="scorecards-note">Cards show the highest count across scanners and architectures.</p>\n')

    if history:
        L.extend(render_trend(history, tags))

    # --- Full scoreboard ---------------------------------------------------
    w("## Scoreboard\n")
    w("| Image | Arch | Scanner | Critical | High | Medium | Low | Gate |")
    w("|---|---|---|:-:|:-:|:-:|:-:|:-:|")
    for r in sorted(reports, key=lambda r: (r.tag, r.arch, r.scanner)):
        c, fx = r.counts(), r.fixable()
        cells = [f"{badge(s, c[s])}<small> ({fx[s]})</small>" for s in SEVERITIES]
        gate = '<span class="gate gate-pass">pass</span>' if r.gate_ok else '<span class="gate gate-fail">fail</span>'
        w(f"| `{r.tag}` | {r.arch} | {r.scanner.capitalize()} | " + " | ".join(cells) + f" | {gate} |")
    w("")

    # --- Detail: Critical/High/Medium findings per tag ---------------------
    w("## Findings\n")
    w("Critical, High and Medium findings, merged across architectures and scanners. "
      "Low findings are counted above but not listed.\n")
    for tag in tags:
        merged: dict[tuple[str, str], tuple[Finding, set[str]]] = {}
        for r in reports:
            if r.tag != tag:
                continue
            for f in r.findings:
                if f.severity not in ("Critical", "High", "Medium"):
                    continue
                key = (f.vuln_id, f.package)
                if key not in merged:
                    merged[key] = (f, set())
                merged[key][1].add(r.scanner.capitalize())
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        rows = sorted(merged.values(), key=lambda x: (rank[x[0].severity], not x[0].fixed_in, x[0].vuln_id))
        title = f"`{tag}`: {len(rows)} finding(s)"
        w(f'??? {"warning" if rows else "success"} "{title}"\n')
        if not rows:
            w("    No Critical, High or Medium findings.\n")
            continue
        w("    | Severity | ID | Package | Installed | Fixed in | Found by |")
        w("    |---|---|---|---|---|---|")
        for f, by in rows:
            vid = f"[{esc(f.vuln_id)}]({f.url})" if f.url.startswith("http") else esc(f.vuln_id)
            w(f"    | {badge(f.severity, 1).replace('>1<', '>' + f.severity + '<')} | {vid} | `{esc(f.package)}` | "
              f"`{esc(f.version)}` | {('`' + esc(f.fixed_in) + '`') if f.fixed_in else '—'} | {', '.join(sorted(by))} |")
        w("")

    # --- Pull + verify -----------------------------------------------------
    w("## Pull and verify\n")
    for tag in tags:
        ref = f"{image}@{digests[tag]}" if tag in digests else f"{image}:{tag}"
        w(f"=== \"{tag}\"\n")
        w("    ```bash")
        w(f"    docker pull {ref}")
        w("    ```\n")
        w("    ```bash")
        w(f"    cosign verify {ref} \\")
        w("      --certificate-oidc-issuer https://token.actions.githubusercontent.com \\")
        w(f"      --certificate-identity {REPO}/.github/workflows/build.yml@refs/heads/main")
        w("    ```\n")
    w("See [Verify an image](verify.md) for SBOM, VEX and provenance checks.\n")
    return "\n".join(L)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--in", dest="indir", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("docs/images.md"))
    ap.add_argument("--history-in", type=Path, help="previous history JSON (missing/empty = start fresh)")
    ap.add_argument("--history-out", type=Path, default=Path("docs/data/scoreboard-history.json"))
    a = ap.parse_args()
    meta_path = a.indir / "meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    reports = load(a.indir)
    history = update_history(a.history_in, make_record(reports, meta))
    a.history_out.parent.mkdir(parents=True, exist_ok=True)
    a.history_out.write_text(json.dumps({"version": 1, "records": history}, separators=(",", ":")))
    a.out.write_text(render(reports, meta, history))
    print(f"wrote {a.out} and {a.history_out} ({len(history)} record(s))")


if __name__ == "__main__":
    main()
