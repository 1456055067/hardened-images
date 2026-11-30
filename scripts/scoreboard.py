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


def badge(sev: str, n: int) -> str:
    cls = sev.lower() if n else "zero"
    return f'<span class="sev sev-{cls}" title="{sev}">{n}</span>'


def esc(s: str) -> str:
    return html.escape(s, quote=True).replace("|", "&#124;")


def render(reports: list[Report], meta: dict) -> str:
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
            f'<div class="scorecard-sev"><div class="scorecard-num sev-{s.lower() if worst[s] else "zero"}">'
            f'{worst[s]}</div><div class="scorecard-label">{s}</div></div>' for s in SEVERITIES) + "</div>")
        w(f'<div class="scorecard-gate gate-{state[0]}">{state[1]}</div>')
        if dig:
            w(f'<div class="scorecard-digest" title="{esc(dig)}"><code>{esc(dig[:19])}…</code></div>')
        w("</div>")
    w("</div>\n")
    w('<p class="scorecards-note">Cards show the highest count across scanners and architectures.</p>\n')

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
    a = ap.parse_args()
    meta_path = a.indir / "meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    a.out.write_text(render(load(a.indir), meta))
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
