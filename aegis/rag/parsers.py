"""Format-aware parsers. ATT&CK STIX and Sigma YAML are parsed structurally, not as plain text."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, Iterator

import yaml

from .models import ATTACK_ID_RE, CVE_RE, Document

ATTACK_BASE = "https://attack.mitre.org"


def parse_attack_stix(path: str | Path) -> Iterator[Document]:
    """Yield techniques/sub-techniques and tactics from an ATT&CK enterprise STIX 2.x bundle.
    Revoked and deprecated objects are skipped."""
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    for o in bundle.get("objects", []):
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        t = o.get("type")
        if t not in ("attack-pattern", "x-mitre-tactic"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext or not ext.get("external_id"):
            continue
        xid = ext["external_id"]
        url = ext.get("url") or (f"{ATTACK_BASE}/techniques/{xid.replace('.', '/')}/" if t == "attack-pattern" else None)
        if t == "x-mitre-tactic":
            yield Document(doc_id=f"attack:{xid}", source="mitre_attack", title=f"{xid} {o['name']}", doc_type="tactic",
                           text=o.get("description", ""), source_url=url, version=o.get("x_mitre_version"),
                           modified=o.get("modified"), published=o.get("created"),
                           extra={"shortname": o.get("x_mitre_shortname")})
            continue
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        sub = bool(o.get("x_mitre_is_subtechnique"))
        yield Document(
            doc_id=f"attack:{xid}", source="mitre_attack", title=f"{xid} {o['name']}", doc_type="technique",
            text=o.get("description", ""), source_url=url, version=o.get("x_mitre_version"),
            published=o.get("created"), modified=o.get("modified"), attack_ids=[xid],
            extra={"name": o["name"], "tactics": tactics, "platforms": o.get("x_mitre_platforms", []),
                   "data_sources": o.get("x_mitre_data_sources", []), "detection": o.get("x_mitre_detection", ""),
                   "is_subtechnique": sub, "stix_id": o.get("id")})


_SIGMA_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


def parse_sigma_rule(text: str, source_path: str = "", base_url: str = "https://github.com/SigmaHQ/sigma/blob/master/") -> Document | None:
    """Parse one Sigma rule YAML (yaml.safe_load only). Returns None for non-rule documents."""
    try:
        r = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(r, dict) or "detection" not in r or "title" not in r:
        return None
    tags = [str(t) for t in (r.get("tags") or [])]
    techniques = sorted({m.group(1).upper() for t in tags if (m := _SIGMA_TAG.match(t))})
    tactics = [t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not _SIGMA_TAG.match(t)]
    logsrc = r.get("logsource") or {}
    det_yaml = yaml.safe_dump(r["detection"], sort_keys=False, default_flow_style=False)
    fps = r.get("falsepositives") or []
    body = (f"{r.get('description', '')}\nLog source: {', '.join(f'{k}={v}' for k, v in logsrc.items())}\n"
            f"Level: {r.get('level', 'unknown')}  Status: {r.get('status', 'unknown')}\n"
            f"ATT&CK: {', '.join(techniques + tactics)}\nDetection:\n{det_yaml}\n"
            f"False positives: {'; '.join(map(str, fps)) if isinstance(fps, list) else fps}")
    rid = str(r.get("id") or "")
    if not rid:
        return None
    return Document(doc_id=f"sigma:{rid}", source="sigma", title=str(r["title"]), doc_type="sigma_rule", text=body,
                    source_url=(base_url + source_path.replace("\\", "/")) if source_path else None,
                    published=str(r.get("date") or "") or None, modified=str(r.get("modified") or "") or None,
                    attack_ids=techniques, sigma_id=rid, cve_ids=sorted({c.upper() for c in CVE_RE.findall(text)}),
                    extra={"logsource": logsrc, "level": r.get("level"), "status": r.get("status"),
                           "tags": tags, "references": r.get("references") or [], "detection": r["detection"],
                           "falsepositives": fps, "path": source_path})


def parse_sigma_dir(root: str | Path) -> Iterator[Document]:
    root = Path(root)
    for p in sorted(root.rglob("*.yml")):
        try:
            d = parse_sigma_rule(p.read_text(encoding="utf-8", errors="replace"), str(p.relative_to(root)))
        except OSError:
            continue
        if d:
            yield d


def parse_text_file(path: str | Path, source: str, source_url: str | None = None, doc_type: str = "guidance") -> Document:
    """Markdown / plain text / (optionally) PDF guidance documents."""
    p = Path(path)
    if p.suffix.lower() == ".pdf":
        try:
            from pypdf import PdfReader  # optional dependency
        except ImportError as e:
            raise RuntimeError("PDF support needs the optional 'pypdf' package") from e
        text = "\n\n".join((pg.extract_text() or "") for pg in PdfReader(str(p)).pages)
    else:
        text = p.read_text(encoding="utf-8", errors="replace")
    title = next((ln.lstrip("# ").strip() for ln in text.splitlines() if ln.strip()), p.stem)
    return Document(doc_id=f"{source}:{p.stem}", source=source, title=title, doc_type=doc_type, text=text,
                    source_url=source_url, attack_ids=sorted(set(ATTACK_ID_RE.findall(text))),
                    cve_ids=sorted({c.upper() for c in CVE_RE.findall(text)}))


def parse_cisa_kev(path: str | Path) -> Iterator[Document]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for v in data.get("vulnerabilities", []):
        cve = v["cveID"].upper()
        txt = (f"{cve} {v.get('vulnerabilityName', '')}. {v.get('shortDescription', '')} Vendor: {v.get('vendorProject')} "
               f"Product: {v.get('product')}. Known ransomware use: {v.get('knownRansomwareCampaignUse')}. "
               f"Required action: {v.get('requiredAction')}")
        yield Document(doc_id=f"kev:{cve}", source="cisa_kev", title=f"{cve} {v.get('vulnerabilityName', '')}",
                       doc_type="kev", text=txt, cve_ids=[cve], published=v.get("dateAdded"),
                       source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                       extra={"due_date": v.get("dueDate"), "vendor": v.get("vendorProject"), "product": v.get("product")})


def parse_nvd_json(path: str | Path) -> Iterator[Document]:
    """NVD API 2.0 response JSON (offline file)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for item in data.get("vulnerabilities", []):
        c = item.get("cve", {})
        cve = c.get("id", "").upper()
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        sev = None
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if c.get("metrics", {}).get(k):
                m = c["metrics"][k][0]["cvssData"]
                sev = {"score": m.get("baseScore"), "severity": c["metrics"][k][0].get("baseSeverity") or m.get("baseSeverity")}
                break
        yield Document(doc_id=f"nvd:{cve}", source="nvd", title=cve, doc_type="cve", text=f"{cve}: {desc}",
                       cve_ids=[cve], published=c.get("published"), modified=c.get("lastModified"),
                       source_url=f"https://nvd.nist.gov/vuln/detail/{cve}", extra={"cvss": sev})
