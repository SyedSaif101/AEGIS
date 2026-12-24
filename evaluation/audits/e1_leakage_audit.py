"""E1 leakage + family-split AUDIT (design validation only; no inference, no experiment code).

Builds the *exact* serialized model input proposed for E1 (format E1-INPUT-v1, defined below) from the raw Sigma YAML and
audits that text -- not only the raw YAML -- for residual label-bearing content. Also builds rule families as transitive
connected components (union-find) of `related` links plus near-duplicate edges and reports component sizes.

The serializer here is an AUDIT PROTOTYPE. The pre-registration will require the experiment's serializer to reproduce
these bytes exactly (sha256 per rule) or the audit must be re-run.

Run (raw Sigma/ATT&CK files are untrusted data; parsed with yaml.safe_load / json only, never executed):
    .venv\\Scripts\\python -I evaluation/audits/e1_leakage_audit.py
Outputs: evaluation/audits/e1_leakage_audit_v1.json and e1_serialized_samples_v1.txt
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SIGMA = ROOT / "datasets" / "raw" / "sigma_core" / "rules"
STIX = ROOT / "datasets" / "raw" / "attack" / "enterprise-attack.json"
OUT = Path(__file__).resolve().parent
FORMAT = "E1-INPUT-v1"

TID = re.compile(r"(?<![A-Za-z0-9])[Tt]\s?\d{4}(?:\.\d{3})?(?![0-9])")
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
URL = re.compile(r"\b(?:https?|hxxps?)://\S+", re.I)
ATTACK_TAG = re.compile(r"\battack\.[a-z0-9_.-]+", re.I)
SIGMA_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)

# Draft taxonomy -> technique-family table (v0; to be frozen in the pre-registration). Used ONLY to measure split feasibility.
TAXONOMY_V0 = {
    "brute_force_authentication": ["T1110"], "credential_dumping": ["T1003"], "obfuscated_command": ["T1027", "T1140"],
    "command_interpreter_execution": ["T1059"], "ingress_tool_transfer": ["T1105"], "scheduled_task_persistence": ["T1053"],
    "local_account_creation": ["T1136"], "account_privilege_change": ["T1098"],
    "remote_service_lateral_movement": ["T1021", "T1570"], "registry_run_key_persistence": ["T1547.001"],
    "service_creation": ["T1543.003", "T1569.002"], "log_clearing_or_defense_impairment": ["T1070", "T1685", "T1686"],  # T1562 revoked in this release
    "signed_binary_proxy_execution": ["T1218", "T1216"], "wmi_execution": ["T1047"],
    "malicious_document_execution": ["T1204.002", "T1566.001"],
}
# Plain-language label words (the answer vocabulary). Residuals are REPORTED and used for stratification, not masked:
# describing the behaviour is the legitimate content of a description.
LABEL_WORDS = {
    "brute_force_authentication": ["brute force", "brute-force", "password spray", "password guess"],
    "credential_dumping": ["credential dump", "dump credential", "lsass dump", "dumping lsass", "credential theft"],
    "obfuscated_command": ["obfuscat", "encoded command", "base64"],
    "command_interpreter_execution": ["command interpreter", "scripting interpreter"],
    "ingress_tool_transfer": ["ingress", "download"],
    "scheduled_task_persistence": ["scheduled task", "schtasks"],
    "local_account_creation": ["account creation", "user creation", "new user", "create account", "created account"],
    "account_privilege_change": ["account manipulation", "added to group", "group membership"],
    "remote_service_lateral_movement": ["lateral movement", "lateral tool", "remote service"],
    "registry_run_key_persistence": ["run key", "startup folder", "autorun"],
    "service_creation": ["service creation", "new service", "service install", "installed service"],
    "log_clearing_or_defense_impairment": ["log clear", "clear log", "cleared log", "disable defender", "tamper"],
    "signed_binary_proxy_execution": ["lolbin", "lolbas", "proxy execution", "living off the land"],
    "wmi_execution": ["wmi", "wmic"],
    "malicious_document_execution": ["macro", "malicious document", "phishing attachment"],
}
GENERIC_TACTIC_WORDS = {"execution", "discovery", "collection", "impact"}  # too generic to mask; residuals reported
# Single-word ATT&CK technique names that are also artefact names (binaries, languages, protocols, products) or generic English
# words. They are NOT masked (masking "PowerShell" or "Proxy" would delete evidence or ordinary words); residuals are reported.
NAME_MASK_EXEMPT = {n.lower() for n in [
    "AppleScript", "AppDomainManager", "CMSTP", "COR_PROFILER", "ClickOnce", "Confluence", "Cron", "DLL", "DNS", "Emond",
    "HISTCONTROL", "InstallUtil", "JamPlus", "JavaScript", "KernelCallbackTable", "Keychain", "Launchctl", "Launchd", "Lua",
    "MMC", "MSBuild", "Mavinject", "Mshta", "Msiexec", "NTDS", "Odbcconf", "PowerShell", "PubPrn", "Python", "Rc.common",
    "Regsvr32", "Rundll32", "SSH", "Screensaver", "Sharepoint", "Sudo", "SyncAppvPublishingServer", "Systemctl", "Trap", "VNC",
    "Verclsid", "WHOIS", "Add-ins", "Botnet", "CDNs", "Compression", "Credentials", "Databases", "Defacement", "Domains",
    "Exploits", "Firmware", "Hardware", "Hooking", "Hypervisor", "Impersonation", "Malvertising", "Malware", "Phishing", "Proxy",
    "Scripting", "Server", "Serverless", "Software", "Source", "Tool", "Vulnerabilities"]}
JACCARD = 0.6          # pre-registered near-duplicate threshold (sensitivity at other thresholds is reported)


def load_attack():
    """Active + revoked/deprecated technique names (aliases), tactic names, software names+aliases, revocations."""
    b = json.loads(STIX.read_text(encoding="utf-8"))
    tech, old, tactics, software, revoked_by, ext = {}, {}, set(), set(), {}, {}
    for o in b["objects"]:
        t = o.get("type")
        refs = [r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        xid = refs[0]["external_id"] if refs else None
        if xid:
            ext[o["id"]] = xid
        if t == "attack-pattern" and xid:
            (old if (o.get("revoked") or o.get("x_mitre_deprecated")) else tech).setdefault(xid, o["name"])
        elif t == "x-mitre-tactic":
            tactics.add(o["name"])
        elif t in ("tool", "malware"):
            software.add(o["name"])
            software.update(o.get("x_mitre_aliases") or [])
    for o in b["objects"]:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            s, d = ext.get(o["source_ref"]), ext.get(o["target_ref"])
            if s and d:
                revoked_by[s] = d
    return tech, old, sorted(tactics), sorted(software), revoked_by


def name_regex(names):
    names = sorted({n for n in names if len(n) >= 4}, key=len, reverse=True)
    return re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(n) for n in names) + r")(?![A-Za-z0-9])", re.I)


def mask(text, rx_names, rx_tactics):
    applied = Counter()
    def sub(rx, repl, key, s):
        n = len(rx.findall(s))
        if n:
            applied[key] += n
        return rx.sub(repl, s)
    s = str(text or "")
    s = sub(URL, "[URL]", "url", s)
    s = sub(UUID, "[ID]", "uuid", s)
    s = sub(ATTACK_TAG, "[MASKED]", "attack_tag", s)
    s = sub(TID, "[MASKED]", "technique_id", s)
    s = sub(rx_names, "[MASKED]", "technique_name", s)
    s = sub(rx_tactics, "[MASKED]", "tactic_name", s)
    return s, applied


def serialize(r, rx_names, rx_tactics):
    """E1-INPUT-v1: masked title, masked description, logsource product/category/service, detection verbatim, masked FPs.
    Excluded entirely: id, related, tags, references, author, date, modified, status, level, fields, filename/path, any
    other key (e.g. regression_tests_path, simulation, license)."""
    masks = Counter()
    title, m1 = mask(r.get("title"), rx_names, rx_tactics)
    desc, m2 = mask(r.get("description"), rx_names, rx_tactics)
    fps = r.get("falsepositives") or []
    fps = fps if isinstance(fps, list) else [fps]
    fp_txt, m3 = mask("; ".join(map(str, fps)), rx_names, rx_tactics)
    for m in (m1, m2, m3):
        masks.update(m)
    ls = r.get("logsource") or {}
    ls_txt = ", ".join(f"{k}={ls[k]}" for k in ("product", "category", "service") if k in ls)
    det = yaml.safe_dump(r["detection"], sort_keys=False, default_flow_style=False, allow_unicode=True)
    text = f"Title: {title}\nDescription: {desc}\nLog source: {ls_txt}\nDetection:\n{det}False positives: {fp_txt}\n"
    return text, {"title": title, "description": desc, "logsource": ls_txt, "detection": det, "falsepositives": fp_txt}, masks


def walk_keys(o, prefix=""):
    if isinstance(o, dict):
        for k, v in o.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            yield p, v
            yield from walk_keys(v, p)
    elif isinstance(o, list):
        for v in o:
            yield from walk_keys(v, prefix + "[]")


def flat_detection_tokens(det):
    toks = set()
    for k, v in walk_keys(det):
        if k.split(".")[-1] == "condition":
            continue
        vals = v if isinstance(v, list) else [v]
        for x in vals:
            if isinstance(x, (str, int, float, bool)):
                toks.add(f"{k.split('.')[-1].lower()}={str(x).lower()}")
    return toks


class UF:
    def __init__(self):
        self.p = {}
    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x
    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def components(uf, ids):
    c = defaultdict(list)
    for i in ids:
        c[uf.find(i)].append(i)
    return list(c.values())


def size_stats(comps):
    sz = sorted((len(c) for c in comps), reverse=True)
    hist = Counter("1" if s == 1 else "2" if s == 2 else "3-4" if s <= 4 else "5-9" if s <= 9 else "10-24" if s <= 24 else ">=25" for s in sz)
    return {"n_components": len(sz), "largest": sz[:10], "histogram": dict(hist), "rules_in_components_ge10": sum(s for s in sz if s >= 10)}


def main():
    tech, old, tactics, software, revoked_by = load_attack()
    all_names = [n for n in list(tech.values()) + list(old.values()) if n.lower() not in NAME_MASK_EXEMPT]
    rx_names = name_regex(all_names)
    rx_exempt = name_regex(NAME_MASK_EXEMPT)
    import sqlite3
    kb = sqlite3.connect((ROOT / "database" / "knowledge.db").as_uri() + "?mode=ro", uri=True)
    kb_ids = {r[0].split(":", 1)[1] for r in kb.execute("SELECT doc_id FROM documents WHERE source='mitre_attack'")}
    kb.close()
    mapping_targets_missing_in_kb = sorted({f for fams in TAXONOMY_V0.values() for f in fams if f not in kb_ids})
    rx_tactics = name_regex([t for t in tactics if t.lower() not in GENERIC_TACTIC_WORDS])
    rx_generic_tactic = name_regex(GENERIC_TACTIC_WORDS)
    rx_software = name_regex(software)
    rx_alias = name_regex(list(old.values()))

    rules, bad = {}, []
    for p in sorted(SIGMA.rglob("*.yml")):
        try:
            r = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace"))
        except yaml.YAMLError as ex:
            bad.append((str(p.relative_to(SIGMA)), str(ex)[:80]))
            continue
        if isinstance(r, dict) and "detection" in r and "title" in r and r.get("id"):
            rules[str(r["id"])] = (p, r)

    key_freq, nested_label_keys = Counter(), Counter()
    resid = {f: Counter() for f in ("title", "description", "logsource", "detection", "falsepositives")}
    resid_examples = defaultdict(list)
    mask_counts, items, hashes = Counter(), {}, defaultdict(list)
    tags_not_in_kb, label_words_after_mask = Counter(), Counter()
    samples = []
    for rid, (p, r) in rules.items():
        for k in r:
            key_freq[k] += 1
        for k, v in walk_keys(r):
            if k.startswith(("tags", "references", "related", "id")):
                continue
            if isinstance(v, str) and (SIGMA_TAG.match(v.strip()) or (TID.search(v) and k.startswith(("detection",)))):
                nested_label_keys[k] += 1
        text, fields, masks = serialize(r, rx_names, rx_tactics)
        mask_counts.update({k: 1 for k in masks})
        tags = [str(t) for t in (r.get("tags") or [])]
        techs = sorted({m.group(1).upper() for t in tags if (m := SIGMA_TAG.match(t))})
        for t in techs:
            if t not in kb_ids:
                tags_not_in_kb[t] += 1
        gold = sorted({lab for lab, fams in TAXONOMY_V0.items() for t in techs
                       for f in fams if t == f or t.startswith(f + ".") or revoked_by.get(t, "") == f or revoked_by.get(t, "").startswith(f + ".")})
        stem = p.stem.lower()
        checks = {
            "technique_id": lambda s: TID.findall(s), "attack_tag": lambda s: ATTACK_TAG.findall(s),
            "uuid": lambda s: UUID.findall(s), "url": lambda s: URL.findall(s),
            "own_rule_id": lambda s: [rid] if rid.lower() in s.lower() else [],
            "related_id": lambda s: [x["id"] for x in (r.get("related") or []) if isinstance(x, dict) and str(x.get("id", "")).lower() in s.lower()],
            "filename_stem": lambda s: [stem] if stem in s.lower() else [],
            "technique_name": lambda s: rx_names.findall(s), "revoked_alias": lambda s: rx_alias.findall(s),
            "tactic_name": lambda s: rx_tactics.findall(s), "generic_tactic_word": lambda s: rx_generic_tactic.findall(s),
            "attack_software_name": lambda s: rx_software.findall(s),
            "artefact_named_technique (unmasked by design)": lambda s: rx_exempt.findall(s),
        }
        for f, s in fields.items():
            for c, fn in checks.items():
                hits = fn(s)
                if hits:
                    resid[f][c] += 1
                    if len(resid_examples[f"{f}:{c}"]) < 4:
                        resid_examples[f"{f}:{c}"].append({"rule": p.name, "hits": sorted(set(map(str, hits)))[:5]})
        low = (fields["title"] + " " + fields["description"]).lower()
        lw = sorted({lab for lab, ws in LABEL_WORDS.items() if any(w in low for w in ws)})
        for lab in lw:
            label_words_after_mask[lab] += 1
        h = hashlib.sha256(text.encode("utf-8")).hexdigest()
        hashes[h].append(rid)
        items[rid] = {"path": str(p.relative_to(SIGMA)).replace("\\", "/"), "techs": techs, "gold": gold, "sha256": h,
                      "masked": sorted(masks), "label_words_in_title_or_desc": lw,
                      "tokens": flat_detection_tokens(r["detection"]), "logsource": fields["logsource"],
                      "norm_title": re.sub(r"[^a-z0-9]+", " ", str(r["title"]).lower()).strip(),
                      "related": [(str(x.get("id")), str(x.get("type"))) for x in (r.get("related") or []) if isinstance(x, dict) and x.get("id")]}
        if len(samples) < 6 and techs and masks:
            samples.append(f"=== {p.name} (gold={gold}, masks={dict(masks)}) sha256={h[:16]}\n{text}")

    ids = sorted(items)
    # --- families: transitive closure of `related` (incl. links through ids not present in this corpus)
    uf_rel = UF()
    dangling = Counter()
    rel_types = Counter()
    for rid in ids:
        uf_rel.find(rid)
        for oid, typ in items[rid]["related"]:
            rel_types[typ] += 1
            if oid not in items:
                dangling[typ] += 1
            uf_rel.union(rid, oid)
    rel_comps = [[i for i in c if i in items] for c in components(uf_rel, list(uf_rel.p))]
    rel_comps = [c for c in rel_comps if c]

    # --- near-duplicates: same logsource and (detection-token Jaccard >= 0.8, or identical normalized title, or identical input)
    nd_pairs, by_ls, sens = [], defaultdict(list), {0.5: [], 0.6: [], 0.7: []}
    for rid in ids:
        by_ls[items[rid]["logsource"]].append(rid)
    for ls, group in by_ls.items():
        for i, a in enumerate(group):
            ta = items[a]["tokens"]
            for b in group[i + 1:]:
                tb = items[b]["tokens"]
                if ta and tb:
                    j = len(ta & tb) / len(ta | tb)
                    for th in (0.5, 0.6, 0.7):
                        if j >= th:
                            sens[th].append((a, b))
                    if j >= JACCARD:
                        nd_pairs.append((a, b, f"detection_jaccard>={JACCARD}", round(j, 3)))
                        continue
                if items[a]["norm_title"] == items[b]["norm_title"]:
                    nd_pairs.append((a, b, "same_normalized_title", None))
    for h, rs in hashes.items():
        for b in rs[1:]:
            nd_pairs.append((rs[0], b, "identical_serialized_input", 1.0))

    uf = UF()
    for rid in ids:
        uf.find(rid)
    for rid in ids:
        for oid, _ in items[rid]["related"]:
            uf.union(rid, oid)
    for a, b, *_ in nd_pairs:
        uf.union(a, b)
    fam = [[i for i in c if i in items] for c in components(uf, list(uf.p))]
    fam = [c for c in fam if c]
    fam_of = {i: k for k, c in enumerate(fam) for i in c}
    # verification: transitivity / no edge crosses components
    edge_violations = sum(1 for rid in ids for oid, _ in items[rid]["related"] if oid in items and fam_of[rid] != fam_of[oid])
    edge_violations += sum(1 for a, b, *_ in nd_pairs if fam_of[a] != fam_of[b])

    # rev-2 proposal (same logsource + same technique family) for comparison: label-derived, measured to show its size
    uf2 = UF()
    for rid in ids:
        uf2.find(rid)
    key2 = defaultdict(list)
    for rid in ids:
        for t in items[rid]["techs"]:
            key2[(items[rid]["logsource"], t.split(".")[0])].append(rid)
    for rs in key2.values():
        for b in rs[1:]:
            uf2.union(rs[0], b)
    for c in fam:
        for b in c[1:]:
            uf2.union(c[0], b)
    rev2 = components(uf2, ids)

    sensitivity = {}
    for th, pairs in sens.items():
        u = UF()
        for rid in ids:
            u.find(rid)
        for c in fam:
            for b in c[1:]:
                u.union(c[0], b)
        for a, b in pairs:
            u.union(a, b)
        sensitivity[f"jaccard>={th}"] = {"edges": len(pairs), **size_stats(components(u, ids))}
    largest = sorted(fam, key=len, reverse=True)[:5]
    big = [{"size": len(c), "sample_paths": [items[i]["path"] for i in c[:6]],
            "gold_labels": dict(Counter(l for i in c for l in items[i]["gold"]).most_common(6))} for c in largest]

    # split feasibility per label: number of families containing the label
    lab_fams = defaultdict(set)
    for k, c in enumerate(fam):
        for i in c:
            for l in items[i]["gold"]:
                lab_fams[l].add(k)
    tagged = [i for i in ids if items[i]["techs"]]
    per_label = {l: {"rules": sum(1 for i in ids if l in items[i]["gold"]), "families": len(lab_fams.get(l, ()))} for l in TAXONOMY_V0}
    report = {
        "format": FORMAT, "sigma_release": (ROOT / "datasets/raw/sigma_core/version.txt").read_text(encoding="utf-8").strip().splitlines(),
        "rules_parsed": len(rules), "yaml_errors": len(bad), "rules_with_technique_tags": len(tagged),
        "rules_gold_unknown (tagged, no taxonomy label)": sum(1 for i in tagged if not items[i]["gold"]),
        "rules_untagged": len(ids) - len(tagged),
        "top_level_keys": dict(key_freq.most_common()),
        "nested_label_bearing_values_outside_removed_fields": dict(nested_label_keys),
        "residual_in_serialized_input (rules with >=1 hit, by field)": {f: dict(c) for f, c in resid.items()},
        "residual_examples": resid_examples,
        "masks_applied (rules)": dict(mask_counts),
        "label_words_in_masked_title_or_description (rules)": dict(label_words_after_mask),
        "rules_with_any_label_word_for_own_gold": sum(1 for i in ids if set(items[i]["gold"]) & set(items[i]["label_words_in_title_or_desc"])),
        "sigma_tags_not_in_ingested_kb": dict(tags_not_in_kb.most_common(20)),
        "revocations_for_missing_tags": {t: revoked_by.get(t) for t in tags_not_in_kb},
        "identical_serialized_inputs": sum(len(v) - 1 for v in hashes.values() if len(v) > 1),
        "related": {"links_by_type": dict(rel_types), "links_to_ids_not_in_corpus": dict(dangling),
                    "components_related_only": size_stats(rel_comps)},
        "near_duplicate_edges": dict(Counter(x[2] for x in nd_pairs)),
        "families_related_plus_near_duplicates": size_stats(fam),
        "family_edge_violations (must be 0)": edge_violations,
        "largest_families": big,
        "near_duplicate_threshold_sensitivity": sensitivity,
        "rev2_proposal_logsource_plus_technique_family (rejected)": size_stats(rev2),
        "mapping_targets_missing_in_kb": mapping_targets_missing_in_kb,
        "split_feasibility_per_label (families)": per_label,
    }
    (OUT / "e1_leakage_audit_v1.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    (OUT / "e1_serialized_samples_v1.txt").write_text("\n".join(samples), encoding="utf-8")
    json.dump(report, sys.stdout, indent=1, default=str)


if __name__ == "__main__":
    main()
