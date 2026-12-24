"""AGG-2.4 - indicators, patterns, red flags, explanation, evidence independence, M and the verdict.

Implements the FROZEN specification `docs/experiment_design_qwen_roles.md` §5.4, §5.5, §5.6, §5.7 and §5.11 (revision 4.5; section
SHA-256 in `FROZEN_SPEC_SHA256`), on top of the signed-off PROV-1.4 (`ProvenanceResult`) and CTX-1.5 (`ContextResult`) outputs,
which are authoritative and never recomputed. Its input stage applies the frozen taxonomy and support rules of §5.3 (frozen
separately, `TAXONOMY_SHA256`) to label PROPOSALS - from DL-2.0 (condition D0, not implemented yet) or from a model (C1-C4). No LLM
is ever consulted here: a proposal is a candidate, and only the deterministic support rules make it evidence.

What AGG decides (facts for COMP-1.5 and TRIAGE-2.4, which are not implemented yet): supported labels and failed calls (§5.3); the
indicators of §5.7 step 1 with their EP / OBS / BP (§5.1(5)); patterns P1, P1-spray, P1S, P4, P2, P3 (§5.4); red flags RF1-RF7 and
their coverage (§5.5); explanation (§5.7 step 2); independence (§5.6); M (§5.7 step 3); the verdict V1-V4 (§5.7 step 4); and the
visibility limitations and benign blockers it saw. It never decides compromise or triage.

Mandatory inherited obligations (docs/policy_implementation_notes.md §5 and §8):
  A-1 authentication patterns and the 5-9 U count only the records inside their own windows, never the whole PROV auth BI;
  A-2 each authentication pattern instance has its own root (`PAT:...`), never the PROV BI root;
  A-3 two same-key instances share their observable, so they never corroborate each other (I-1);
  C-1 FULL coverage explains nothing while `ExplanationScope.rf7_on_root` is true;
  C-2 case-3 candidates are never explained; whether M rests on them (V2) is decided here;
  C-3 `context_defect` is a context defect whatever the CTX result;
  C-4 RF6 roots come from `ContextResult.rf6_observables()`, counted once with TI and RF4 per destination (I-3);
  C-5 every NOT_COVERING vendor list is a reference-data visibility limitation, whatever its sub-label;
  C-6 V3b needs `inventory_complete(...)` (gap-aware) and the other V3b conditions.

Interpretations where §5.3-§5.7 are silent, and the owner-approved decisions of the AGG-2.4 correction pass (D-1..D-7, Q1-Q8,
AMB-1..AMB-7, U-1..U-5, T-1; docs/policy_implementation_notes.md §9). Each entry is tagged - there is NO universal fail-closed
claim:  [FC] fails closed (the doubtful case can only remove a benign route or an M);  [APPROVED] an explicit owner decision or
convention;  [LIM] a documented limitation (a residual false-positive or false-negative class that is NOT closed).
  AI-1  [APPROVED D-5, Q7] One indicator per support GROUP: a group's label is supported on each of the group's PROV BIs where its
        rule holds, and the group's supporting BIs form ONE indicator. `roots` (every supporting BI's provenance root) is
        authoritative for explanation, independence and the V2 exclusions; `root` is only a deterministic primary/display value
        (the first process-start root, else the first sorted root). Records without a BI support nothing.
  AI-2  [FC D-3, Q6] Support rules read only PROV-modelled fields and the plain or decoded command (longest decodable prefix, §5.11).
        A frozen alternative PROV cannot evaluate (UNEVALUABLE_EVENTS: 4720; 4728/4732/4756; 1102/104; 5861; and a type-3 logon
        followed within 60 s by a 7045/4697 install, whose "same source" the install record does not carry) makes an otherwise
        unsupported label UNEVALUABLE when the group holds such a record: not support, not counted as unsupported, a visibility
        limitation and a benign blocker. [LIM] unlabelled unmodelled records remain a §5.11 limitation; 4672 is "never" support.
  AI-3  [APPROVED D-4] credential_dumping (b): the frozen text names no allow-list and none is available, so "non-allow-listed" is
        NOT verified: `s1_allow_list="unavailable"` plus a non-blocking `reference_data_unavailable` limitation (frozen benchmark
        verdicts are preserved; this is not a claim of proven malice). (c) needs an (a)/(b) basis of the same process.
  AI-4  [FC D-6, Q8] P1-spray: each instance is anchored only by an accepted brute_force_authentication proposal whose
        (de-duplicated) records intersect THAT instance's failures, and the §5.3 threshold (>= 5 failures in 10 min) is evaluated on
        that instance. A label is unsupported only if no BI and no spray instance supports it. Single-key P1 is unchanged.
  AI-5  [FC] Window instances (P1, P1-spray, 5-9 U): greedy in record order - from each unused failure, the unused failures within
        the next 10 min form an instance if they reach the threshold. Instances never share a record (A-1, A-2).
  AI-6  [FC] Authentication indicators have no explanation route: §5.7 step 2 explains only through a FULL-covered PROCESS START.
        A FULL authentication coverage from CTX is reported, not used.
  AI-7  [APPROVED D-1, Q4, AMB-4, AMB-5, U-2, U-5] I-1/I-5 pairs. "Shared command text": the same command record, or a descendant's
        whole command text inside an ancestor's command. "Entailed consequence": an artifact of one item named by the other's
        command, where the artifact belongs to that command's process or a CI-8 descendant (or a host-level task/service BI created
        on that host after the naming command); and a flow whose attributed proxy record confirms a transfer (2xx, bytes > 0) of
        the EXACT absolute URL named in the command's raw or FULLY decoded text (scheme and host case-insensitive, the rest exact,
        whole token), when the flow's process is the command's process or a CI-8 descendant. The same exact URL WITHOUT verified
        lineage (CI-8 fails, another host, or the URL only in the decodable prefix of a partially decodable command) is
        `independence_unresolved`: never corroboration, never a consequence; a visibility limitation for EVERY unresolved pair
        evaluated by the V1 or V2 pass (both evaluate all eligible pairs, AI-14), and a benign blocker when M is not established
        (it would then decide M). A pair evaluated only by the diagnostic pass stays diagnostic data (`v2_rejected_candidate`):
        no limitation, no blocker (F3, G-2). I-2/I-4 pairs are not affected. A path merely referenced by another process's command is causal only (M-7).
        [LIM] literal entailment: an environment-variable output path or a benign updater's own download stays independent (no
        expansion, no path equivalence, no hostname-to-IP or DNS inference, no inference from PID, GUID, identity or time alone).
  AI-8  [FC] External-external pairs (two TI units) never corroborate (I-4). A TI unit is the BI its matches are about: the flow of
        an ipv4 match, the flow carrying the tied transfer of a sha256 match (I-4).
  AI-9  [APPROVED D-2, D-7, Q1-Q3, AMB-6] M is V1 when it can be established without any case-3 item (unchanged). The V2 pass
        excludes AU-derived items (on an AU root, or on the AU's case-2 BIs) and items sharing a record with an uncovered red flag
        rooted at an AU (the record that defeated the AU's explanation); only an S2 about the AU's own destination or content is
        exempt (§5.2.4(3)): `qualifying_s2` = an S2 on a `network_flow` or `file_hash` BI of an AU process (F4; no other BI kind,
        never TI-U). A failed V2 attempt is kept in `m.v2_rejected_candidate` - diagnostic only, NEVER M. Case-3 linkage:
        S2 through the AU's case-2 and case-3 BIs; TI-U / TI-unverified through case-3 BIs only. A scope with RF7 on its root is
        not a FULL-covered action (C-1).
  AI-10 [APPROVED F-5, Q5, AMB-1..AMB-3, U-1, U-3, T-1] Destination classification public / non_public / unknown. IPv4: public
        outside 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/4, 240/4 (RFC 5737 stands in for public, AS-3).
        IPv6: longest-prefix match over the static IANA snapshot IPV6_REGISTRY_SNAPSHOT (raw files in
        evaluation/reference/iana_ipv6_20261214/), with the approved non-public overlays; IPv4-mapped and 64:ff9b::/96 by the
        embedded IPv4. Unparseable -> unknown. "public" is a registry attribute, NOT proof of reachability. An unknown destination
        never creates RF4 or P3; it is a visibility limitation, and a benign blocker when a public classification would raise an
        uncovered RF4 or form P3. [LIM] IANA allocations after the snapshot classify unknown (never public).
  AI-11 [FC] User-writable path: under \\Users\\, \\ProgramData\\, \\Windows\\Temp\\, \\Temp\\, \\PerfLogs\\ or \\$Recycle.Bin\\.
  AI-12 [FC] "A context defect on a record used here": a change-record coverage with `context_defect` and a result other than
        UNRELATED, or any defective / contested non-change context record (C-3).
  AI-13 [FC] The activity for gaps and V3b: every kept non-context record with a host and time; V3b needs a complete inventory for
        every such host over that host's [first, last] record time.
  AI-14 [APPROVED F1] M paths. The V1 and V2 passes are EXHAUSTIVE: every unexplained S, every unexplained M-establishing pattern
        and every eligible pair is evaluated, also after a first path is found. `m.paths` (MPath) is the AUTHORITATIVE complete
        inventory of the paths of the pass that established M (rule, constituents and their kinds and roots, case-3 linkage, and
        AGG's independence decision for a pair), in the frozen rule order; COMP-1.5 consumes it and never re-evaluates
        independence. `m.rule` / `m.constituents` are kept as legacy fields equal to paths[0]; they are NOT a complete enumeration.
        Verdict semantics are unchanged: the V2 pass runs only when the V1 pass finds no path (Q2), so a V1 result lists only
        V1-pass paths (no case-3 item, §5.7 V1) and a V2 result only V2-pass paths. The diagnostic pass never yields a path.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from itertools import combinations
from typing import Literal, Optional

from pydantic import BaseModel, Field, model_validator

from aegis.evaluation.evidence_policy.ctx import ContextResult, descendants, executed_content, vendor_list_mitigates
from aegis.evaluation.evidence_policy.prov import (CREATION_KINDS, F_REGISTRY_KEY, F_SERVICE_NAME, F_TASK_NAME, BehaviourInstance,
                                                    ProvenanceResult, appears_literally, command_text, content_hash_tie,
                                                    credential_store_access, longest_decodable_prefix, ordering_key, record_kind,
                                                    transfer_confirmations, validated_lsass_dump)
from aegis.security.process_analysis import _ENC, LOLBINS, OFFICE, SHELLS, base_name
from aegis.security.schemas import NormalizedEvent

POLICY_ID = "AGG-2.4"
FROZEN_SPEC_SHA256 = "be7a8dbdd4aecaf9154a42576a5d1c096638404ee33fd1408165e6a7efddeceb"
TAXONOMY_SHA256 = "bca63aa6b492f1062855ea209298a29a15cf2e1364437f3fdc2da686da646567"   # canonical JSON of the 21 labels

MALICIOUS_INDICATIVE = ("brute_force_authentication", "credential_dumping", "obfuscated_command", "command_interpreter_execution",
                        "ingress_tool_transfer", "scheduled_task_persistence", "local_account_creation",
                        "account_privilege_change", "remote_service_lateral_movement", "registry_run_key_persistence",
                        "service_creation", "log_clearing_or_defense_impairment", "signed_binary_proxy_execution",
                        "wmi_execution", "malicious_document_execution", "known_malicious_indicator")
BENIGN_INDICATIVE = ("trusted_signed_software", "sanctioned_admin_activity", "normal_user_activity")
NON_COMMITTAL = ("unknown_behaviour", "insufficient_information")
TAXONOMY = {"malicious_indicative": list(MALICIOUS_INDICATIVE), "benign_indicative": list(BENIGN_INDICATIVE),
            "non_committal": list(NON_COMMITTAL)}
ALL_LABELS = frozenset(MALICIOUS_INDICATIVE + BENIGN_INDICATIVE + NON_COMMITTAL)
PERSISTENCE_LABELS = frozenset({"scheduled_task_persistence", "registry_run_key_persistence", "service_creation"})
NO_WEIGHT = frozenset({"command_interpreter_execution", "known_malicious_indicator"})   # anchor only; restates TI (D-11, I-6)
MAX_LABELS = 3

# thresholds (every threshold is a DC of the frozen design)
BF_WINDOW = timedelta(minutes=10)
BF_U_MIN, P1_MIN, SPRAY_MIN_ACCOUNTS = 5, 10, 5
P1S_WINDOW = timedelta(minutes=30)
P4_WINDOW = timedelta(minutes=30)
P2_FLOW_WINDOW = timedelta(seconds=60)
P3_WINDOW = timedelta(minutes=5)
LATERAL_WINDOW = timedelta(seconds=60)
FAILURE_SUBSTATUS = frozenset({"0xc000006a", "0xc0000064"})
LSASS = "lsass.exe"
PROCESS_VM_READ = 0x0010
INTERPRETERS = frozenset(SHELLS)
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                                                         "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
                                                         "240.0.0.0/4"))

# AI-2 / D-3: frozen §5.3 alternatives whose evidence PROV does not model (explicit per-label table, Q6)
UNEVALUABLE_EVENTS: dict[str, tuple[int, ...]] = {"local_account_creation": (4720,), "account_privilege_change": (4728, 4732, 4756),
                                                  "log_clearing_or_defense_impairment": (1102, 104), "wmi_execution": (5861,)}
SERVICE_INSTALL_EVENTS = (7045, 4697)          # remote_service_lateral_movement: "... from the same source" is not evaluable

# AI-10 / F-5: static IANA IPv6 registry snapshot (U-1, one-time approved retrieval; T-1: raw files kept byte-for-byte in
# evaluation/reference/iana_ipv6_20261214/). No runtime network access and no update mechanism: a refresh needs a new version,
# a new digest and owner approval. Entries are DERIVED from the raw XML (tests re-derive them independently):
#   special registry       -> public iff global == True and destination == True; False / N/A / empty -> unknown (U-3)
#   unicast assignments    -> public iff status == ALLOCATED and description is an RIR; otherwise unknown
#   address-space registry -> unknown (2000::/3 included: space not listed in the assignments is reserved by IANA)
#   approved overlays      -> the 10 non-public prefixes of Q5/AMB-3; ::ffff:0:0/96 and 64:ff9b::/96 classify by the embedded IPv4
# Longest prefix wins; equal prefixes: approved overlay > special registry > unicast assignments > address space.
# IANA "Globally Reachable" is a registry attribute (forwardable beyond an administrative domain), not proof that an address is
# reachable, assigned or announced in any particular network.
IPV6_REGISTRY_VERSION = "AEGIS-IPV6-REG-1"
IPV6_REGISTRY_DIGEST = "aa86da35cf42cb6ff94aad524f916932b643f5f5f9ef7574c25f6703ec6d94f0"   # sha256 of the canonical JSON entries
IPV6_REGISTRY_ENTRIES: tuple[tuple[str, str, str], ...] = (
    ("::/8", "unknown", "ipv6-address-space"),
    ("::/128", "non_public", "approved:Q5/AMB-3"),
    ("::1/128", "non_public", "approved:Q5/AMB-3"),
    ("::ffff:0.0.0.0/96", "embedded_ipv4", "approved:Q5"),
    ("64:ff9b::/96", "embedded_ipv4", "approved:Q5"),
    ("64:ff9b:1::/48", "non_public", "approved:Q5/AMB-3"),
    ("100::/8", "unknown", "ipv6-address-space"),
    ("100::/64", "non_public", "approved:Q5/AMB-3"),
    ("100:0:0:1::/64", "unknown", "iana-ipv6-special-registry"),
    ("200::/7", "unknown", "ipv6-address-space"),
    ("400::/6", "unknown", "ipv6-address-space"),
    ("800::/5", "unknown", "ipv6-address-space"),
    ("1000::/4", "unknown", "ipv6-address-space"),
    ("2000::/3", "unknown", "ipv6-address-space"),
    ("2001::/23", "unknown", "iana-ipv6-special-registry"),
    ("2001::/32", "unknown", "iana-ipv6-special-registry"),
    ("2001:1::1/128", "public", "iana-ipv6-special-registry"),
    ("2001:1::2/128", "public", "iana-ipv6-special-registry"),
    ("2001:1::3/128", "public", "iana-ipv6-special-registry"),
    ("2001:2::/48", "unknown", "iana-ipv6-special-registry"),
    ("2001:3::/32", "public", "iana-ipv6-special-registry"),
    ("2001:4:112::/48", "public", "iana-ipv6-special-registry"),
    ("2001:10::/28", "unknown", "iana-ipv6-special-registry"),
    ("2001:20::/28", "public", "iana-ipv6-special-registry"),
    ("2001:30::/28", "public", "iana-ipv6-special-registry"),
    ("2001:200::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:400::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:600::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:800::/22", "public", "ipv6-unicast-address-assignments"),
    ("2001:c00::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:db8::/32", "non_public", "approved:Q5/AMB-3"),
    ("2001:e00::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:1200::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:1400::/22", "public", "ipv6-unicast-address-assignments"),
    ("2001:1800::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:1a00::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:1c00::/22", "public", "ipv6-unicast-address-assignments"),
    ("2001:2000::/19", "public", "ipv6-unicast-address-assignments"),
    ("2001:4000::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:4200::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:4400::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:4600::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:4800::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:4a00::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:4c00::/23", "public", "ipv6-unicast-address-assignments"),
    ("2001:5000::/20", "public", "ipv6-unicast-address-assignments"),
    ("2001:8000::/19", "public", "ipv6-unicast-address-assignments"),
    ("2001:a000::/20", "public", "ipv6-unicast-address-assignments"),
    ("2001:b000::/20", "public", "ipv6-unicast-address-assignments"),
    ("2002::/16", "unknown", "iana-ipv6-special-registry"),
    ("2003::/18", "public", "ipv6-unicast-address-assignments"),
    ("2400::/12", "public", "ipv6-unicast-address-assignments"),
    ("2410::/12", "public", "ipv6-unicast-address-assignments"),
    ("2600::/12", "public", "ipv6-unicast-address-assignments"),
    ("2610::/23", "public", "ipv6-unicast-address-assignments"),
    ("2620::/23", "public", "ipv6-unicast-address-assignments"),
    ("2620:4f:8000::/48", "public", "iana-ipv6-special-registry"),
    ("2630::/12", "public", "ipv6-unicast-address-assignments"),
    ("2800::/12", "public", "ipv6-unicast-address-assignments"),
    ("2a00::/12", "public", "ipv6-unicast-address-assignments"),
    ("2a10::/12", "public", "ipv6-unicast-address-assignments"),
    ("2c00::/12", "public", "ipv6-unicast-address-assignments"),
    ("2d00::/8", "unknown", "ipv6-unicast-address-assignments"),
    ("2e00::/7", "unknown", "ipv6-unicast-address-assignments"),
    ("3000::/5", "unknown", "ipv6-unicast-address-assignments"),
    ("3800::/6", "unknown", "ipv6-unicast-address-assignments"),
    ("3c00::/7", "unknown", "ipv6-unicast-address-assignments"),
    ("3e00::/8", "unknown", "ipv6-unicast-address-assignments"),
    ("3f00::/9", "unknown", "ipv6-unicast-address-assignments"),
    ("3f80::/10", "unknown", "ipv6-unicast-address-assignments"),
    ("3fc0::/11", "unknown", "ipv6-unicast-address-assignments"),
    ("3fe0::/12", "unknown", "ipv6-unicast-address-assignments"),
    ("3ff0::/13", "unknown", "ipv6-unicast-address-assignments"),
    ("3ff8::/14", "unknown", "ipv6-unicast-address-assignments"),
    ("3ffc::/15", "unknown", "ipv6-unicast-address-assignments"),
    ("3ffe::/16", "unknown", "ipv6-unicast-address-assignments"),
    ("3fff::/20", "non_public", "approved:Q5/AMB-3"),
    ("4000::/3", "unknown", "ipv6-address-space"),
    ("5f00::/16", "unknown", "iana-ipv6-special-registry"),
    ("6000::/3", "unknown", "ipv6-address-space"),
    ("8000::/3", "unknown", "ipv6-address-space"),
    ("a000::/3", "unknown", "ipv6-address-space"),
    ("c000::/3", "unknown", "ipv6-address-space"),
    ("e000::/4", "unknown", "ipv6-address-space"),
    ("f000::/5", "unknown", "ipv6-address-space"),
    ("f800::/6", "unknown", "ipv6-address-space"),
    ("fc00::/7", "non_public", "approved:Q5/AMB-3"),
    ("fe00::/9", "unknown", "ipv6-address-space"),
    ("fe80::/10", "non_public", "approved:Q5/AMB-3"),
    ("fec0::/10", "non_public", "approved:Q5/AMB-3"),
    ("ff00::/8", "non_public", "approved:Q5/AMB-3"),
)
IPV6_REGISTRY_SNAPSHOT = {
    "version": IPV6_REGISTRY_VERSION,
    "retrieved_utc": {"start": "2026-12-14T11:31:04Z", "end": "2026-12-14T11:31:08Z"},
    "retrieval": "one-time, read-only, owner-approved (U-1); official machine-readable XML; one HTTPS GET per registry",
    "reference_dir": "evaluation/reference/iana_ipv6_20261214",
    "sources": {
        "ipv6-address-space": {
            "url": "https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space.xml",
            "file": "ipv6-address-space.xml", "updated": "2025-10-23", "records": 20, "bytes": 6956,
            "sha256": "15481d1e549b481f3bd0321c5cd2c0327a00cbd3d5a6fc35fc7b53b51e70b1cb",
            "fields": ["record/prefix", "record/description"]},
        "ipv6-unicast-address-assignments": {
            "url": "https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.xml",
            "file": "ipv6-unicast-address-assignments.xml", "updated": "2025-10-10", "records": 51, "bytes": 16013,
            "sha256": "22f9a545e020ea6b9adea9ea0276f3157e32c838682459a45bfe7760de0aefc3",
            "fields": ["record/prefix", "record/description", "record/status"]},
        "iana-ipv6-special-registry": {
            "url": "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xml",
            "file": "iana-ipv6-special-registry.xml", "updated": "2025-10-09", "records": 25, "bytes": 13447,
            "sha256": "660acf0201b462b8d820605ba1cb20c4ed216acd883ee4a55a17453d73d4c3aa",
            "fields": ["record/address", "record/destination", "record/global"]},
    },
    "rir_descriptions": ["AFRINIC", "APNIC", "ARIN", "LACNIC", "RIPE NCC"],
    "approved_non_public": ["::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
                            "2001:db8::/32", "3fff::/20"],
    "approved_embedded_ipv4": ["::ffff:0:0/96", "64:ff9b::/96"],
    "entries": 91,
    "entries_sha256": IPV6_REGISTRY_DIGEST,
}
_IPV6_TABLE = sorted(((ipaddress.IPv6Network(p), cls) for p, cls, _src in IPV6_REGISTRY_ENTRIES),
                     key=lambda x: (-x[0].prefixlen, int(x[0].network_address)))      # longest prefix first
SCRIPT_EXE_EXT = (".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".cpl", ".sys", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
                  ".vbe", ".js", ".jse", ".wsf", ".hta")

# command features, matched on the case-folded plain + decoded text (prov.command_text)
RX_DOWNLOAD = re.compile(r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|"
                         r"net\.webclient|start-bitstransfer|\bbitsadmin(?:\.exe)?\b[^|&;]*/transfer|"
                         r"\bcertutil(?:\.exe)?\b[^|&;]*-urlcache|\b(?:curl|wget)(?:\.exe)?\s[^|&;]*(?:https?|ftp)://")
RX_EXECUTE = re.compile(r"\biex\b|invoke-expression|start-process|\bsaps\b|invoke-item|"
                        r"(?:^|[\s;(|])&\s*['\"(]?\s*(?:[a-z]:\\|\$|\.\\)|(?:^|[\s;])\.\s+['\"]?(?:[a-z]:\\|\$)|"
                        r"\brundll32\b|\bregsvr32\b|\bcmd(?:\.exe)?\s+/c\s+['\"]?[a-z]:\\")
RX_HIDDEN = re.compile(r"(?:^|\s)-w(?:i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?\s+hidden\b")
RX_URL_HOST = re.compile(r"https?://([^/\s'\"<>:\\]+)")
RX_DUMP = (re.compile(r"\bprocdump(?:64)?(?:\.exe)?\b.*\blsass\b"), re.compile(r"\bcomsvcs(?:\.dll)?\b.*\bminidump\b"),
           re.compile(r"sekurlsa::"), re.compile(r"\bntdsutil(?:\.exe)?\b.*\bifm\b"),
           re.compile(r"\breg(?:\.exe)?\s+save\s+['\"]?(?:hklm|hkey_local_machine)\\(?:sam|security)\b"))
RX_TASK_CREATE = re.compile(r"\bschtasks(?:\.exe)?\b.*\s/create\b")
RX_LOCAL_ACCOUNT = re.compile(r"\bnet1?(?:\.exe)?\s+user\b.*\s/add\b|\bnew-localuser\b")
RX_PRIV_CHANGE = re.compile(r"\bnet1?(?:\.exe)?\s+localgroup\b.*\s/add\b|\badd-localgroupmember\b")
RX_RUN_KEY_CMD = re.compile(r"\breg(?:\.exe)?\s+add\b.*\\currentversion\\run(?:once)?\b")
RX_RUN_KEY = re.compile(r"\\currentversion\\run(?:once)?(?:\\|$)")
RX_SERVICE_CMD = re.compile(r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?create\b|\bnew-service\b")
RX_LOG_CLEAR = re.compile(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bclear-eventlog\b|\bset-mppreference\b.*\s-disable\w*|"
                          r"\b(?:sc|net1?)(?:\.exe)?\s+stop\s+windefend\b|\bstop-service\b.*\bwindefend\b|"
                          r"\bsc(?:\.exe)?\s+config\s+windefend\b.*\bstart=\s*disabled|\bset-service\b.*\bwindefend\b.*\bdisabled\b")
RX_WMI_CMD = re.compile(r"\bwmic(?:\.exe)?\b.*\bprocess\s+call\s+create\b|\binvoke-wmimethod\b.*\bwin32_process\b.*\bcreate\b")
RX_REMOTE_TARGET = re.compile(r"https?://|ftp://|\\\\[a-z0-9_.-]+\\")
RX_USER_WRITABLE = re.compile(r"[a-z]:\\(?:users|programdata|windows\\temp|temp|perflogs|\$recycle\.bin)\\")
RX_TASK_FILE = re.compile(r"\\windows\\system32\\tasks\\")
RX_TASKCACHE = re.compile(r"\\schedule\\taskcache\\")

Verdict = Literal["malicious", "conflicting", "benign", "insufficient_evidence"]
IndicatorKind = Literal["S1", "S2", "P1", "P1-spray", "P1S", "P4", "P2", "P3", "U", "U-bruteforce", "TI-U", "TI-unverified"]
Tier = Literal["S", "M_pattern", "SP", "U", "non_contributing"]


# ============================================================================================ input and output models
class GroupProposal(BaseModel):
    """One labelling call: the labels proposed for one telemetry group (its records). `schema_valid=False` means the call failed
    or its output was schema-invalid."""
    group_id: str
    event_uids: list[str]
    labels: list[str] = Field(default_factory=list)
    schema_valid: bool = True


class GroupOutcome(BaseModel):
    group_id: str
    bi_ids: list[str]
    failed_call: bool
    reason: str = ""
    accepted_labels: list[str] = Field(default_factory=list)       # labels that passed the call-level rules of §5.3


class LabelDecision(BaseModel):
    group_id: str
    bi_id: str
    label: str
    supported: bool
    basis: Optional[str] = None
    reason: str = ""
    evaluable: bool = True                                         # False: the frozen alternative cannot be evaluated (AI-2, D-3)


class Indicator(BaseModel):
    indicator_id: str
    kind: IndicatorKind
    tier: Tier
    evidence_provenance: Literal["local", "external"]
    root: Optional[str]                                            # PRIMARY behaviour root, display/compatibility only (Q7)
    roots: list[str] = Field(default_factory=list)                 # AUTHORITATIVE behaviour roots (AI-1, D-5, Q7); [] if external
    observables: list[str]
    record_uids: list[str]
    command_record_uids: list[str] = Field(default_factory=list)  # creation records whose command text it derives from
    bi_ids: list[str] = Field(default_factory=list)
    process_keys: list[str] = Field(default_factory=list)
    anchored: bool = True
    labels: list[str] = Field(default_factory=list)
    s1_bases: list[str] = Field(default_factory=list)              # credential_dumping basis a / b / c (decides compromise only)
    ti_record_uids: list[str] = Field(default_factory=list)
    known_malicious_content: bool = False                          # S2 on a tied hash of transferred content
    edr_dependent: bool = False
    subsumed_by: Optional[str] = None                              # anchor label indicator that is part of a pattern
    explained: bool = False
    explanation: list[str] = Field(default_factory=list)
    unexplained_reason: str = ""
    case3_linked_to: list[str] = Field(default_factory=list)       # AU process keys this item is case-3 activity of
    group_id: Optional[str] = None                                 # label indicators: the support group (AI-1, D-5)
    group_bi_ids: list[str] = Field(default_factory=list)          # every BI of that group (traceability)
    bases: dict[str, dict[str, str]] = Field(default_factory=dict)  # supporting BI -> supported label -> basis
    s1_allow_list: Optional[Literal["unavailable"]] = None         # AI-3/D-4: allow-list membership NOT verified
    detail: str = ""


class RedFlag(BaseModel):
    rf_id: str
    rf: Literal["RF1", "RF2", "RF3", "RF4", "RF5", "RF6", "RF7"]
    root: str
    observable: str
    record_uids: list[str]
    command_record_uids: list[str] = Field(default_factory=list)
    bi_ids: list[str] = Field(default_factory=list)
    process_key: Optional[str] = None
    anchored: bool = True
    covered: bool = False
    coverage: list[str] = Field(default_factory=list)
    counts_for_m: bool = True                                      # False when I-3 gives the destination's count to another item
    suppressed_by: Optional[str] = None
    case3_linked_to: list[str] = Field(default_factory=list)
    detail: str = ""


MRule = Literal["unexplained_S", "unexplained_M_pattern", "two_independent_contributing", "contributing_plus_rf"]


class PairDecision(BaseModel):
    """One §5.6 pair decision. `status` is authoritative; `independent` is kept for compatibility and always equals
    (status == "independent"). "unresolved" (AI-7, D-1/U-2/U-5) is neither corroboration nor a proven consequence. `evidence`
    names the command record, proxy record, flow BI and URL behind a URL consequence or an unresolved pair."""
    a: str
    b: str
    status: Literal["independent", "not_independent", "unresolved"]
    independent: bool
    rule: str
    reason: str
    evidence: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _status_agrees(self) -> "PairDecision":
        if self.independent != (self.status == "independent"):
            raise ValueError("PairDecision.independent must equal (status == 'independent')")
        return self


PAIR_RULES = ("two_independent_contributing", "contributing_plus_rf")


class MPath(BaseModel):
    """One M-establishing path of §5.7 step 3 (AI-14, F1). `MAssessment.paths` is the AUTHORITATIVE, COMPLETE inventory of the
    paths of the pass that established M: every unexplained S, every unexplained M-establishing pattern and every independent
    pair, each pair decided exhaustively by AGG (§5.6). COMP-1.5 derives a compromise level per path from it (the highest level
    over all paths, §5.8) and never re-evaluates independence. The legacy `MAssessment.rule` / `constituents` are paths[0] (the
    first path in the frozen rule order) and are NOT a complete enumeration of the M-establishing paths."""
    path_id: str                                                   # "<rule>:<constituent>[+<constituent>]" (deterministic)
    rule: MRule
    evaluation_pass: Literal["V1", "V2"]                           # never the diagnostic pass (Q1, G-2)
    constituents: list[str]                                        # indicator ids / red-flag ids (AggResult.indicator(), red_flags)
    constituent_kinds: list[str]                                   # aligned with constituents: indicator kind or RF kind
    constituent_roots: dict[str, list[str]]                        # constituent -> authoritative roots ([] for a TI unit)
    roots: list[str]                                               # union of constituent_roots (G-1: "on PI-D's root")
    case3_linked_to: list[str] = Field(default_factory=list)       # AU process keys any constituent is case-3 activity of
    independence: Optional[PairDecision] = None                    # pair paths only: AGG's authoritative §5.6 decision

    @model_validator(mode="after")
    def _shape(self) -> "MPath":
        pair = self.rule in PAIR_RULES
        if len(self.constituents) != (2 if pair else 1) or len(self.constituent_kinds) != len(self.constituents) \
                or list(self.constituent_roots) != self.constituents:
            raise ValueError("MPath constituents do not match its rule")
        if pair != (self.independence is not None):
            raise ValueError("a pair path carries its independence decision; a single-item path carries none")
        if pair and (self.independence.status != "independent" or [self.independence.a, self.independence.b] != self.constituents):
            raise ValueError("a pair path needs an INDEPENDENT decision about exactly its two constituents")
        return self


class V2RejectedCandidate(BaseModel):
    """Q1 / AI-9: the M that would have been established on case-3 activity if AU-derived evidence (or a record that defeated the
    AU's explanation) were admitted. DIAGNOSTIC ONLY - it is never M, never an `MPath`, never a visibility limitation or a benign
    blocker; COMP-1.5 and TRIAGE-2.4 must never consume it (G-2, F3). `pairs` are the diagnostic pass's own pair decisions."""
    rule: MRule
    constituents: list[str]
    excluded: list[str]                                            # "<item id>: <reason>" for every V2-pass exclusion
    pairs: list[PairDecision] = Field(default_factory=list)


class MAssessment(BaseModel):
    established: bool = False
    rule: Optional[MRule] = None                                   # legacy: paths[0].rule (first path in the frozen rule order)
    constituents: list[str] = Field(default_factory=list)          # legacy: paths[0].constituents - NOT a complete enumeration
    case3_linked: bool = False
    linked_au_process_keys: list[str] = Field(default_factory=list)
    paths: list["MPath"] = Field(default_factory=list)             # AUTHORITATIVE complete path inventory for COMP-1.5 (AI-14)
    pairs: list[PairDecision] = Field(default_factory=list)        # every pair decision of the V1 / V2 passes (exhaustive)
    v2_rejected_candidate: Optional[V2RejectedCandidate] = None    # Q1: diagnostic only, never M


class VisibilityLimitation(BaseModel):
    kind: Literal["telemetry_gap", "not_fully_decodable_command", "reference_data_not_covering", "context_defect",
                  "unevaluable_support_rule", "reference_data_unavailable", "destination_unclassified", "independence_unresolved"]
    record_uids: list[str]
    detail: str = ""


class AggResult(BaseModel):
    policy: str = POLICY_ID
    groups: list[GroupOutcome] = Field(default_factory=list)
    label_decisions: list[LabelDecision] = Field(default_factory=list)
    unsupported_label_count: int = 0
    unevaluable_label_count: int = 0                               # AI-2 / D-3: never counted as unsupported
    failed_call_count: int = 0
    ipv6_registry_version: str = IPV6_REGISTRY_VERSION             # AI-10: the snapshot every IPv6 classification used
    indicators: list[Indicator] = Field(default_factory=list)
    red_flags: list[RedFlag] = Field(default_factory=list)
    m: MAssessment = Field(default_factory=MAssessment)
    verdict: Verdict
    verdict_rule: Literal["V1", "V2", "V3", "V4"]
    benign_route: Optional[Literal["V3a", "V3b"]] = None
    benign_blockers: list[str] = Field(default_factory=list)
    visibility_limitations: list[VisibilityLimitation] = Field(default_factory=list)
    context_defects: list[str] = Field(default_factory=list)
    authentication_coverage_not_used: list[str] = Field(default_factory=list)   # AI-6

    def indicator(self, indicator_id: str) -> Indicator:
        return next(i for i in self.indicators if i.indicator_id == indicator_id)

    def of_kind(self, kind: str) -> list[Indicator]:
        return [i for i in self.indicators if i.kind == kind]

    def uncovered_rf(self) -> list[RedFlag]:
        return [r for r in self.red_flags if not r.covered]

    def uncovered_rf_roots(self) -> list[str]:
        """Counting unit for triage (D-16): distinct roots carrying >= 1 uncovered RF."""
        return sorted({r.root for r in self.red_flags if not r.covered})


# ============================================================================================ helpers
def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:12]


def _canon_ipv4(v) -> Optional[str]:
    try:
        return str(ipaddress.IPv4Address(str(v).strip()))
    except (ipaddress.AddressValueError, ValueError):
        return None


DestinationClass = Literal["public", "non_public", "unknown"]


def classify_destination(v) -> DestinationClass:
    """AI-10 (F-5, Q5, AMB-1..AMB-3, U-3): IPv4 by the unchanged PRIVATE_NETS rule (RFC 5737 stands in for public); IPv6 by
    longest-prefix match over IPV6_REGISTRY_ENTRIES (IPv4-mapped and 64:ff9b::/96 by the embedded IPv4); anything that does not
    parse -> unknown. Deterministic: explicit tables only, never `ipaddress.is_global`."""
    s = "" if v is None else str(v).strip()
    if not s:
        return "unknown"
    if ":" not in s:
        try:
            a4 = ipaddress.IPv4Address(s)
        except (ipaddress.AddressValueError, ValueError):
            return "unknown"
        return "non_public" if any(a4 in n for n in PRIVATE_NETS) else "public"
    try:
        a6 = ipaddress.IPv6Address(s.split("%", 1)[0])
    except (ipaddress.AddressValueError, ValueError):
        return "unknown"
    for net, cls in _IPV6_TABLE:
        if a6 in net:
            if cls == "embedded_ipv4":
                return classify_destination(str(ipaddress.IPv4Address(int(a6) & 0xFFFFFFFF)))
            return cls                                             # type: ignore[return-value]
    return "unknown"


def is_public(ip) -> bool:
    """AI-10: only a `public` classification is public; `unknown` is never public (and never non-public evidence)."""
    return classify_destination(ip) == "public"


RX_ABS_URL = re.compile(r"^([a-z][a-z0-9+.\-]*://[^/?#\s]+)(\S*)$", re.IGNORECASE)
URL_LEFT_END = frozenset(" \t\r\n'\"`(),;|<>=")
URL_RIGHT_END = URL_LEFT_END - {"="}


def _url_in_text(url, text: Optional[str]) -> bool:
    """AI-7 (D-1, Q4): the EXACT absolute URL appears in the text as a whole token - scheme and host compared case-insensitively,
    path, query and fragment byte-exact. No normalisation, no decoding, no redirect, hostname or DNS inference."""
    m = RX_ABS_URL.match(str(url or ""))
    if not m or not text:
        return False
    head, tail = m.group(1), m.group(2)
    hl, n, k = head.lower(), len(head), len(tail)
    for i in range(len(text) - n - k + 1):
        if text[i:i + n].lower() != hl or text[i + n:i + n + k] != tail:
            continue
        j = i + n + k
        if (i == 0 or text[i - 1] in URL_LEFT_END) and (j == len(text) or text[j] in URL_RIGHT_END):
            return True
    return False


def user_writable(path: Optional[str]) -> bool:
    return bool(path) and bool(RX_USER_WRITABLE.search(str(path).casefold()))


def script_or_executable(path: Optional[str]) -> bool:
    return bool(path) and str(path).casefold().split("?")[0].endswith(SCRIPT_EXE_EXT)


def _host(e: NormalizedEvent) -> str:
    return (e.hostname or "").casefold()


def item_roots(x) -> list[str]:
    """Q7: the authoritative roots of an indicator or a red flag (a red flag has exactly one root, frozen §5.5)."""
    return [x.root] if isinstance(x, RedFlag) else list(x.roots)


S2_EXEMPT_BI_KINDS = ("network_flow", "file_hash")


def qualifying_s2(x, bis: dict, au_keys: set[str]) -> bool:
    """§5.2.4(3) / AMB-6 (AI-9, F4): an S2 finding about the AU's OWN destination flow or content hash - a `network_flow` or
    `file_hash` BI of an AU process. Nothing else qualifies: not TI-U / TI-unverified (Q3), not a `file_write` (an EDR file record
    that is both a write and a content hash qualifies through its `file_hash` BI only), not any other BI kind."""
    return isinstance(x, Indicator) and x.kind == "S2" and any(
        bis[bid].process_key in au_keys and bis[bid].kind in S2_EXEMPT_BI_KINDS for bid in x.bi_ids if bid in bis)


class _Proc(BaseModel):
    key: str
    anchored: bool
    start_bi: str
    records: list[str]
    command_uids: list[str]
    command: Optional[str]
    text: str                      # case-folded plain + decoded (longest decodable prefix)
    decoded: str
    image: str
    parent: str
    host: str
    start: datetime


def _processes(res: ProvenanceResult) -> dict[str, _Proc]:
    out = {}
    for b in res.behaviour_instances:
        if b.kind != "process_start":
            continue
        recs = sorted((res.records[u] for u in b.record_uids), key=ordering_key)
        cmd_recs = [r for r in recs if r.command_line]
        cmd = cmd_recs[0].command_line if cmd_recs else None
        out[b.process_key] = _Proc(
            key=b.process_key, anchored=b.anchored, start_bi=b.bi_id, records=[r.event_uid for r in recs],
            command_uids=[r.event_uid for r in cmd_recs], command=cmd, text=command_text(cmd),
            decoded=(longest_decodable_prefix(cmd) or "").casefold(),
            image=next((base_name(r.process_name) for r in recs if r.process_name), ""),
            parent=next((base_name(r.parent_process) for r in recs if r.parent_process), ""),
            host=_host(recs[0]), start=min(r.timestamp for r in recs))
    return out


def _child_command_in(ancestor_text: str, child_cmd: Optional[str]) -> bool:
    """AI-7: a descendant's command is derived from an ancestor's when the descendant's image stem and its whole (non-empty)
    argument string both appear in the ancestor's plain/decoded command (whitespace-normalised, case-folded)."""
    cmd = " ".join((child_cmd or "").split()).casefold()
    if not cmd:
        return False
    if cmd.startswith('"'):
        exe, _, args = cmd[1:].partition('"')
    else:
        exe, _, args = cmd.partition(" ")
    args, stem = args.strip(), base_name(exe).removesuffix(".exe")
    text = " ".join(ancestor_text.split())
    return bool(args) and bool(stem) and args in text and re.search(rf"(?<![\w.-]){re.escape(stem)}(?![\w-])", text) is not None


def _is_failure(e: NormalizedEvent) -> bool:
    return (record_kind(e) == "auth" and (e.event_id == 4625 or e.category == "auth_failure")
            and str(e.metadata.get("SubStatus", "")).casefold() in FAILURE_SUBSTATUS)


def _is_success(e: NormalizedEvent) -> bool:
    return record_kind(e) == "auth" and (e.event_id == 4624 or e.category == "auth_success")


def _windows(records: list[NormalizedEvent], ok) -> list[list[NormalizedEvent]]:
    """AI-5: greedy, in record order; each instance takes the unused records within 10 min of its first record."""
    seq = sorted(records, key=ordering_key)
    used: set[str] = set()
    out = []
    for i, r in enumerate(seq):
        if r.event_uid in used:
            continue
        w = [x for x in seq[i:] if x.event_uid not in used and r.timestamp <= x.timestamp <= r.timestamp + BF_WINDOW]
        if ok(w):
            out.append(w)
            used |= {x.event_uid for x in w}
    return out


# ============================================================================================ §5.3 call-level rules and support
def validate_proposal(p: GroupProposal) -> tuple[bool, str, list[str]]:
    """At most 3 labels per group; more, an unknown label or a schema-invalid output -> no labels, failed call (no retry)."""
    if not p.schema_valid:
        return False, "schema-invalid output or failed call", []
    if len(p.labels) > MAX_LABELS:
        return False, f"{len(p.labels)} labels (> {MAX_LABELS})", []
    unknown = sorted(set(p.labels) - ALL_LABELS)
    if unknown:
        return False, f"unknown label(s) {unknown}", []
    return True, "", sorted(set(p.labels))


class _Ctx:
    """Read-only view of PROV + CTX facts used by the support rules and patterns (computed once per analysis)."""

    def __init__(self, res: ProvenanceResult, ctx: ContextResult):
        self.res, self.ctx = res, ctx
        self.procs = _processes(res)
        self.bis = {b.bi_id: b for b in res.behaviour_instances}
        self._desc: dict[str, list[str]] = {}

    def desc(self, pk: str) -> list[str]:
        if pk not in self._desc:
            self._desc[pk] = descendants(pk, self.res)
        return self._desc[pk]

    def proc_of(self, b: BehaviourInstance) -> Optional[_Proc]:
        return self.procs.get(b.process_key) if b.process_key else None

    def failures_of(self, b: BehaviourInstance) -> list[NormalizedEvent]:
        return [self.res.records[u] for u in b.record_uids if _is_failure(self.res.records[u])]


def _s1_bases(b: BehaviourInstance, c: _Ctx) -> list[tuple[str, datetime, str]]:
    """(basis, time, why) of credential_dumping on this BI, bases (a) and (b) only."""
    out = []
    p = c.proc_of(b)
    if b.kind == "process_start" and p is not None and any(rx.search(p.text) for rx in RX_DUMP):
        out.append(("a", p.start, "dump tooling in the command"))
    if b.kind == "process_access":
        for u in b.record_uids:
            e = c.res.records[u]
            acc = credential_store_access(e)
            if acc is None or base_name(acc.target_image) != LSASS:
                continue
            try:
                rights = int(str(acc.granted_access), 16)
            except (TypeError, ValueError):
                continue
            if rights & PROCESS_VM_READ:                            # AI-3 / D-4: no allow-list exists - membership NOT verified
                out.append(("b", e.timestamp, "Sysmon 10 to lsass with PROCESS_VM_READ requested (B-1 field names); "
                                              "'non-allow-listed' NOT verified: no allow-list available (D-4)"))
    return out


def support(label: str, b: BehaviourInstance, c: _Ctx) -> tuple[bool, Optional[str], str]:
    """§5.3 support rule of one malicious-indicative label on one BI. Returns (supported, basis, reason)."""
    p = c.proc_of(b)
    text = p.text if p is not None else ""
    recs = [c.res.records[u] for u in b.record_uids]
    if label == "brute_force_authentication":
        if b.kind != "authentication":
            return False, None, "not an authentication BI"
        ws = _windows(c.failures_of(b), lambda w: len(w) >= BF_U_MIN)
        return (True, "auth_window", f"{max(len(w) for w in ws)} failures in 10 min") if ws else (
            False, None, "fewer than 5 de-duplicated failures within 10 min")
    if label == "credential_dumping":
        bases = _s1_bases(b, c)
        if bases:
            return True, ",".join(sorted({x[0] for x in bases})), bases[0][2]
        if b.kind in ("file_write", "file_hash") and b.process_key:
            s1 = [x for sb in c.res.behaviour_instances if sb.process_key == b.process_key for x in _s1_bases(sb, c)]
            if s1 and any(validated_lsass_dump(e, b.process_key, min(x[1] for x in s1)) for e in recs):
                return True, "c", "structurally validated LSASS dump of the S1 process (EDR-dependent)"
        return False, None, "no dump tooling, no lsass access requesting PROCESS_VM_READ, no validated dump"
    if label == "obfuscated_command":
        ok = b.kind == "process_start" and p is not None and bool(p.command) and (
            bool(_ENC.search(p.command)) or "frombase64string" in text)
        return (True, "command", "encoded command or FromBase64String") if ok else (False, None, "no encoding feature")
    if label == "command_interpreter_execution":
        ok = b.kind == "process_start" and p is not None and p.image in INTERPRETERS and bool((p.command or "").strip())
        return (True, "image", "interpreter with a non-empty command") if ok else (False, None, "not an interpreter with a command")
    if label == "ingress_tool_transfer":
        if b.kind == "process_start" and p is not None and RX_DOWNLOAD.search(text):     # F-1: the command basis is the start's
            return True, "command", "download indicator in the process's plain/decoded command"
        if b.kind == "network_flow" and b.process_key:
            for u in set(b.record_uids) & set(transfer_confirmations(b.process_key, c.res)):
                if script_or_executable(c.res.records[u].metadata.get("url")):
                    return True, "http_2xx", "merged HTTP 2xx record with bytes > 0 for a script/executable"
        return False, None, "no download indicator and no merged 2xx script/executable transfer"
    if label == "scheduled_task_persistence":
        if b.kind == "process_start" and RX_TASK_CREATE.search(text):
            return True, "command", "schtasks /create"
        if b.kind == "service_task" and b.key and b.key[0] == "task":
            return True, "4698", "task-creation record"
        if b.kind == "file_write" and RX_TASK_FILE.search(str(b.key[1])):
            return True, "task_file", "write under \\Tasks\\"
        if b.kind == "registry_set" and RX_TASKCACHE.search(str(b.key[1])):
            return True, "taskcache", "TaskCache registry write"
        return False, None, "no schtasks /create, 4698 or task-file/TaskCache write"
    if label == "local_account_creation":
        ok = b.kind == "process_start" and bool(RX_LOCAL_ACCOUNT.search(text))
        return (True, "command", "net user /add or New-LocalUser") if ok else (False, None, "no account-creation command (4720 not modelled, AI-2)")
    if label == "account_privilege_change":
        ok = b.kind == "process_start" and bool(RX_PRIV_CHANGE.search(text))
        return (True, "command", "net localgroup /add or Add-LocalGroupMember") if ok else (False, None, "no group-change command (AI-2)")
    if label == "remote_service_lateral_movement":
        if b.kind == "process_start" and p is not None and p.image in INTERPRETERS and p.parent in ("wsmprovhost.exe", "wmiprvse.exe"):
            remote = [r for r in c.res.records.values() if _is_success(r) and _host(r) == p.host and r.timestamp <= p.start
                      and str(r.metadata.get("LogonType")) == "3"]
            if remote:
                return True, "remote_interpreter", "interpreter under wsmprovhost/wmiprvse after a type-3 logon"
        return False, None, "no interpreter under wsmprovhost/wmiprvse after a remote logon (install-from-source unreachable, AI-2)"
    if label == "registry_run_key_persistence":
        if b.kind == "registry_set" and RX_RUN_KEY.search(str(b.key[1])):
            return True, "sysmon13", "Run/RunOnce registry set (B-1 field names)"
        if b.kind == "process_start" and RX_RUN_KEY_CMD.search(text):
            return True, "command", "reg add ...\\Run"
        return False, None, "no Run/RunOnce write"
    if label == "service_creation":
        if b.kind == "service_task" and b.key and b.key[0] == "service":
            return True, "7045_4697", "service-install record"
        if b.kind == "process_start" and RX_SERVICE_CMD.search(text):
            return True, "command", "sc create or New-Service"
        return False, None, "no service-install record or command"
    if label == "log_clearing_or_defense_impairment":
        ok = b.kind == "process_start" and bool(RX_LOG_CLEAR.search(text))
        return (True, "command", "log clearing or Defender impairment command") if ok else (False, None, "no such command (1102/104 not modelled, AI-2)")
    if label == "signed_binary_proxy_execution":
        ok = (b.kind == "process_start" and p is not None and p.image in LOLBINS
              and bool(RX_REMOTE_TARGET.search(text) or RX_USER_WRITABLE.search(text)))
        return (True, "lolbin_target", "LOLBIN with a remote or user-writable target") if ok else (
            False, None, "no LOLBIN with a remote or user-writable target (image name alone never)")
    if label == "wmi_execution":
        ok = b.kind == "process_start" and p is not None and (p.parent == "wmiprvse.exe" or bool(RX_WMI_CMD.search(text)))
        return (True, "wmi", "wmiprvse parent or WMI process creation") if ok else (False, None, "no WMI execution (5861 not modelled, AI-2)")
    if label == "malicious_document_execution":
        ok = b.kind == "process_start" and p is not None and p.parent in OFFICE and (p.image in INTERPRETERS or p.image in LOLBINS)
        return (True, "office_parent", "Office parent of an interpreter/LOLBIN") if ok else (False, None, "no Office parent of an interpreter/LOLBIN")
    if label == "known_malicious_indicator":
        hit = [a for a in c.ctx.ti if a.tier in ("medium", "high") and a.matched_record_uid in b.record_uids]
        return (True, "ti", "TI match of tier >= medium on the group") if hit else (False, None, "no TI match >= medium on the group")
    return False, None, "not a malicious-indicative label"


def _unevaluable(label: str, uids: list[str], c: _Ctx) -> Optional[tuple[list[str], str]]:
    """AI-2 / D-3 (Q6): (records, reason) when the group holds the evidence of a frozen §5.3 alternative that PROV cannot evaluate,
    so the label's support cannot be decided. Only the explicit per-label table counts; no field is invented."""
    res = c.res
    unmodelled = set(res.unsupported) - set(c.ctx.context_records)
    if label in UNEVALUABLE_EVENTS:
        ids = UNEVALUABLE_EVENTS[label]
        hit = sorted(u for u in uids if u in unmodelled and u in res.records and res.records[u].event_id in ids)
        if hit:
            return hit, (f"frozen alternative event {'/'.join(map(str, ids))} is in the group but PROV does not model that record "
                         "kind: support cannot be evaluated (AI-2, D-3)")
    if label == "remote_service_lateral_movement":
        hit = set()
        for u in uids:
            e = res.records.get(u)
            if e is None or e.event_id not in SERVICE_INSTALL_EVENTS:
                continue
            logons = [r for r in res.records.values() if _is_success(r) and _host(r) == _host(e)
                      and str(r.metadata.get("LogonType")) == "3" and timedelta(0) <= e.timestamp - r.timestamp <= LATERAL_WINDOW]
            if logons:
                hit |= {u} | {r.event_uid for r in logons}
        if hit:
            return sorted(hit), ("type-3 logon followed within 60 s by a 7045/4697 install: 'from the same source' cannot be "
                                 "evaluated - the install record carries no source address (AI-2, D-3)")
    return None


# ============================================================================================ entry point
def analyze_aggregation(res: ProvenanceResult, ctx: ContextResult, proposals: list[GroupProposal]) -> AggResult:
    c = _Ctx(res, ctx)
    out_groups, decisions = [], []
    supported: dict[str, dict[str, str]] = defaultdict(dict)       # bi_id -> label -> basis (union over groups: pattern anchors)
    group_support: dict[str, dict[str, dict[str, str]]] = {}       # group -> bi_id -> label -> basis (AI-1, D-5)
    group_bis: dict[str, list[str]] = {}
    bf_proposals: list[tuple[str, set[str]]] = []                  # accepted brute_force proposals and their records (AI-4, D-6)
    pending_unsupported: list[tuple[str, str]] = []                # (group, label) without BI support; final after P1-spray (D-6)
    unevaluable: list[tuple[str, str, list[str]]] = []             # (group, label, records) - AI-2, D-3
    failed = 0

    # ---- §5.3: call-level rules, then support rules on the group's BIs
    for p in sorted(proposals, key=lambda x: x.group_id):
        uids = sorted({res.duplicates.get(u, u) for u in p.event_uids})
        bi_ids = sorted({b for u in uids for b in res.record_bi.get(u, [])})
        ok, why, labels = validate_proposal(p)
        out_groups.append(GroupOutcome(group_id=p.group_id, bi_ids=bi_ids, failed_call=not ok, reason=why, accepted_labels=labels))
        if not ok:
            failed += 1
            continue
        group_bis[p.group_id] = bi_ids
        for lab in labels:
            if lab not in MALICIOUS_INDICATIVE:
                continue                                           # benign / non-committal: no verdict effect
            if lab == "brute_force_authentication":
                bf_proposals.append((p.group_id, set(uids)))
            hits = []
            for bid in bi_ids:
                s, basis, reason = support(lab, c.bis[bid], c)
                decisions.append(LabelDecision(group_id=p.group_id, bi_id=bid, label=lab, supported=s, basis=basis, reason=reason))
                if s:
                    supported[bid][lab] = basis
                    group_support.setdefault(p.group_id, {}).setdefault(bid, {})[lab] = basis
                    hits.append(bid)
            if hits:
                continue
            ue = _unevaluable(lab, uids, c)
            if ue is not None:                                     # AI-2 / D-3: neither support nor "unsupported"
                unevaluable.append((p.group_id, lab, ue[0]))
                decisions.append(LabelDecision(group_id=p.group_id, bi_id="", label=lab, supported=False, evaluable=False,
                                               reason=ue[1]))
                continue
            pending_unsupported.append((p.group_id, lab))
            if not bi_ids:
                decisions.append(LabelDecision(group_id=p.group_id, bi_id="", label=lab, supported=False,
                                               reason="the group's records form no PROV behaviour instance (AI-1)"))

    scopes = [s for s in ctx.explanation_scopes if not s.rf7_on_root]                  # C-1
    explained_by: dict[str, list[str]] = defaultdict(list)
    case3_of: dict[str, list[str]] = defaultdict(list)
    attributable: dict[str, list[str]] = defaultdict(list)
    for s in scopes:
        for bid in s.explained_bi_ids:
            explained_by[bid].append(f"{s.context_uid}:case2:{s.au_process_key}")
            attributable[bid].append(s.au_process_key)
        for bid in s.case3_candidate_bi_ids:
            case3_of[bid].append(s.au_process_key)
            attributable[bid].append(s.au_process_key)

    indicators: list[Indicator] = []
    derived = {d.bi_id: d for d in ctx.derived}

    # ---- red flags (§5.5)
    rfs: list[RedFlag] = []
    scope_exact = {s.au_process_key for s in ctx.explanation_scopes if s.exact_command}
    # AI-10 / AMB-2: every flow whose destination is unknown -> the reasons a public classification would have been material
    unknown_flows: dict[str, list[str]] = {b.bi_id: [] for b in res.behaviour_instances
                                           if b.kind == "network_flow" and classify_destination(b.key[1]) == "unknown"}
    for pk, p in sorted(c.procs.items()):
        base = dict(root=f"PI:{pk}" if p.anchored else f"BI:{p.start_bi}", observable=pk, record_uids=p.records,
                    command_record_uids=p.command_uids, bi_ids=[p.start_bi], process_key=pk, anchored=p.anchored)
        if p.command and RX_DOWNLOAD.search(p.text):
            rfs.append(RedFlag(rf_id=f"RF1:{pk}", rf="RF1", covered=pk in scope_exact,
                               coverage=["part of the exact approved command"] if pk in scope_exact else [], detail="download cradle", **base))
        if p.command and RX_HIDDEN.search(p.text):
            rfs.append(RedFlag(rf_id=f"RF2:{pk}", rf="RF2", covered=pk in scope_exact,
                               coverage=["part of the exact approved command"] if pk in scope_exact else [], detail="hidden window", **base))
        if p.parent in OFFICE and (p.image in INTERPRETERS or p.image in LOLBINS):
            rfs.append(RedFlag(rf_id=f"RF3:{pk}", rf="RF3", detail="Office parent of an interpreter/LOLBIN", **base))
        if p.command and (_ENC.search(p.command) or RX_DOWNLOAD.search(p.text)):
            for b in res.behaviour_instances:
                if b.kind != "network_flow" or b.process_key != pk:
                    continue
                d = derived.get(b.bi_id)
                if b.bi_id in unknown_flows:                       # never an RF4 from an unclassifiable value (Q5)
                    if not (d and d.covered):
                        unknown_flows[b.bi_id].append("a public classification would raise an uncovered RF4")
                    continue
                if is_public(b.key[1]):
                    rfs.append(RedFlag(rf_id=f"RF4:{b.bi_id}", rf="RF4", root=base["root"], observable=b.observable,
                                       record_uids=sorted(b.record_uids), command_record_uids=p.command_uids,
                                       bi_ids=sorted({b.bi_id, p.start_bi}), process_key=pk, anchored=p.anchored and b.anchored,
                                       covered=bool(d and d.covered), coverage=list(d.basis) if d and d.covered else [],
                                       detail="public destination of an encoded/cradle process"))
    for b in res.behaviour_instances:
        if b.kind == "file_write" and user_writable(b.key[1]) and script_or_executable(b.key[1]):
            d = derived.get(b.bi_id)
            rfs.append(RedFlag(rf_id=f"RF5:{b.bi_id}", rf="RF5", root=b.root, observable=b.observable, record_uids=sorted(b.record_uids),
                               command_record_uids=[b.entailing_record_uid] if b.entailed and b.entailing_record_uid else [],
                               bi_ids=[b.bi_id], process_key=b.process_key, anchored=b.anchored, covered=bool(d and d.covered),
                               coverage=list(d.basis) if d and d.covered else [],
                               detail="script/executable written to a user-writable path"))
    for obs in ctx.rf6_observables():                              # C-4
        flows = sorted({d.bi_id for d in ctx.derived if d.rf6_observable == obs}
                       | {b for v in ctx.vendor_lists if v.rf6_observable == obs for b in res.record_bi.get(v.network_record_uid, [])
                          if c.bis[b].kind == "network_flow"})
        recs = sorted({u for f in flows for u in c.bis[f].record_uids})
        rfs.append(RedFlag(rf_id=f"RF6:{obs}", rf="RF6", root=obs, observable=obs, record_uids=recs, bi_ids=flows,
                           process_key=None, anchored=all(c.bis[f].anchored for f in flows),
                           detail="destination outside an applicable allow-list (change record or vendor list)"))
    for root in ctx.rf7_roots():
        pk = root[3:]
        p = c.procs.get(pk)
        uids = sorted(cv.context_uid for cv in ctx.coverage if cv.result == "CONTRADICTED" and cv.process_key == pk)
        rfs.append(RedFlag(rf_id=f"RF7:{pk}", rf="RF7", root=root, observable=pk, record_uids=p.records if p else [],
                           command_record_uids=p.command_uids if p else [], bi_ids=[p.start_bi] if p else [], process_key=pk,
                           detail=f"action contradicting matching context record(s) {uids}"))

    uncovered_roots = {r.root for r in rfs if not r.covered}

    def explain_local(i: Indicator) -> tuple[bool, list[str], str]:
        """§5.7 step 2 for a local indicator: every BI is case 2 of a FULL-covered process start (valid scope, C-1) and no
        uncovered red flag sits on its root. Authentication indicators have no route (AI-6); P4 is unexplained by definition."""
        if i.kind in ("P1", "P1-spray", "P1S", "U-bruteforce"):
            return False, [], "authentication indicators have no explanation route (AI-6)"
        if i.kind == "P4":
            return False, [], "P4 requires an unexplained PI-A"
        hit = sorted(set(item_roots(i)) & uncovered_roots)        # Q7: ANY of its roots, never only the primary one
        if hit:
            return False, [], f"an uncovered red flag sits on its root {hit[0]}" if len(hit) == 1 else (
                f"uncovered red flags sit on its roots {hit}")
        if i.bi_ids and all(x in explained_by for x in i.bi_ids):
            return True, sorted({e for x in i.bi_ids for e in explained_by[x]}), ""
        return False, [], "not consistent with the exact authorised action of a FULL-covered process start (no case 2)"


    def local(kind, tier, bids, labels=(), root=None, extra_records=(), observables=None, detail="", group_id=None,
              **kw) -> Indicator:
        bs = [c.bis[x] for x in bids]
        cmds = set()
        for b in bs:
            if b.kind == "process_start" and b.process_key in c.procs:
                cmds |= set(c.procs[b.process_key].command_uids)
            elif b.entailed and b.entailing_record_uid:
                cmds.add(b.entailing_record_uid)
        recs = sorted({u for b in bs for u in b.record_uids} | set(extra_records))
        if root is not None:                                       # a pattern: one root by definition (§5.4)
            roots, primary = [root], root
        else:                                                      # AI-1 / Q7: every supporting BI's root; primary for display
            roots = sorted({b.root for b in bs})
            starts = sorted(b.root for b in bs if b.kind == "process_start")
            primary = starts[0] if starts else roots[0]
        ident = _digest(kind, group_id, sorted(bids), recs) if group_id else _digest(kind, sorted(bids), recs)
        return Indicator(indicator_id=f"{kind}:{ident}", kind=kind, tier=tier,
                         evidence_provenance="local", root=primary, roots=roots, group_id=group_id,
                         observables=sorted(observables if observables is not None else {b.observable for b in bs}),
                         record_uids=recs, command_record_uids=sorted(kw.pop("commands", cmds)), bi_ids=sorted(bids),
                         process_keys=sorted({b.process_key for b in bs if b.process_key}), anchored=all(b.anchored for b in bs),
                         labels=sorted(labels), detail=detail, edr_dependent=any(b.edr_dependent for b in bs), **kw)

    # ---- label indicators: ONE indicator per support group (§5.3, I-6; AI-1, D-5) over its supporting BIs
    for gid in sorted(group_support):
        gs = group_support[gid]
        labs_all = {l for d in gs.values() for l in d}
        weighted = sorted(l for l in labs_all if l not in NO_WEIGHT and l != "brute_force_authentication")
        bids = sorted(b for b, d in gs.items() if "credential_dumping" in d or any(l in weighted for l in d))
        if not bids:
            continue
        common = dict(labels=weighted, group_id=gid, group_bi_ids=group_bis.get(gid, []),
                      bases={b: dict(sorted(gs[b].items())) for b in bids})
        if "credential_dumping" in labs_all:
            ind = local("S1", "S", bids, detail="credential_dumping supported", **common)
            ind.s1_bases = sorted({x for d in gs.values() if "credential_dumping" in d for x in d["credential_dumping"].split(",")})
            if "b" in ind.s1_bases:
                ind.s1_allow_list = "unavailable"                  # AI-3 / D-4
        else:
            ind = local("U", "U", bids, detail="supported U-tier label(s)", **common)
        indicators.append(ind)

    # ---- authentication patterns (A-1, A-2, A-3) and the 5-9 U
    auth_bis = [b for b in res.behaviour_instances if b.kind == "authentication"]
    fails = [r for r in res.records.values() if _is_failure(r)]
    by_key: dict[tuple, list[NormalizedEvent]] = defaultdict(list)
    by_pair: dict[tuple, list[NormalizedEvent]] = defaultdict(list)
    for r in fails:
        if r.source_ip and r.username:
            by_key[(_host(r), r.source_ip, r.username.casefold())].append(r)
            by_pair[(_host(r), r.source_ip)].append(r)
    bi_of_key = {tuple(b.key): b for b in auth_bis}

    def auth_ind(kind, tier, recs, detail, anchored_bis) -> Indicator:
        uids = sorted(r.event_uid for r in recs)
        obs = sorted({bi_of_key[(_host(r), r.source_ip, r.username.casefold())].observable for r in recs
                      if (_host(r), r.source_ip, r.username.casefold()) in bi_of_key})
        root = f"PAT:{kind}:{_digest(kind, uids)}"
        return Indicator(indicator_id=f"{kind}:{_digest(kind, uids)}", kind=kind, tier=tier, evidence_provenance="local",
                         root=root, roots=[root], observables=obs, record_uids=uids,
                         bi_ids=sorted(b.bi_id for b in anchored_bis), labels=["brute_force_authentication"], detail=detail,
                         unexplained_reason="authentication indicators have no explanation route (AI-6)")

    p1_instances: list[tuple[Indicator, list[NormalizedEvent]]] = []
    for key in sorted(by_key):
        b = bi_of_key.get(key)
        if b is None or "brute_force_authentication" not in supported.get(b.bi_id, {}):
            continue
        p1w = _windows(by_key[key], lambda w: len(w) >= P1_MIN)
        for w in p1w:
            ind = auth_ind("P1", "M_pattern", w, f"{len(w)} failures, one key, 10 min", [b])
            indicators.append(ind)
            p1_instances.append((ind, w))
        used = {r.event_uid for w in p1w for r in w}
        for w in _windows([r for r in by_key[key] if r.event_uid not in used], lambda w: len(w) >= BF_U_MIN):
            indicators.append(auth_ind("U-bruteforce", "U", w, f"{len(w)} failures in 10 min (5-9: U)", [b]))
    spray_supported_groups: set[str] = set()
    for pair in sorted(by_pair):
        member_bis = [b for b in auth_bis if tuple(b.key[:2]) == pair]
        for w in _windows(by_pair[pair], lambda w: len(w) >= P1_MIN and len({r.username.casefold() for r in w}) >= SPRAY_MIN_ACCOUNTS):
            wu = {r.event_uid for r in w}
            anchors = sorted(g for g, gu in bf_proposals if gu & wu)
            if not anchors:
                continue                                           # AI-4 / D-6: anchored by THIS instance's records only
            if not _windows(w, lambda x: len(x) >= BF_U_MIN):
                continue                                           # §5.3 threshold evaluated on this instance's failures
            touched = [b for b in member_bis if set(b.record_uids) & wu]
            n_acc = len({r.username.casefold() for r in w})
            ind = auth_ind("P1-spray", "M_pattern", w, f"{len(w)} failures across {n_acc} accounts; anchored by {anchors}", touched)
            indicators.append(ind)
            p1_instances.append((ind, w))
            for g in anchors:
                spray_supported_groups.add(g)
                decisions.append(LabelDecision(group_id=g, bi_id=f"spray:{ind.indicator_id}", label="brute_force_authentication",
                                               supported=True, basis="spray_instance",
                                               reason=f"{len(w)} failures across {n_acc} accounts in 10 min; the proposal's records "
                                                      "are in this instance (AI-4, D-6)"))
    # D-6: a label is unsupported only if neither a BI nor a P1-spray instance supports it
    unsupported = sum(1 for g, lab in pending_unsupported
                      if not (lab == "brute_force_authentication" and g in spray_supported_groups))
    successes = sorted((r for r in res.records.values() if _is_success(r)), key=ordering_key)
    for ind, w in p1_instances:
        last = max(r.timestamp for r in w)
        targeted = {r.username.casefold() for r in w}
        hit = [s for s in successes if _host(s) == _host(w[0]) and s.source_ip == w[0].source_ip and s.username
               and s.username.casefold() in targeted and last <= s.timestamp <= last + P1S_WINDOW]
        if hit:
            p1s = auth_ind("P1S", "M_pattern", w + [hit[0]], f"success for a targeted account {hit[0].timestamp - last} after the "
                           f"last failure ({ind.kind})", [c.bis[x] for x in ind.bi_ids])
            indicators.append(p1s)
    auth_full =sorted({cv.bi_id for cv in ctx.coverage if cv.bi_kind == "authentication" and cv.result == "FULL"})

    # ---- P2 (SP) and P3 (SP)
    for pk, p in sorted(c.procs.items()):
        if not p.anchored or not p.command:
            continue
        concealed = bool(_ENC.search(p.command)) or bool(RX_HIDDEN.search(p.text)) or "frombase64string" in p.decoded
        anchor = {"ingress_tool_transfer", "obfuscated_command"} & set(supported.get(p.start_bi, {}))
        if RX_DOWNLOAD.search(p.text) and RX_EXECUTE.search(p.text) and concealed and anchor:
            hosts = {_canon_ipv4(h) for h in RX_URL_HOST.findall((p.command or "") + " " + p.decoded)} - {None}
            flows = [b for b in res.behaviour_instances if b.kind == "network_flow" and b.process_key == pk
                     and _canon_ipv4(b.key[1]) in hosts
                     and timedelta(0) <= min(res.records[u].timestamp for u in b.record_uids) - p.start <= P2_FLOW_WINDOW
                     and not (derived.get(b.bi_id) is not None and derived[b.bi_id].covered)]
            if flows:
                indicators.append(local("P2", "SP", [p.start_bi] + [f.bi_id for f in flows], labels=sorted(anchor),
                                        root=f"PI:{pk}", detail="download + execute, own connection to the URL host within 60 s, "
                                        "concealment, destination not FULL-covered"))
        if p.parent in OFFICE and (p.image in INTERPRETERS or p.image in LOLBINS):
            anchor3 = {"malicious_document_execution", "command_interpreter_execution"} & set(supported.get(p.start_bi, {}))
            feature = bool(_ENC.search(p.command)) or bool(RX_DOWNLOAD.search(p.text))
            tree = {pk} | set(c.desc(pk))
            in_window = [b for b in res.behaviour_instances if b.kind == "network_flow" and b.process_key in tree
                         and timedelta(0) <= min(res.records[u].timestamp for u in b.record_uids) - p.start <= P3_WINDOW]
            conns = [b for b in in_window if is_public(b.key[1])]
            if anchor3 and not (feature or conns):                 # AI-10 / AMB-2: P3 would form if an unknown were public
                for b in in_window:
                    if b.bi_id in unknown_flows:
                        unknown_flows[b.bi_id].append("a public classification would form P3")
            if anchor3 and (feature or conns):
                indicators.append(local("P3", "SP", [p.start_bi] + [x.bi_id for x in conns if x.process_key == pk],
                                        labels=sorted(anchor3), root=f"PI:{pk}",
                                        detail="Office parent of an interpreter/LOLBIN child with an encoding/cradle feature or "
                                        "a public connection of the child tree within 5 min"))

    # ---- P4 (M-establishing)
    def creators(b: BehaviourInstance) -> list[str]:
        if b.process_key:
            return [b.process_key]
        if b.kind != "service_task":
            return []
        e = res.records[b.record_uids[0]]
        name = e.metadata.get(F_TASK_NAME if b.key[0] == "task" else F_SERVICE_NAME)
        forms = {f for f in (str(name).casefold(), str(name).lstrip("\\").casefold()) if f}
        return sorted({pk for pk, p in c.procs.items() if p.host == _host(e) and p.start <= e.timestamp and p.command
                       and any(appears_literally(f, p.text, "name") for f in forms)})

    persistence_bis = [b for b in res.behaviour_instances
                       if (b.kind == "service_task") or (b.kind == "registry_set" and RX_RUN_KEY.search(str(b.key[1])))
                       or (b.kind == "file_write" and RX_TASK_FILE.search(str(b.key[1])))]
    def start_labels(i: Indicator, start_bi: str) -> set[str]:
        return {l for l in i.bases.get(start_bi, {}) if l not in NO_WEIGHT and l != "brute_force_authentication"}

    for pk, p in sorted(c.procs.items()):
        # (i): an unexplained U supporting a non-persistence label ON PI-A's start (D-5: looked up through `bases`)
        a_ind = next((i for i in indicators if i.kind == "U" and start_labels(i, p.start_bi) - PERSISTENCE_LABELS
                      and not explain_local(i)[0]), None)
        if a_ind is None or not p.anchored:
            continue
        tree = {pk} | set(c.desc(pk))
        for pb in persistence_bis:
            t = min(res.records[u].timestamp for u in pb.record_uids)
            cr = creators(pb)
            anchor_labels = (PERSISTENCE_LABELS & set(supported.get(pb.bi_id, {}))) | {
                l for k in cr if k in c.procs for l in PERSISTENCE_LABELS & set(supported.get(c.procs[k].start_bi, {}))}
            if cr and set(cr) <= tree and timedelta(0) <= t - p.start <= P4_WINDOW and anchor_labels and pb.bi_id != p.start_bi:
                indicators.append(local("P4", "M_pattern", [p.start_bi, pb.bi_id],
                                        labels=sorted(anchor_labels | start_labels(a_ind, p.start_bi)),
                                        root=f"PI:{pk}", detail=f"PI-A's non-persistence U + persistence record by "
                                        f"{'PI-A' if cr == [pk] else 'a descendant'} within 30 min, causally linked by the process tree"))

    # ---- TI units (I-4) from CTX assessments (tiers per observable, CI-10)
    units: dict[str, list] = defaultdict(list)
    for a in ctx.ti:
        if a.tier == "low" or not a.matched_record_uid or not a.observable:
            continue
        flow = next((b for b in res.record_bi.get(a.matched_record_uid, []) if c.bis[b].kind == "network_flow"), None)
        if a.indicator_type == "sha256":
            tie = content_hash_tie(a.matched_record_uid, res)
            flow = next((b for u in tie.transfer_record_uids for b in res.record_bi.get(u, []) if c.bis[b].kind == "network_flow"),
                        None) if tie.tied else None
        units[flow or f"REC:{a.matched_record_uid}"].append(a)
    for unit in sorted(units):
        grp = units[unit]
        obs = sorted({a.observable for a in grp})
        tiers = {o: ctx.ti_by_observable[o] for o in obs if o in ctx.ti_by_observable}
        high = [o for o, t in tiers.items() if t.tier == "high"]
        corr = [o for o, t in tiers.items() if t.tier == "medium" and t.grade == "corroboration_grade"]
        if high:
            kind, tier = "S2", "S"
        elif corr:
            kind, tier = "TI-U", "U"
        elif any(t.tier == "medium" for t in tiers.values()):
            kind, tier = "TI-unverified", "non_contributing"
        else:
            continue
        mrecs = sorted({a.matched_record_uid for a in grp})
        bids = sorted({b for u in mrecs for b in res.record_bi.get(u, [])} | ({unit} if unit in c.bis else set()))
        ind = Indicator(indicator_id=f"{kind}:{_digest(unit, obs)}", kind=kind, tier=tier, evidence_provenance="external", root=None,
                        observables=obs, record_uids=mrecs, bi_ids=bids, ti_record_uids=sorted(a.record_uid for a in grp),
                        known_malicious_content=any(not o.startswith("OBS:") for o in high),
                        edr_dependent=any(a.edr_dependent for a in grp), detail=f"TI about one behaviour instance ({unit})")
        if kind == "S2":
            ind.unexplained_reason = "S2 is never explained"
        else:
            meds = [a for a in grp if a.tier == "medium"]
            mitig = [v.record_uid for a in meds for v in ctx.vendor_lists if vendor_list_mitigates(a, v)]
            if meds and all(a.indicator_type == "ipv4" and any(vendor_list_mitigates(a, v) for v in ctx.vendor_lists) for a in meds):
                ind.explained, ind.explanation = True, sorted({f"{u}:vendor_list_mitigates" for u in mitig})
            else:
                ind.unexplained_reason = "a TI match is never explained by a change approval; no applicable vendor list mitigates it"
        indicators.append(ind)

    # ---- pattern anchors are part of their pattern (one indicator)
    for pat in [i for i in indicators if i.kind in ("P2", "P3", "P4")]:
        for i in indicators:
            if i.kind == "U" and i.subsumed_by is None and i.bi_ids and set(i.bi_ids) <= set(pat.bi_ids):
                i.subsumed_by = pat.indicator_id


    # ---- explanation (§5.7 step 2) and case-3 linkage
    for i in indicators:
        if i.evidence_provenance == "external":                   # AI-9 / D-7: only S2 links through the AU's case-2 BIs
            via = attributable if i.kind == "S2" else case3_of
            i.case3_linked_to = sorted({k for b in i.bi_ids for k in via.get(b, [])})
            continue
        i.case3_linked_to = sorted({k for b in i.bi_ids for k in case3_of.get(b, [])})
        i.explained, i.explanation, i.unexplained_reason = explain_local(i)
    for r in rfs:
        r.case3_linked_to = sorted({k for b in r.bi_ids for k in case3_of.get(b, [])})

    # ---- I-3: one count per destination observable among {contributing TI, RF6, RF4}
    contributing_ti_obs = {o for i in indicators if i.evidence_provenance == "external" and i.tier in ("S", "U") and not i.explained
                           for o in i.observables}
    for r in rfs:
        if r.covered or r.rf not in ("RF4", "RF6"):
            continue
        if r.observable in contributing_ti_obs:
            r.counts_for_m, r.suppressed_by = False, "contributing TI on the same destination (I-3)"
        elif r.rf == "RF4" and any(x.rf == "RF6" and not x.covered and x.observable == r.observable for x in rfs):
            r.counts_for_m, r.suppressed_by = False, "RF6 on the same destination (I-3)"

    # ---- M (§5.7 step 3) with independence (§5.6)
    def artifacts(item) -> list[tuple]:
        arts = []
        for bid in item.bi_ids:
            b = c.bis.get(bid)
            if b is None:
                continue
            e = res.records[b.record_uids[0]]
            if b.kind == "network_flow":
                arts.append(("address", [str(b.key[1])], b.process_key, None, None))
            elif b.kind in ("file_write", "file_hash"):
                arts.append(("path", [str(b.key[1])], b.process_key, None, None))
            elif b.kind == "registry_set":
                arts.append(("key", [str(b.key[1])], b.process_key, None, None))
            elif b.kind == "process_access":
                arts.append(("image", [base_name(str(b.key[1]))], b.process_key, None, None))
            elif b.kind == "service_task":
                name = e.metadata.get(F_TASK_NAME if b.key[0] == "task" else F_SERVICE_NAME)
                forms = sorted({f for f in (str(name), str(name).lstrip("\\")) if f})
                arts.append(("name", forms, b.process_key, _host(e), e.timestamp))
        return arts

    def consequence(a, b) -> bool:
        for cu in a.command_record_uids:
            cr = res.records[cu]
            pk_c = res.process_identity[cu].key
            text = command_text(cr.command_line)
            for kind, forms, pk_x, host_x, t_x in artifacts(b):
                if not any(appears_literally(f, text, kind) for f in forms):
                    continue
                if pk_x is not None and (pk_x == pk_c or pk_x in c.desc(pk_c)):
                    return True
                if pk_x is None and kind == "name" and host_x == _host(cr) and cr.timestamp <= t_x:
                    return True
        return False

    def shared_command(a, b) -> bool:
        if set(a.command_record_uids) & set(b.command_record_uids):
            return True
        for x, y in ((a, b), (b, a)):
            for ux in x.command_record_uids:
                for uy in y.command_record_uids:
                    pkx, pky = res.process_identity[ux].key, res.process_identity[uy].key
                    if pky in c.desc(pkx) and _child_command_in(command_text(res.records[ux].command_line),
                                                                 res.records[uy].command_line):
                        return True
        return False

    def url_relation(x, y) -> tuple[Optional[str], dict[str, str]]:
        """AI-7 (D-1, Q4, AMB-4, AMB-5, U-2, U-5): does x's command name the EXACT absolute URL of an attributed transfer-confirming
        proxy record (2xx, bytes > 0) inside one of y's flows? "consequence" needs the raw or FULLY decoded command and CI-8 lineage
        (the flow's process is the command's process or a CI-8 descendant); the same URL without verified lineage, or found only
        in the decodable prefix of a partially decodable command, is "unresolved". Nothing is inferred from PID, host or time."""
        found: Optional[tuple[str, dict[str, str]]] = None
        for cu in getattr(x, "command_record_uids", []):
            cr = res.records[cu]
            raw = cr.command_line or ""
            encoded = bool(_ENC.search(raw))
            full = executed_content(raw) if encoded else None                 # CI-5: fully decodable payload only
            partial = longest_decodable_prefix(raw) if encoded and full is None else None
            pk_c = res.process_identity[cu].key
            for bid in y.bi_ids:
                b = c.bis.get(bid)
                if b is None or b.kind != "network_flow" or not b.process_key:
                    continue
                for pu in sorted(set(b.record_uids) & set(transfer_confirmations(b.process_key, res))):
                    url = res.records[pu].metadata.get("url")
                    evd = {"command_record": cu, "proxy_record": pu, "flow_bi": bid, "url": str(url)}
                    if _url_in_text(url, raw) or (full is not None and _url_in_text(url, full)):
                        if b.process_key == pk_c or b.process_key in c.desc(pk_c):
                            return "consequence", {**evd, "basis": "exact URL named by the command; CI-8 lineage verified"}
                        other_host = _host(res.records[b.record_uids[0]]) != _host(cr)
                        found = found or ("unresolved", {**evd, "basis": "exact URL named by the command, but CI-8 does not "
                                                         "establish the process lineage" + (" (different hosts)" if other_host else "")})
                    elif partial is not None and _url_in_text(url, partial):
                        found = found or ("unresolved", {**evd, "basis": "exact URL only in the decodable prefix of a not fully "
                                                         "decodable command (U-2)"})
        return found if found else (None, {})

    def independent(a, b) -> tuple[str, str, str, dict[str, str]]:
        """§5.6 -> (status, rule, reason, evidence); status is independent / not_independent / unresolved (AI-7)."""
        a_rf, b_rf = isinstance(a, RedFlag), isinstance(b, RedFlag)
        a_ext = not a_rf and a.evidence_provenance == "external"
        b_ext = not b_rf and b.evidence_provenance == "external"
        no = "not_independent"
        if a_rf and b_rf:
            return no, "I-5", "red flags never corroborate each other", {}
        if a_ext and b_ext:
            return no, "I-4/AI-8", "two external findings never corroborate each other", {}
        if (a_ext and not b_rf) or (b_ext and not a_rf):
            ti = a if a_ext else b
            return (("independent" if ti.tier in ("S", "U") else no), "I-2", "TI tier high or corroboration-grade, exact, relevant, "
                    "current, evidence-independent (CTX §5.2.3)" if ti.tier in ("S", "U") else "unverified TI never corroborates", {})
        rule = "I-5" if (a_rf or b_rf) else "I-1"
        if not (a.anchored and b.anchored):
            return no, rule, "an UNANCHORED item cannot corroborate", {}
        shared = sorted(set(item_roots(a)) & set(item_roots(b)))  # Q7: any shared root, never only the primary one
        if shared:
            return no, rule, f"same behaviour root {shared[0]}" if len(shared) == 1 else f"same behaviour roots {shared}", {}
        obs_a = set(a.observables) if not a_rf else {a.observable}
        obs_b = set(b.observables) if not b_rf else {b.observable}
        if obs_a & obs_b:
            return no, rule, f"shared observable {sorted(obs_a & obs_b)}", {}
        if set(a.record_uids) & set(b.record_uids):
            return no, rule, "shared event record", {}
        if shared_command(a, b):
            return no, rule, "shared command text", {}
        if consequence(a, b) or consequence(b, a):
            return no, rule, "entailed consequence of the other's command", {}
        unresolved: dict[str, str] = {}
        for x, y in ((a, b), (b, a)):
            st, evd = url_relation(x, y)
            if st == "consequence":
                return no, rule, "entailed consequence of the other's command", evd
            if st == "unresolved" and not unresolved:
                unresolved = evd
        if unresolved:
            return "unresolved", rule, "independence unresolved: " + unresolved["basis"], unresolved
        return "independent", rule, "different roots, observables and records; neither derived from the other", {}

    live = [i for i in indicators if not i.explained and i.subsumed_by is None]
    counting_rfs = [r for r in rfs if not r.covered and r.counts_for_m]
    pairs: list[PairDecision] = []

    def establish(items, rflags, sink: list[PairDecision]) -> list[tuple[str, list, Optional[PairDecision]]]:
        """§5.7 step 3, EXHAUSTIVE (AI-14, F1): every unexplained S, then every unexplained M-establishing pattern, then every
        independent pair (contributing x contributing, then contributing x counting uncovered RF), in the frozen rule order, so
        the first entry is the legacy rule / constituents. EVERY eligible pair is evaluated and recorded in `sink`, also after M
        is already established; an "unresolved" pair never forms a path (AI-7)."""
        found: list[tuple[str, list, Optional[PairDecision]]] = [("unexplained_S", [i], None) for i in items if i.tier == "S"]
        found += [("unexplained_M_pattern", [i], None) for i in items if i.tier == "M_pattern"]
        contrib = [i for i in items if i.tier in ("U", "SP")]
        for path_rule, candidates in (("two_independent_contributing", list(combinations(contrib, 2))),
                                      ("contributing_plus_rf", [(a, r) for a in contrib for r in rflags])):
            for a, b in candidates:
                st, rule, why, evd = independent(a, b)
                pd = PairDecision(a=key(a), b=key(b), status=st, independent=st == "independent", rule=rule, reason=why, evidence=evd)
                sink.append(pd)
                if st == "independent":
                    found.append((path_rule, [a, b], pd))
        return found

    def to_path(entry, evaluation_pass: str) -> MPath:
        path_rule, items_, pd = entry
        ids = [key(x) for x in items_]
        roots_ = {key(x): item_roots(x) for x in items_}
        return MPath(path_id=f"{path_rule}:{'+'.join(ids)}", rule=path_rule, evaluation_pass=evaluation_pass, constituents=ids,
                     constituent_kinds=[x.kind if isinstance(x, Indicator) else x.rf for x in items_], constituent_roots=roots_,
                     roots=sorted({r for rs in roots_.values() for r in rs}),
                     case3_linked_to=sorted({k for x in items_ for k in x.case3_linked_to}), independence=pd)

    def dedupe(ps: list[PairDecision]) -> list[PairDecision]:
        seen, uniq = set(), []
        for pd in ps:
            if (pd.a, pd.b) not in seen:
                seen.add((pd.a, pd.b))
                uniq.append(pd)
        return sorted(uniq, key=lambda x: (x.a, x.b))

    # AI-9 / D-2 (Q1-Q3): what the V2 pass may not use
    au_keys = {s.au_process_key for s in scopes}
    au_roots = {f"PI:{k}" for k in au_keys}
    au_case2 = {b for s in scopes for b in s.explained_bi_ids}
    defeating = {u for r in rfs if not r.covered and r.root in au_roots for u in r.record_uids}

    def v2_exclusion(x) -> Optional[str]:
        if qualifying_s2(x, c.bis, au_keys):                       # §5.2.4(3), AMB-6, F4: the only exemption
            return None
        if set(item_roots(x)) & au_roots:
            return "AU-derived: on an AU's root"
        if set(x.bi_ids) & au_case2:
            return "AU-derived: on the AU's case-2 activity"
        if set(x.record_uids) & defeating:
            return "shares a record with an uncovered red flag that defeats the AU's explanation"
        return None

    key = lambda x: (x.indicator_id if isinstance(x, Indicator) else x.rf_id)   # noqa: E731
    live.sort(key=key)
    counting_rfs.sort(key=key)
    v1 = establish([i for i in live if not i.case3_linked_to], [r for r in counting_rfs if not r.case3_linked_to], pairs)
    m = MAssessment()
    if v1:                                                         # V1 pass (unchanged, Q2): no V2 exclusions
        m = MAssessment(established=True, rule=v1[0][0], constituents=[key(x) for x in v1[0][1]],
                        paths=[to_path(e, "V1") for e in v1])
    else:
        excluded = {key(x): why for x in live + counting_rfs if (why := v2_exclusion(x))}
        v2 = establish([i for i in live if key(i) not in excluded], [r for r in counting_rfs if key(r) not in excluded], pairs)
        if v2:
            linked = sorted({k for x in v2[0][1] for k in x.case3_linked_to})
            m = MAssessment(established=True, rule=v2[0][0], constituents=[key(x) for x in v2[0][1]], case3_linked=bool(linked),
                            linked_au_process_keys=linked, paths=[to_path(e, "V2") for e in v2])
        elif excluded:
            diag: list[PairDecision] = []                          # never joins `pairs`: no limitation, no blocker (F3)
            d = establish(live, counting_rfs, diag)
            if d:                                                  # Q1: diagnostic only - never M, never a path (G-2)
                m.v2_rejected_candidate = V2RejectedCandidate(rule=d[0][0], constituents=[key(x) for x in d[0][1]],
                                                              excluded=sorted(f"{k}: {v}" for k, v in excluded.items()),
                                                              pairs=dedupe(diag))
    m.pairs = dedupe(pairs)

    # ---- visibility limitations, context defects, benign blockers (§5.7 step 4)
    ctx_kinds = ctx.context_records
    activity = [r for u, r in res.records.items() if u not in ctx_kinds and r.hostname and r.timestamp is not None]
    lim: list[VisibilityLimitation] = []
    gap_uids = sorted({g for r in activity for g in ctx.gap_overlaps(r.hostname, r.timestamp)})
    if gap_uids:
        lim.append(VisibilityLimitation(kind="telemetry_gap", record_uids=gap_uids, detail="gap overlapping the activity (defective gaps count)"))
    undecodable = sorted(u for u, r in res.records.items() if record_kind(r) in CREATION_KINDS and r.command_line
                         and _ENC.search(r.command_line) and executed_content(r.command_line) is None)
    if undecodable:
        lim.append(VisibilityLimitation(kind="not_fully_decodable_command", record_uids=undecodable,
                                        detail="truncated or not fully decodable encoded command (features use the longest prefix)"))
    nc = sorted({u for v in ctx.vendor_lists if v.result == "NOT_COVERING" for u in (v.record_uid, v.network_record_uid)})
    if nc:
        lim.append(VisibilityLimitation(kind="reference_data_not_covering", record_uids=nc,
                                        detail="NOT_COVERING vendor list: reference-data visibility limitation (C-5)"))
    defects = sorted({cv.context_uid for cv in ctx.coverage if cv.context_defect and cv.result != "UNRELATED"}
                     | {d.record_uid for d in ctx.defects if ctx_kinds.get(d.record_uid) != "change_record"})
    if defects:
        lim.append(VisibilityLimitation(kind="context_defect", record_uids=defects, detail="context defect on a record used here (AI-12, C-3)"))
    if unevaluable:                                                # AI-2 / D-3
        lim.append(VisibilityLimitation(kind="unevaluable_support_rule", record_uids=sorted({u for _g, _l, rs in unevaluable for u in rs}),
                                        detail=f"support of {sorted(f'{g}:{l}' for g, l, _rs in unevaluable)} cannot be evaluated: "
                                               "the frozen alternative's record kind is not modelled by PROV"))
    s1b = sorted({u for i in indicators if i.kind == "S1" and i.s1_allow_list == "unavailable"
                  for bid, labs in i.bases.items() if "b" in labs.get("credential_dumping", "").split(",") for u in c.bis[bid].record_uids})
    if s1b:                                                        # AI-3 / D-4: reported, not a benign blocker
        lim.append(VisibilityLimitation(kind="reference_data_unavailable", record_uids=s1b,
                                        detail="credential_dumping (b): 'non-allow-listed' NOT verified - no allow-list available (D-4)"))
    if unknown_flows:                                              # AI-10 / AMB-2
        lim.append(VisibilityLimitation(kind="destination_unclassified",
                                        record_uids=sorted({u for b in unknown_flows for u in c.bis[b].record_uids}),
                                        detail=f"destination not classifiable as public or non-public ({IPV6_REGISTRY_VERSION}): "
                                               f"{sorted(str(c.bis[b].key[1]) for b in unknown_flows)}"))
    unresolved_pairs = [p for p in m.pairs if p.status == "unresolved"]   # V1 / V2 pairs only - never diagnostic (F3, G-2)
    if unresolved_pairs:                                           # AI-7 / D-1, U-2, U-5
        lim.append(VisibilityLimitation(kind="independence_unresolved",
                                        record_uids=sorted({u for p in unresolved_pairs for u in (
                                            p.evidence["command_record"], p.evidence["proxy_record"],
                                            *c.bis[p.evidence["flow_bi"]].record_uids)}),
                                        detail=f"pairs {sorted({(p.a, p.b) for p in unresolved_pairs})}: the exact URL links them, "
                                               "but no verified lineage proves (or excludes) derivation"))

    blockers = []
    if m.established:
        blockers.append("M established")
    unexpl = [i.indicator_id for i in indicators if not i.explained and i.subsumed_by is None]
    if unexpl:
        blockers.append(f"unexplained indicator(s): {unexpl}")
    if any(not r.covered for r in rfs):
        blockers.append(f"uncovered red flag(s): {sorted(r.rf_id for r in rfs if not r.covered)}")
    if defects:
        blockers.append(f"context defect on a record used here: {defects}")
    if gap_uids:
        blockers.append(f"telemetry gap overlapping the activity: {gap_uids}")
    if unevaluable:
        blockers.append(f"support not evaluable for proposed label(s) {sorted(f'{g}:{l}' for g, l, _rs in unevaluable)} (AI-2, D-3)")
    material = {b: why for b, why in unknown_flows.items() if why}
    if material:
        blockers.append(f"unclassifiable destination(s) material to RF4/P3: "
                        f"{sorted((str(c.bis[b].key[1]), w) for b, ws in material.items() for w in sorted(set(ws)))} (AI-10)")
    if unresolved_pairs and not m.established:
        blockers.append(f"independence unresolved and material to M: {sorted((p.a, p.b) for p in unresolved_pairs)} (AI-7)")

    verdict, vrule, route = "insufficient_evidence", "V4", None
    if m.established:
        verdict, vrule = ("conflicting", "V2") if m.case3_linked else ("malicious", "V1")
    elif not blockers:
        active = [i for i in indicators if i.subsumed_by is None]
        if active and all(i.explained for i in active):
            verdict, vrule, route = "benign", "V3", "V3a"
        else:
            reasons = []
            if any(d.supported for d in decisions):
                reasons.append("a supported malicious-indicative label exists")
            if any(i.tier == "SP" for i in indicators):
                reasons.append("a suspicious pattern exists")
            if any(a.tier in ("medium", "high") for a in ctx.ti):
                reasons.append("a TI match >= medium exists")
            hosts: dict[str, list[datetime]] = defaultdict(list)
            for r in activity:
                hosts[_host(r)].append(r.timestamp)
            if not hosts or any(not ctx.inventory_complete(h, min(ts), max(ts)) for h, ts in hosts.items()):
                reasons.append("no complete telemetry inventory for every host and window (C-6)")
            if undecodable:
                reasons.append("a command is not fully decodable")
            if not reasons:
                verdict, vrule, route = "benign", "V3", "V3b"
            else:
                blockers.append("V3a: no explanation applies; V3b: " + "; ".join(reasons))

    return AggResult(groups=out_groups, label_decisions=sorted(decisions, key=lambda d: (d.group_id, d.bi_id, d.label)),
                     unsupported_label_count=unsupported, unevaluable_label_count=len(unevaluable), failed_call_count=failed,
                     indicators=sorted(indicators, key=lambda i: i.indicator_id), red_flags=sorted(rfs, key=lambda r: r.rf_id),
                     m=m, verdict=verdict, verdict_rule=vrule, benign_route=route, benign_blockers=blockers,
                     visibility_limitations=lim, context_defects=defects, authentication_coverage_not_used=auth_full)
