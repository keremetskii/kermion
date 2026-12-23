"""5-Tier Deterministic Anti-Slop, ICD 203 & Entity-Grounding Linter for CTI Reports.

Catches LLM slop programmatically — even when prose is produced by a small/weak local model:
  Tier 1: Hard-banned LLM lexicon (`delve`, `tapestry`, `paramount`, `underscores`, etc.)
  Tier 2: CTI marketing clichés (`ever-evolving threat landscape`, `bad actors`, `cat-and-mouse`)
  Tier 3: Syntactic AI tells (negative parallelisms, trailing participial inflation, throat-clearing, passive ceiling)
  Tier 4: Epistemic & ICD 203 violations (Likelihood + Confidence collision in same sentence, absolutes, double-hedging)
  Tier 5: Grounding & Safety (missing `[F#]` citations, hallucinated CVEs/TTPs/IPs/hashes, generic boilerplate mitigations,
          fanged malicious IOCs or over-defanged CVEs/T-IDs/versions)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re

from .profiles import FactSheet, StyleProfile


# Tier 1: Hard-banned general LLM lexical slop
HARD_BANNED_WORDS = (
    "delve", "delving", "tapestry", "testament", "myriad", "plethora", "paramount",
    "pivotal", "watershed", "meticulous", "meticulously", "intricate", "intricately",
    "multifaceted", "synergy", "synergistic", "realm", "embark", "spearhead", "unleash",
    "transformative", "groundbreaking", "game-changing", "seamless", "seamlessly",
    "holistic", "nuanced", "foster", "fostering", "bolster", "bolstering",
    "underscore", "underscores", "underscoring", "epitomize", "culminate", "kaleidoscope",
)

SOFT_WARN_HYPE_WORDS = (
    "sophisticated", "robust", "comprehensive", "unprecedented", "relentless",
    "alarming", "staggering", "leverage", "leveraging", "utilize", "utilizing",
)

# Tier 2: CTI / Cybersecurity marketing slop (HARD_FAIL)
CTI_SLOP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("CTI_SLOP_LANDSCAPE", re.compile(r"\b(?:ever[- ]evolving|evolving|complex|modern)\s+(?:cyber\s+)?threat\s+landscape\b", re.I)),
    ("CTI_SLOP_TODAYS_WORLD", re.compile(r"\bin\s+today['’]s\s+(?:digital|interconnected|rapidly\s+changing|fast-paced)\s+(?:world|age|era|environment)\b", re.I)),
    ("CTI_SLOP_IMPORTANCE", re.compile(r"\b(?:underscores?|highlights?)\s+the\s+(?:critical\s+|urgent\s+|growing\s+)?(?:importance|need)\b", re.I)),
    ("CTI_SLOP_REMINDER", re.compile(r"\bserves?\s+as\s+a\s+(?:stark\s+|sobering\s+|timely\s+)?(?:reminder|wake-up\s+call|testament)\b", re.I)),
    ("CTI_SLOP_OVERSTATED", re.compile(r"\bcannot\s+be\s+overstated\b|\bno\s+organization\s+is\s+immune\b", re.I)),
    ("CTI_SLOP_CAT_MOUSE", re.compile(r"\bcat[- ]and[- ]mouse\s+game\b|\bstay\s+(?:one\s+step\s+)?ahead\s+of\b", re.I)),
    ("CTI_SLOP_POSTURE", re.compile(r"\b(?:good|strong)\s+cyber\s+hygiene\b|\brobust\s+security\s+posture\b", re.I)),
    ("CTI_SLOP_BAD_ACTORS", re.compile(r"\bbad\s+actors?\b", re.I)),
]

# Tier 3: Syntactic AI tells
NEG_PARALLELISM_RE = re.compile(
    r"\bnot\s+(?:just|merely|only|simply)\b.{1,90}\bbut\s+(?:also|rather|a)\b",
    re.I,
)
TRAILING_PARTICIPLE_RE = re.compile(
    r",\s+(?:thereby\s+)?(?:underscoring|highlighting|demonstrating|illustrating|reflecting|emphasizing|signaling|reinforcing|showcasing|solidifying)\s+[^.]{8,}[.]",
    re.I,
)
THROAT_CLEARING_RE = re.compile(
    r"^\s*(?:it\s+is\s+(?:important|worth|crucial|essential|imperative)\s+to\s+(?:note|remember|understand)\s+that|in\s+conclusion,|in\s+summary,|to\s+summarize,|overall,|ultimately,|moving\s+forward,)",
    re.I,
)
PASSIVE_VOICE_RE = re.compile(
    r"\b(?:is|are|was|were|be|been|being)\s+(?:\w+ly\s+)?(?:\w+ed|built|broken|compromised|created|deployed|detected|driven|encrypted|executed|exfiltrated|exploited|found|given|hidden|injected|known|made|observed|obtained|performed|run|seen|sent|shown|stolen|taken|targeted|used|written)\b",
    re.I,
)

# Tier 4: ICD 203 epistemic rules
CONFIDENCE_TERM_RE = re.compile(r"\b(?:high|moderate|medium|low)\s+confidence\b", re.I)
LIKELIHOOD_WEP_RE = re.compile(
    r"\b(?:almost\s+certain(?:ly)?|very\s+likely|highly\s+likely|likely|probable|roughly\s+even\s+(?:chance|odds)|unlikely|improbable|remote|almost\s+no\s+chance)\b",
    re.I,
)
ABSOLUTES_RE = re.compile(
    r"\b(?:definitely|undoubtedly|unquestionably|indisputably|proves\s+beyond\s+doubt|100%\s+certain|guarantees?\s+that|will\s+certainly|clearly\s+proves?)\b",
    re.I,
)
DOUBLE_HEDGE_RE = re.compile(
    r"\b(?:might\s+possibly|could\s+potentially|may\s+perhaps|possibly\s+might|seems\s+to\s+potentially|could\s+arguably)\b",
    re.I,
)

# Tier 5: Grounding, citations, mitigations, defanging
CITATION_RE = re.compile(r"\[F\d+\]")
CVE_EXTRACT_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
TID_EXTRACT_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
SHA256_EXTRACT_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
OVER_DEFANG_RE = re.compile(r"\b(?:T1\d{3}\[\.\]\d{3}|CVE-\d{4}\[\.\]|v\d+\[\.\]\d+|e\[\.\]g\[\.\])\b", re.I)

GENERIC_MITIGATION_RE = re.compile(
    r"\b(?:implement\s+mfa|patch\s+(?:all\s+)?systems|keep\s+software\s+updated|train\s+employees|monitor\s+network\s+traffic|use\s+strong\s+passwords|maintain\s+(?:offline\s+)?backups|segment\s+networks)\b",
    re.I,
)
CONCRETE_ANCHOR_RE = re.compile(
    r"(?:\bCVE-\d{4}-\d{4,7}\b|\bT1\d{3}(?:\.\d{3})?\b|\bEvent\s*ID\s*\d+\b|\bSysmon\b|\bport\s+\d+\b|\bHKLM\\|\bGPO\b|\bv\d+\.\d+|\bTLS\b|\bDNS\b|\bSPF\b|\bTelegram\b|\bSession\b)",
    re.I,
)


def split_sentences(text: str) -> list[str]:
    cleaned = re.sub(r"\s+", " ", text).strip()
    if not cleaned:
        return []
    # Split on sentence-ending punctuation without splitting inside [.] or T1059.001
    parts = re.split(r"(?<=[.!?])\s+(?=[A-ZА-Я0-9\-•*\[])", cleaned)
    return [p.strip() for p in parts if p.strip()]


@dataclass
class LintViolation:
    rule_id: str
    severity: str  # HARD_FAIL | SOFT_WARN
    slot_id: str
    matched_text: str
    message: str
    repair_instruction: str


@dataclass
class LintReport:
    passed: bool
    score: int  # 0..100
    violations: list[LintViolation] = field(default_factory=list)

    @property
    def hard_fails(self) -> list[LintViolation]:
        return [v for v in self.violations if v.severity == "HARD_FAIL"]

    @property
    def soft_warns(self) -> list[LintViolation]:
        return [v for v in self.violations if v.severity == "SOFT_WARN"]


class CTIReportLinter:
    """5-tier programmatic anti-slop & grounding gate."""

    def lint_slot(
        self,
        slot_id: str,
        text: str,
        factsheet: FactSheet,
        profile: StyleProfile,
        require_citations: bool = True,
        require_ttp_binding: bool = False,
    ) -> LintReport:
        violations: list[LintViolation] = []
        sentences = split_sentences(text)
        if not sentences:
            violations.append(
                LintViolation(
                    rule_id="EMPTY_DRAFT",
                    severity="HARD_FAIL",
                    slot_id=slot_id,
                    matched_text="",
                    message="Draft prose is empty.",
                    repair_instruction="Write 2-3 factual sentences grounded in the provided [F#] facts.",
                )
            )
            return LintReport(passed=False, score=0, violations=violations)

        # Tier 1: Hard-banned lexicon & custom house banned phrases
        for word in HARD_BANNED_WORDS:
            m = re.search(rf"\b{re.escape(word)}\b", text, re.I)
            if m:
                violations.append(
                    LintViolation(
                        rule_id="SLOP_LEXICON",
                        severity="HARD_FAIL",
                        slot_id=slot_id,
                        matched_text=m.group(0),
                        message=f"Banned LLM slop word '{m.group(0)}' detected.",
                        repair_instruction=f"Remove '{m.group(0)}' and replace with plain factual CTI wording.",
                    )
                )

        for phrase in profile.extra_banned_phrases:
            if phrase and phrase.lower() in text.lower():
                violations.append(
                    LintViolation(
                        rule_id="HOUSE_BANNED_PHRASE",
                        severity="HARD_FAIL",
                        slot_id=slot_id,
                        matched_text=phrase,
                        message=f"Custom house-style banned phrase '{phrase}' detected.",
                        repair_instruction=f"Rewrite sentence without '{phrase}'.",
                    )
                )

        for word in SOFT_WARN_HYPE_WORDS:
            m = re.search(rf"\b{re.escape(word)}\b", text, re.I)
            if m:
                violations.append(
                    LintViolation(
                        rule_id="HYPE_WORD",
                        severity="SOFT_WARN",
                        slot_id=slot_id,
                        matched_text=m.group(0),
                        message=f"Inflated/vague word '{m.group(0)}' weakens analytic precision.",
                        repair_instruction=f"Replace '{m.group(0)}' with a specific technical verb or metric.",
                    )
                )

        # Tier 2: CTI Marketing Clichés
        for rule_id, pat in CTI_SLOP_PATTERNS:
            m = pat.search(text)
            if m:
                violations.append(
                    LintViolation(
                        rule_id=rule_id,
                        severity="HARD_FAIL",
                        slot_id=slot_id,
                        matched_text=m.group(0),
                        message=f"CTI marketing slop phrase '{m.group(0)}' detected.",
                        repair_instruction=f"Delete marketing cliché '{m.group(0)}' and state the concrete technical fact.",
                    )
                )

        # Tier 3: Syntactic AI tells
        for m in NEG_PARALLELISM_RE.finditer(text):
            violations.append(
                LintViolation(
                    rule_id="AI_NEG_PARALLELISM",
                    severity="HARD_FAIL",
                    slot_id=slot_id,
                    matched_text=m.group(0),
                    message="Synthetic 'not just X, but also Y' AI framing detected.",
                    repair_instruction="State the fact directly in one plain active clause.",
                )
            )
        for m in TRAILING_PARTICIPLE_RE.finditer(text):
            violations.append(
                LintViolation(
                    rule_id="AI_TRAILING_PARTICIPLE",
                    severity="HARD_FAIL",
                    slot_id=slot_id,
                    matched_text=m.group(0),
                    message="Trailing participial impact-inflation clause detected.",
                    repair_instruction="Cut the trailing ', highlighting/underscoring...' tail.",
                )
            )

        passive_count = 0
        for sent in sentences:
            if THROAT_CLEARING_RE.search(sent):
                violations.append(
                    LintViolation(
                        rule_id="AI_THROAT_CLEARING",
                        severity="HARD_FAIL",
                        slot_id=slot_id,
                        matched_text=sent[:60],
                        message="Didactic throat-clearing opener detected.",
                        repair_instruction="Delete opener ('It is important to note...' / 'In conclusion,') and start with the actor/fact.",
                    )
                )
            if PASSIVE_VOICE_RE.search(sent):
                passive_count += 1

            # Tier 4: ICD 203 Likelihood + Confidence Collision in SAME sentence
            if CONFIDENCE_TERM_RE.search(sent) and LIKELIHOOD_WEP_RE.search(sent):
                violations.append(
                    LintViolation(
                        rule_id="ICD203_COLLISION",
                        severity="HARD_FAIL",
                        slot_id=slot_id,
                        matched_text=sent[:90],
                        message="ICD 203 violation: Likelihood (WEP) and Analytic Confidence combined in one sentence.",
                        repair_instruction="Split into two sentences: state likelihood first, then state analytic confidence and evidence basis separately.",
                    )
                )

            # Uncalibrated absolutes
            m_abs = ABSOLUTES_RE.search(sent)
            if m_abs:
                violations.append(
                    LintViolation(
                        rule_id="ICD203_ABSOLUTE",
                        severity="HARD_FAIL",
                        slot_id=slot_id,
                        matched_text=m_abs.group(0),
                        message=f"Uncalibrated absolute '{m_abs.group(0)}' violates ICD 203.",
                        repair_instruction="Replace with calibrated WEP language ('likely', 'very likely') or cite direct telemetry.",
                    )
                )

            # Mushy double-hedging
            m_dh = DOUBLE_HEDGE_RE.search(sent)
            if m_dh:
                violations.append(
                    LintViolation(
                        rule_id="ICD203_DOUBLE_HEDGE",
                        severity="SOFT_WARN",
                        slot_id=slot_id,
                        matched_text=m_dh.group(0),
                        message=f"Mushy double-hedge '{m_dh.group(0)}'.",
                        repair_instruction="Use a single standardized ICD 203 estimative term.",
                    )
                )

            # Tier 4b: ACH Tie-Breaker & Confidence Cap Guard (ICD 203 Overconfidence Prevention)
            if factsheet.ach_summary and factsheet.ach_summary.get("confidence_cap") in ("Low", "Moderate"):
                ach_cap = str(factsheet.ach_summary["confidence_cap"])
                ach_fids = {f.id for f in factsheet.facts if f.source_name == "ach_engine"}
                cites_ach = any(f"[{fid}]" in sent for fid in ach_fids)
                if re.search(r"\bhigh\s+confidence\b", sent, re.I) and (
                    cites_ach or re.search(r"\bexclusively\b|\battributed\b|\bdedicated\s+assets\b", sent, re.I)
                ):
                    violations.append(
                        LintViolation(
                            rule_id="ACH_CONFIDENCE_OVERCLAIM",
                            severity="HARD_FAIL",
                            slot_id=slot_id,
                            matched_text=sent[:95],
                            message=(
                                f"ICD 203 overconfidence: claimed High Confidence on attribution despite ACH "
                                f"margin={factsheet.ach_summary.get('margin', 0.0)} (cap={ach_cap})."
                            ),
                            repair_instruction=(
                                f"Lower attribution confidence to '[{ach_cap} Confidence]', remove 'exclusively', "
                                "and note the unresolved competing hypothesis."
                            ),
                        )
                    )
                if (
                    factsheet.ach_summary.get("is_tie")
                    and re.search(r"\bexclusively\s+(?:operates?|operated|attributed|controlled)\b", sent, re.I)
                    and not re.search(r"\b(?:unresolved|tie|competing|alternative|conflation|orb|unconfirmed)\b", sent, re.I)
                ):
                    violations.append(
                        LintViolation(
                            rule_id="ACH_TIE_UNDISCLOSED",
                            severity="HARD_FAIL",
                            slot_id=slot_id,
                            matched_text=sent[:95],
                            message="Claimed exclusive attribution without disclosing unresolved ACH tie with Devil's Advocate hypothesis.",
                            repair_instruction="Replace 'exclusively' with calibrated attribution language noting the competing ORB/alternative hypothesis remains unresolved.",
                        )
                    )

            # Tier 5a: Citation requirement on factual/analytical sentences
            if require_citations and factsheet.facts and not CITATION_RE.search(sent):
                # Skip short headings/labels
                if len(sent.split()) >= 5:
                    violations.append(
                        LintViolation(
                            rule_id="MISSING_CITATION",
                            severity="HARD_FAIL",
                            slot_id=slot_id,
                            matched_text=sent[:80],
                            message="Sentence lacks an inline [F#] evidence citation.",
                            repair_instruction="Attach valid [F#] fact ID(s) from the FactSheet or remove unsupported claim.",
                        )
                    )

            # Tier 5b: Generic boilerplate mitigation check
            if require_ttp_binding and GENERIC_MITIGATION_RE.search(sent) and not CONCRETE_ANCHOR_RE.search(sent):
                violations.append(
                    LintViolation(
                        rule_id="GENERIC_MITIGATION",
                        severity="HARD_FAIL",
                        slot_id=slot_id,
                        matched_text=sent[:80],
                        message="Generic boilerplate mitigation not bound to an observed CVE/TTP/port/Event ID.",
                        repair_instruction="Tie recommendation to a specific observed CVE, ATT&CK technique, port, or artifact.",
                    )
                )

        if sentences and (passive_count / len(sentences)) > profile.stylometrics.max_passive_voice_ratio:
            ratio = round((passive_count / len(sentences)) * 100)
            violations.append(
                LintViolation(
                    rule_id="PASSIVE_VOICE_HIGH",
                    severity="SOFT_WARN",
                    slot_id=slot_id,
                    matched_text=f"{ratio}% passive",
                    message=f"Passive voice ratio ({ratio}%) exceeds target ({int(profile.stylometrics.max_passive_voice_ratio * 100)}%).",
                    repair_instruction="Rewrite passive clauses in active voice naming the actor or telemetry source.",
                )
            )

        # Tier 5c: Valid [F#] citation ID check
        valid_ids = factsheet.fact_ids()
        for cited in CITATION_RE.findall(text):
            fid = cited.strip("[]")
            if valid_ids and fid not in valid_ids:
                violations.append(
                    LintViolation(
                        rule_id="INVALID_CITATION_ID",
                        severity="HARD_FAIL",
                        slot_id=slot_id,
                        matched_text=cited,
                        message=f"Fabricated citation '{cited}' does not exist in FactSheet.",
                        repair_instruction=f"Remove '{cited}' and cite only existing FactSheet IDs.",
                    )
                )

        # Tier 5d: Zero-Hallucination Entity Set-Diff (CVEs, ATT&CK T-IDs, SHA-256 hashes)
        allowed = factsheet.allowed_entities()
        if allowed:
            for cve in CVE_EXTRACT_RE.findall(text):
                if cve.upper() not in allowed:
                    violations.append(
                        LintViolation(
                            rule_id="HALLUCINATED_CVE",
                            severity="HARD_FAIL",
                            slot_id=slot_id,
                            matched_text=cve,
                            message=f"Ungrounded CVE '{cve}' not present in FactSheet.",
                            repair_instruction=f"Delete unverified '{cve}'. Never invent CVEs outside the FactSheet.",
                        )
                    )
            for tid in TID_EXTRACT_RE.findall(text):
                if tid.upper() not in allowed:
                    violations.append(
                        LintViolation(
                            rule_id="HALLUCINATED_TTP",
                            severity="HARD_FAIL",
                            slot_id=slot_id,
                            matched_text=tid,
                            message=f"Ungrounded ATT&CK ID '{tid}' not present in FactSheet.",
                            repair_instruction=f"Delete unverified '{tid}'.",
                        )
                    )
            for sha in SHA256_EXTRACT_RE.findall(text):
                if sha.lower() not in allowed:
                    violations.append(
                        LintViolation(
                            rule_id="HALLUCINATED_HASH",
                            severity="HARD_FAIL",
                            slot_id=slot_id,
                            matched_text=sha[:16] + "...",
                            message="Ungrounded SHA-256 hash not present in FactSheet.",
                            repair_instruction="Remove invented hash; only reference verified FactSheet hashes.",
                        )
                    )

        # Tier 5e: Defanging & Over-defanging guard
        if profile.formatting.defang_style in ("brackets_hxxp", "dual"):
            for ind in factsheet.indicators:
                if ind.ioc_type in ("domain", "url", "ip", "ipv4") and ind.technical_value != ind.display_value:
                    if re.search(rf"(?<!\[){re.escape(ind.technical_value)}", text, re.I):
                        violations.append(
                            LintViolation(
                                rule_id="FANGED_IOC_IN_PROSE",
                                severity="HARD_FAIL",
                                slot_id=slot_id,
                                matched_text=ind.technical_value,
                                message=f"Live/fanged IOC '{ind.technical_value}' appeared in prose.",
                                repair_instruction=f"Replace with defanged form '{ind.display_value}'.",
                            )
                        )
        m_over = OVER_DEFANG_RE.search(text)
        if m_over:
            violations.append(
                LintViolation(
                    rule_id="OVER_DEFANGED_TOKEN",
                    severity="HARD_FAIL",
                    slot_id=slot_id,
                    matched_text=m_over.group(0),
                    message=f"Non-IOC token '{m_over.group(0)}' was mistakenly defanged.",
                    repair_instruction="Restore standard dot notation for ATT&CK IDs, CVEs, versions, and prose abbreviations.",
                )
            )

        hard_count = sum(1 for v in violations if v.severity == "HARD_FAIL")
        soft_count = sum(1 for v in violations if v.severity == "SOFT_WARN")
        score = max(0, 100 - hard_count * 20 - soft_count * 5)
        passed = hard_count == 0 and score >= 80
        return LintReport(passed=passed, score=score, violations=violations)
