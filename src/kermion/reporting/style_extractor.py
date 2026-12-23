"""Custom User Report & Corporate Template Style Extractor.

Allows any CTI analyst or organization to supply 1..N of their OWN existing reports
(`.md`, `.txt`, or `.docx`) plus optional house rules (`extra_banned_phrases`,
`preferred_terminology`) to deterministically synthesize a reusable `StyleProfile`:
  - Canonical heading tree & ordered section skeleton
  - Table/code/bullet/prose classification per section
  - TLP/PAP, defanging (`hxxp`/`[.]`), citation (`[F1]`), confidence framework fingerprinting
  - Sentence length, paragraph length, passive voice ratio & POV targets
  - Verbatim 2-4 sentence Golden Exemplar snippets per prose section (dramatically boosts
    small/local LLM fidelity without abstract tone prompts!)
"""

from __future__ import annotations

from pathlib import Path
import re
from statistics import median
from typing import Any

from .linter import PASSIVE_VOICE_RE, split_sentences
from .profiles import (
    FactType,
    FormattingSpec,
    RenderMode,
    SectionSlotSpec,
    StyleProfile,
    StylometricTargets,
)


HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
TLP_RE = re.compile(r"TLP:(?:CLEAR|WHITE|GREEN|AMBER\+STRICT|AMBER|RED)", re.I)


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9а-яА-Я]+", "_", text.strip().lower()).strip("_")
    return slug[:40] or "section"


def _read_report_file(path: str | Path) -> str:
    p = Path(path)
    if p.suffix.lower() == ".docx":
        import docx  # python-docx is installed in environment

        document = docx.Document(str(p))
        lines: list[str] = []
        for para in document.paragraphs:
            txt = para.text.strip()
            if not txt:
                continue
            style_name = (para.style.name or "").lower() if para.style else ""
            if style_name.startswith("heading 1"):
                lines.append(f"# {txt}")
            elif style_name.startswith("heading 2"):
                lines.append(f"## {txt}")
            elif style_name.startswith("heading 3"):
                lines.append(f"### {txt}")
            else:
                lines.append(txt)
        return "\n\n".join(lines)
    return p.read_text(encoding="utf-8")


def _infer_slot_fact_types(heading: str) -> tuple[str, list[FactType], bool]:
    low = heading.lower()
    if any(k in low for k in ("bluf", "executive", "summary", "abstract", "overview", "резюме")):
        return "bluf", [FactType.OBSERVED_FACT, FactType.ANALYTIC_JUDGMENT, FactType.VICTIMOLOGY], False
    if any(k in low for k in ("judgment", "finding", "вывод", "ключев")):
        return "key_judgments", [FactType.ANALYTIC_JUDGMENT, FactType.OBSERVED_FACT, FactType.ATTRIBUTION_EVIDENCE], False
    if any(k in low for k in ("mitigation", "recommend", "remediat", "рекоменд", "защит")):
        return "mitigations", [FactType.MITIGATION_CONTROL, FactType.CVE, FactType.TTP], True
    if any(k in low for k in ("indicator", "ioc", "индикатор")):
        return "iocs", [FactType.INDICATOR], False
    if any(k in low for k in ("att&ck", "attack", "ttp", "техник")):
        return "mitre_table", [FactType.TTP], False
    if any(k in low for k in ("detection", "sigma", "yara", "hunt", "детект")):
        return "detections", [FactType.DETECTION_RULE], False
    if any(k in low for k in ("timeline", "chronolog", "хронолог", "таймлайн")):
        return "timeline", [FactType.TIMELINE_EVENT], False
    if any(k in low for k in ("attribution", "ach", "hypothes", "атрибуц")):
        return "attribution_ach", [FactType.ATTRIBUTION_EVIDENCE, FactType.ANALYTIC_JUDGMENT], False
    if any(k in low for k in ("gap", "source", "reference", "пробел", "источник")):
        return "gaps_and_sources", [FactType.INTELLIGENCE_GAP], False
    return _slugify(heading), [FactType.OBSERVED_FACT, FactType.ANALYTIC_JUDGMENT, FactType.INDICATOR, FactType.TTP], False


def extract_style_profile_from_texts(
    texts: list[str],
    profile_id: str,
    name: str,
    house_rules: dict[str, Any] | None = None,
) -> StyleProfile:
    """Deterministically analyze 1..N user example reports into an editable StyleProfile."""
    if not texts:
        raise ValueError("Provide at least one example report text.")

    rules = house_rules or {}
    combined = "\n\n".join(texts)

    # 1. Fingerprint CTI formatting conventions
    tlp_matches = TLP_RE.findall(combined)
    tlp_pos = "top_and_bottom" if len(tlp_matches) >= 2 else ("top" if tlp_matches else "none")
    include_pap = bool(re.search(r"\bPAP:(?:CLEAR|WHITE|GREEN|AMBER|RED)\b", combined, re.I))
    has_brackets_defang = bool(re.search(r"hxxps?://|\[\.\]", combined, re.I))
    has_code_blocks = "```" in combined
    defang_style = "dual" if (has_brackets_defang and has_code_blocks) else ("brackets_hxxp" if has_brackets_defang else "code_block_clean")

    if re.search(r"\[F?\d+\]", combined):
        citation_style = "inline_bracket_id"
    elif re.search(r"\[\^\d+\]", combined):
        citation_style = "footnote"
    else:
        citation_style = "inline_bracket_id"

    if re.search(r"\b(?:high|moderate|low)\s+confidence\b", combined, re.I):
        conf_fw = "icd203_3tier"
    elif re.search(r"\b[A-F][1-6]\b", combined):
        conf_fw = "admiralty"
    else:
        conf_fw = "icd203_3tier"

    # 2. Parse ordered sections & classify each section deterministically
    section_order: list[str] = []
    section_bodies: dict[str, list[str]] = {}
    section_levels: dict[str, int] = {}

    for doc in texts:
        current_heading: str | None = None
        buf: list[str] = []
        for line in doc.splitlines():
            m = HEADING_RE.match(line)
            if m and len(m.group(1)) >= 2:
                if current_heading is not None:
                    section_bodies.setdefault(current_heading, []).append("\n".join(buf).strip())
                current_heading = m.group(2).strip()
                if current_heading not in section_order:
                    section_order.append(current_heading)
                    section_levels[current_heading] = len(m.group(1))
                buf = []
            elif current_heading is not None:
                buf.append(line)
        if current_heading is not None:
            section_bodies.setdefault(current_heading, []).append("\n".join(buf).strip())

    # 3. Measure quantitative stylometrics over non-table/non-code prose
    prose_lines = [
        ln for ln in combined.splitlines()
        if ln.strip() and not ln.strip().startswith(("#", "|", "```", ">"))
    ]
    all_sentences = split_sentences(" ".join(prose_lines))
    sent_lengths = [len(s.split()) for s in all_sentences if len(s.split()) >= 4]
    med_len = int(median(sent_lengths)) if sent_lengths else 16
    passive_hits = sum(1 for s in all_sentences if PASSIVE_VOICE_RE.search(s))
    passive_ratio = round(passive_hits / max(len(all_sentences), 1), 2)

    first_plural = len(re.findall(r"\b(?:we|our)\b", combined, re.I))
    third_inst = len(re.findall(r"\b(?:analysts?|researchers?|telemetry|team)\b", combined, re.I))
    pov = "first_person_plural" if first_plural > third_inst else "third_person_institutional"

    # 4. Build SectionSlotSpecs with verbatim Golden Exemplar snippets
    slots: list[SectionSlotSpec] = [
        SectionSlotSpec("header", "Metadata & Handling", RenderMode.DETERMINISTIC, omit_if_no_facts=False)
    ]
    used_slot_ids = {"header"}

    for heading in section_order:
        body = "\n\n".join(section_bodies.get(heading, []))
        lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
        table_lines = sum(1 for ln in lines if ln.startswith("|"))
        bullet_lines = sum(1 for ln in lines if ln.startswith(("-", "*", "•")))
        code_fences = body.count("```")

        inferred_id, fact_types, imperative = _infer_slot_fact_types(heading)
        slot_id = inferred_id if inferred_id not in used_slot_ids else _slugify(heading)
        used_slot_ids.add(slot_id)

        if slot_id in ("iocs", "mitre_table", "timeline", "detections", "gaps_and_sources", "attribution_ach") or (
            lines and (table_lines / len(lines) >= 0.5 or code_fences >= 2)
        ):
            rmode = RenderMode.DETERMINISTIC
            out_fmt = "code_block" if code_fences >= 2 else ("table" if table_lines else "bullets")
            exemplar = None
        else:
            rmode = RenderMode.HYBRID if table_lines >= 2 else RenderMode.LLM_PROSE
            out_fmt = "bullets" if (lines and bullet_lines / len(lines) >= 0.5) else "paragraph"
            # Slice 2-3 cleanest prose sentences as Golden Exemplar
            clean_prose = [ln for ln in lines if not ln.startswith(("|", "```"))]
            sents = split_sentences(" ".join(clean_prose))
            exemplar = " ".join(sents[:3])[:450] if sents else None

        slots.append(
            SectionSlotSpec(
                slot_id=slot_id,
                heading=heading,
                heading_level=section_levels.get(heading, 2),
                render_mode=rmode,
                allowed_fact_types=fact_types,
                max_sentences=5 if rmode != RenderMode.DETERMINISTIC else None,
                output_format=out_fmt,
                imperative_voice=imperative,
                require_ttp_binding=(slot_id == "mitigations"),
                exemplar_snippet=exemplar,
            )
        )

    return StyleProfile(
        profile_id=profile_id,
        name=name,
        archetype_base="custom",
        mitre_goal=str(rules.get("mitre_goal", "Change")),
        target_audience=str(rules.get("target_audience", "Internal CTI / SOC Consumers")),
        job_to_be_done=str(rules.get("job_to_be_done", f"Match house reporting style extracted from {len(texts)} exemplar(s).")),
        sections=slots,
        formatting=FormattingSpec(
            tlp_banner_position=tlp_pos,
            include_pap=include_pap,
            defang_style=defang_style,
            citation_style=citation_style,
            confidence_framework=conf_fw,
            include_raw_ioc_codeblock=has_code_blocks,
        ),
        stylometrics=StylometricTargets(
            target_sentence_words_min=max(8, med_len - 6),
            target_sentence_words_max=min(26, max(18, med_len + 6)),
            max_sentences_per_paragraph=int(rules.get("max_sentences_per_paragraph", 4)),
            max_passive_voice_ratio=min(0.25, max(0.15, passive_ratio)),
            pov=pov,
            tone_descriptors=list(rules.get("tone_descriptors") or ["house-style", "evidence-backed", "concise"]),
        ),
        extra_banned_phrases=list(rules.get("extra_banned_phrases") or []),
        preferred_terminology=dict(rules.get("preferred_terminology") or {}),
    )


def extract_style_profile_from_files(
    paths: list[str | Path],
    profile_id: str,
    name: str,
    house_rules: dict[str, Any] | None = None,
) -> StyleProfile:
    texts = [_read_report_file(p) for p in paths]
    return extract_style_profile_from_texts(texts, profile_id=profile_id, name=name, house_rules=house_rules)
