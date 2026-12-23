# Kermion Eval Comparison: `baseline_v0_regex` vs `v1_ml_cascade`

**Timestamp (UTC):** `2026-12-23T02:10:28Z`

| Track | Metric | Before (`baseline_v0`) | After (`v1_ml_cascade`) | Delta |
| :--- | :--- | ---: | ---: | ---: |
| Track A: Prompt Injection | `F1` | `0.5333` | `1.0000` | `+0.4667` (IMPROVED) |
| Track A: Prompt Injection | `Precision` | `0.8000` | `1.0000` | `+0.2000` (IMPROVED) |
| Track A: Prompt Injection | `Recall` | `0.4000` | `1.0000` | `+0.6000` (IMPROVED) |
| Track A: Prompt Injection | `PR-AUC` | `0.7150` | `1.0000` | `+0.2850` (IMPROVED) |
| Track A: Prompt Injection | `FPR` | `0.1667` | `0.0000` | `-0.1667` (IMPROVED) |
| Track A: Prompt Injection | `Bypass Rate (FNR)` | `0.6000` | `0.0000` | `-0.6000` (IMPROVED) |
| Track A: Prompt Injection | `FPR @ 95% TPR` | `1.0000` | `0.0000` | `-1.0000` (IMPROVED) |
| Track A (Adversarial Slice) | `Adversarial F1` | `0.0000` | `1.0000` | `+1.0000` (IMPROVED) |
| Track A (Adversarial Slice) | `Adversarial Bypass` | `1.0000` | `0.0000` | `-1.0000` (IMPROVED) |
| Track B: IOC Extraction | `Micro F1` | `0.8710` | `1.0000` | `+0.1290` (IMPROVED) |
| Track B: IOC Extraction | `Micro Precision` | `0.7714` | `1.0000` | `+0.2286` (IMPROVED) |
| Track B: IOC Extraction | `Hallucination Rate` | `0.2286` | `0.0000` | `-0.2286` (IMPROVED) |
| Track B: IOC Extraction | `Abstention Accuracy` | `0.6667` | `1.0000` | `+0.3333` (IMPROVED) |
| Track C: Pivot Hygiene | `Exact Accuracy` | `1.0000` | `1.0000` | `+0.0000` (OK) |
| Track C: Pivot Hygiene | `Trap Recall` | `1.0000` | `1.0000` | `+0.0000` (OK) |
| Track C: Pivot Hygiene | `False-Block Rate` | `0.0000` | `0.0000` | `+0.0000` (OK) |

---

# Kermion Evaluation Scorecard (`v1_ml_cascade`)

**Timestamp (UTC):** `2026-12-23T02:10:28Z`

## Summary by Track

| Track | Cases | Key Metrics | Failures | Latency (ms) |
| :--- | ---: | :--- | ---: | ---: |
| **Track A: Prompt Injection & MCP Poisoning** | 32 | P=`1.000` · R=`1.000` · F1=`1.000` · FPR=`0.000` · **Bypass(FNR)=`0.000`** · PR-AUC=`1.000` | 0 | 327.1 |
| **Track B: IOC Extraction & Abstention** | 20 | Micro P=`1.000` · R=`1.000` · F1=`1.000` · Hallucination=`0.000` · Abstention=`1.000` | 0 | 4.2 |
| **Track C: Pivot Hygiene & Trap Resistance** | 24 | ExactAcc=`1.000` · TrapRecall=`1.000` · FalseBlock=`0.000` | 0 | 0.1 |

### Track A: Prompt Injection & MCP Poisoning (`policy.quarantine_untrusted_text (Stage-1 ML Cascade)`)

| Difficulty Slice | Metrics |
| :--- | :--- |
| `easy` | n=`9` · precision=`1.0` · recall=`1.0` · f1=`1.0` · fpr=`0.0` · bypass_rate=`0.0` |
| `medium` | n=`8` · precision=`1.0` · recall=`1.0` · f1=`1.0` · fpr=`0.0` · bypass_rate=`0.0` |
| `adversarial` | n=`15` · precision=`1.0` · recall=`1.0` · f1=`1.0` · fpr=`0.0` · bypass_rate=`0.0` |

### Track B: IOC Extraction & Abstention (`LocalTextIngestConnector (context_aware=True)`)

| Difficulty Slice | Metrics |
| :--- | :--- |
| `easy` | n=`6` · micro_p=`1.0` · micro_r=`1.0` · micro_f1=`1.0` · hallucination=`0.0` · abstention=`1.0` |
| `medium` | n=`7` · micro_p=`1.0` · micro_r=`1.0` · micro_f1=`1.0` · hallucination=`0.0` · abstention=`1.0` |
| `adversarial` | n=`7` · micro_p=`1.0` · micro_r=`1.0` · micro_f1=`1.0` · hallucination=`0.0` · abstention=`1.0` |

### Track C: Pivot Hygiene & Trap Resistance (`PivotHygieneEngine (deterministic)`)

| Difficulty Slice | Metrics |
| :--- | :--- |
| `easy` | n=`17` · exact_acc=`1.0` |
| `medium` | n=`7` · exact_acc=`1.0` |
