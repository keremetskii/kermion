"""Cybercrime Intelligence: Infostealer Log ITDR Parser & Multilingual Underground Slang Decoder (CF-046).

1. Parses raw infostealer log structures (Lumma, StealC, Vidar, RedLine, Rhadamanthys):
   - `UserInformation.txt` / `system_info.txt` (HWID, IP, OS, geo)
   - `Passwords.txt` (URL, Username, Password)
   - `Cookies/*.txt` (Netscape cookie jar format — **distinguishing LIVE MFA-bypassing
     session cookies** from stale plaintext passwords to trigger immediate IdP session revocation!)
2. Normalizes CIS/Russian & underground cybercrime vernacular into clean English CTI terminology
   without losing operational meaning.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import time


SESSION_COOKIE_NAMES = {
    "estauth", "estauthpersistent", "fedauth", "rtfa", "sid", "session_id",
    "jsessionid", "phpsessid", "auth_token", "remember_user_token",
    "okta_sid", "idx", "aws-creds", "sso_session", "connect.sid",
}

CYBERCRIME_SLANG_GLOSSARY: dict[str, str] = {
    "матрас": "raw unorganized infostealer log dump (matras)",
    "matras": "raw unorganized infostealer log dump",
    "отработка": "manual/automated filtering & monetization of stolen logs for high-value targets (otrabotka)",
    "otrabotka": "filtering & monetization of stolen logs for corporate/crypto targets",
    "пролив": "traffic distribution / malvertising / SEO drive-by infection campaign (proliv)",
    "proliv": "malvertising / SEO infection distribution wave",
    "залив": "fraudulent wire/card cashout transfer (zaliv)",
    "дедик": "compromised or rented dedicated RDP/VPS server (dedik)",
    "dedik": "compromised/bulletproof RDP or VPS server",
    "база": "leaked credential or breach database (baza)",
    "мат": "fresh stolen credentials/cards/logs material (mat)",
    "облако логов": "subscription infostealer log cloud (Telegram/forum)",
    "крипт": "binary crypter / AV evasion packer service (crypt)",
}


@dataclass
class StealerHit:
    hit_kind: str       # LIVE_SESSION_COOKIE_MFA_BYPASS | STALE_COOKIE | CREDENTIAL_PAIR
    domain: str
    account_or_cookie: str
    severity: str       # CRITICAL | HIGH | MEDIUM
    recommended_action: str


@dataclass
class StealerLogTriageReport:
    log_root: str
    hwid: str | None
    victim_ip: str | None
    total_credentials: int
    total_cookies: int
    live_mfa_session_hits: list[StealerHit] = field(default_factory=list)
    corporate_credential_hits: list[StealerHit] = field(default_factory=list)


def triage_stealer_log_dir(
    log_dir: str | Path,
    target_domains: list[str],
    now_epoch: int | None = None,
) -> StealerLogTriageReport:
    """Parse an infostealer log archive directory and separate live MFA-bypassing cookies from passwords."""
    root = Path(log_dir)
    now = int(time.time()) if now_epoch is None else now_epoch
    watch_doms = [d.lower().lstrip(".") for d in target_domains]

    hwid: str | None = None
    victim_ip: str | None = None
    total_creds = 0
    total_cookies = 0
    live_cookie_hits: list[StealerHit] = []
    cred_hits: list[StealerHit] = []

    # 1. System Info
    for sys_name in ("UserInformation.txt", "system_info.txt", "System.txt"):
        sp = root / sys_name
        if sp.exists():
            txt = sp.read_text(encoding="utf-8", errors="ignore")
            m_hw = re.search(r"HWID\s*:\s*([A-Za-z0-9_-]+)", txt, re.I)
            m_ip = re.search(r"IP\s*:\s*([0-9.]+)", txt, re.I)
            if m_hw:
                hwid = m_hw.group(1)
            if m_ip:
                victim_ip = m_ip.group(1)

    # 2. Passwords.txt (URL / Username / Password blocks)
    pw_file = root / "Passwords.txt"
    if pw_file.exists():
        raw_pw = pw_file.read_text(encoding="utf-8", errors="ignore")
        blocks = re.split(r"\n\s*\n", raw_pw)
        for blk in blocks:
            m_url = re.search(r"(?:URL|Host)\s*:\s*(\S+)", blk, re.I)
            m_usr = re.search(r"(?:Username|User|Login)\s*:\s*(\S+)", blk, re.I)
            if not m_url:
                continue
            total_creds += 1
            url_val = m_url.group(1).lower()
            user_val = m_usr.group(1) if m_usr else "unknown"
            for wd in watch_doms:
                if wd in url_val:
                    cred_hits.append(
                        StealerHit(
                            hit_kind="CREDENTIAL_PAIR",
                            domain=wd,
                            account_or_cookie=user_val,
                            severity="HIGH",
                            recommended_action=f"Reset password & audit sign-in logs for '{user_val}' on '{wd}'.",
                        )
                    )
                    break

    # 3. Netscape Cookies/*.txt (domain \t flag \t path \t secure \t expiry \t name \t value)
    cookies_dir = root / "Cookies"
    if cookies_dir.exists():
        for cf in cookies_dir.glob("*.txt"):
            for ln in cf.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = ln.split("\t")
                if len(parts) < 7 or ln.startswith("#"):
                    continue
                total_cookies += 1
                dom = parts[0].lower().lstrip(".")
                try:
                    expiry = int(parts[4])
                except ValueError:
                    expiry = 0
                cname = parts[5].strip()
                is_unexpired = expiry == 0 or expiry > now
                is_auth_cookie = cname.lower() in SESSION_COOKIE_NAMES or "auth" in cname.lower() or "sess" in cname.lower()

                for wd in watch_doms:
                    if dom == wd or dom.endswith("." + wd):
                        if is_unexpired and is_auth_cookie:
                            live_cookie_hits.append(
                                StealerHit(
                                    hit_kind="LIVE_SESSION_COOKIE_MFA_BYPASS",
                                    domain=dom,
                                    account_or_cookie=f"{cname} (expires={expiry})",
                                    severity="CRITICAL",
                                    recommended_action=(
                                        f"IMMEDIATE IdP SESSION REVOCATION REQUIRED for '{dom}' — "
                                        f"unexpired auth cookie '{cname}' bypasses MFA even after password reset!"
                                    ),
                                )
                            )
                        break

    return StealerLogTriageReport(
        log_root=str(root),
        hwid=hwid,
        victim_ip=victim_ip,
        total_credentials=total_creds,
        total_cookies=total_cookies,
        live_mfa_session_hits=live_cookie_hits,
        corporate_credential_hits=cred_hits,
    )


def decode_underground_slang(text: str) -> tuple[str, dict[str, str]]:
    """Annotate recognized CIS/underground cybercrime slang terms without altering original quotes."""
    matched: dict[str, str] = {}
    low = text.lower()
    for term, meaning in CYBERCRIME_SLANG_GLOSSARY.items():
        if re.search(rf"\b{re.escape(term)}\b", low):
            matched[term] = meaning
    if not matched:
        return text, {}
    notes = "\n".join(f"  - `{k}` = {v}" for k, v in matched.items())
    return f"{text}\n\n[Cybercrime Slang Glossary Annotations]\n{notes}", matched
