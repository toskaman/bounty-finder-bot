"""
BountyFinder Bot - Passive OSINT & Attack-Surface Recon
Pure-stdlib passive discovery inspired by Subfinder, theHarvester, and Photon:
- Certificate Transparency (crt.sh) subdomain enumeration
- /.well-known/security.txt bug bounty policy parser
- GitHub repository metadata health & triage lookup
Strictly passive and bound by SSRF/URL policy validation.
"""

import json
import logging
import urllib.error
import urllib.request
from urllib.parse import urlparse

from config import USER_AGENT
from core.security import (
    BLOCKED_STATUS_CODES,
    STATUS_BLOCKED,
    STATUS_ERROR,
    STATUS_INVALID_URL,
    STATUS_NO_RESULTS,
    STATUS_OK,
    redact_secrets,
    scrub_untrusted_text,
    validate_github_repo_url,
    validate_public_url,
)

logger = logging.getLogger("PassiveOsintRecon")
MAX_HTTP_BYTES = 262_144


def extract_domain(url):
    """Return validated root-like hostname from a public http(s) URL, else ''."""
    cleaned = scrub_untrusted_text(str(url or "")).strip()
    if not validate_public_url(cleaned):
        return ""
    host = (urlparse(cleaned).hostname or "").strip().lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def parse_security_txt(raw_text):
    """Parse RFC 9116 security.txt fields after untrusted scrubbing."""
    clean = scrub_untrusted_text(str(raw_text or ""))
    fields = {"contact": [], "policy": [], "acknowledgments": [], "expires": ""}
    for line in clean.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if not v:
            continue
        if k == "contact" and len(fields["contact"]) < 5:
            fields["contact"].append(v)
        elif k == "policy" and len(fields["policy"]) < 3:
            fields["policy"].append(v)
        elif k == "acknowledgments" and len(fields["acknowledgments"]) < 3:
            fields["acknowledgments"].append(v)
        elif k == "expires" and not fields["expires"]:
            fields["expires"] = v
    return fields


def fetch_passive_subdomains(domain, limit=25, timeout=8):
    """Query crt.sh Certificate Transparency logs for passive subdomain mapping."""
    dom = scrub_untrusted_text(str(domain or "")).strip().lower().rstrip(".")
    if not dom or "." not in dom or any(ch.isspace() for ch in dom):
        return {"source": "crt.sh", "status": STATUS_INVALID_URL, "subdomains": [], "detail": "invalid domain"}

    url = f"https://crt.sh/?q=%25.{dom}&output=json"
    if not validate_public_url(url):
        return {"source": "crt.sh", "status": STATUS_INVALID_URL, "subdomains": [], "detail": "unsafe URL"}

    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read(MAX_HTTP_BYTES).decode("utf-8", errors="ignore")
        entries = json.loads(payload)
        subs = set()
        for row in entries if isinstance(entries, list) else []:
            raw_names = str(row.get("name_value") or "").splitlines()
            for candidate in raw_names:
                name = scrub_untrusted_text(candidate).strip().lower().lstrip("*.")
                if name and (name == dom or name.endswith("." + dom)) and " " not in name:
                    subs.add(name)
                    if len(subs) >= limit:
                        break
            if len(subs) >= limit:
                break
        sorted_subs = sorted(subs)
        return {
            "source": "crt.sh",
            "status": STATUS_OK if sorted_subs else STATUS_NO_RESULTS,
            "subdomains": sorted_subs,
            "detail": "",
        }
    except urllib.error.HTTPError as he:
        st = STATUS_BLOCKED if he.code in BLOCKED_STATUS_CODES else STATUS_ERROR
        return {"source": "crt.sh", "status": st, "subdomains": [], "detail": f"HTTP {he.code}"}
    except Exception as e:
        return {"source": "crt.sh", "status": STATUS_ERROR, "subdomains": [], "detail": redact_secrets(str(e))}


def fetch_security_txt(target_url, timeout=6):
    """Fetch /.well-known/security.txt for verified bounty contacts and policy URLs."""
    dom = extract_domain(target_url)
    if not dom:
        return {"source": "security.txt", "status": STATUS_INVALID_URL, "fields": {}, "detail": "invalid URL"}
    sec_url = f"https://{dom}/.well-known/security.txt"
    if not validate_public_url(sec_url):
        return {"source": "security.txt", "status": STATUS_INVALID_URL, "fields": {}, "detail": "unsafe URL"}
    try:
        req = urllib.request.Request(sec_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(32_768).decode("utf-8", errors="ignore")
        fields = parse_security_txt(body)
        has_data = bool(fields["contact"] or fields["policy"] or fields["acknowledgments"])
        return {
            "source": "security.txt",
            "status": STATUS_OK if has_data else STATUS_NO_RESULTS,
            "fields": fields,
            "detail": "",
        }
    except urllib.error.HTTPError as he:
        if he.code == 404:
            return {"source": "security.txt", "status": STATUS_NO_RESULTS, "fields": {}, "detail": "HTTP 404"}
        st = STATUS_BLOCKED if he.code in BLOCKED_STATUS_CODES else STATUS_ERROR
        return {"source": "security.txt", "status": st, "fields": {}, "detail": f"HTTP {he.code}"}
    except Exception as e:
        return {"source": "security.txt", "status": STATUS_ERROR, "fields": {}, "detail": redact_secrets(str(e))}


def fetch_github_repo_meta(repo_url, timeout=6):
    """Fetch public GitHub repo stars/language/activity metadata cleanly."""
    if not repo_url or not validate_github_repo_url(repo_url):
        return {"source": "github_meta", "status": STATUS_INVALID_URL, "meta": {}, "detail": "invalid GitHub repo"}
    parts = repo_url.rstrip("/").split("/")
    owner, repo = parts[-2], parts[-1].removesuffix(".git")
    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        req = urllib.request.Request(
            api_url,
            headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8", errors="ignore"))
        meta = {
            "full_name": scrub_untrusted_text(str(data.get("full_name") or f"{owner}/{repo}")),
            "stars": int(data.get("stargazers_count") or 0),
            "open_issues": int(data.get("open_issues_count") or 0),
            "language": scrub_untrusted_text(str(data.get("language") or "Unknown")),
            "default_branch": scrub_untrusted_text(str(data.get("default_branch") or "main")),
            "pushed_at": scrub_untrusted_text(str(data.get("pushed_at") or "")),
            "archived": bool(data.get("archived", False)),
        }
        return {"source": "github_meta", "status": STATUS_OK, "meta": meta, "detail": ""}
    except urllib.error.HTTPError as he:
        st = STATUS_BLOCKED if he.code in BLOCKED_STATUS_CODES else STATUS_ERROR
        return {"source": "github_meta", "status": st, "meta": {}, "detail": f"HTTP {he.code}"}
    except Exception as e:
        return {"source": "github_meta", "status": STATUS_ERROR, "meta": {}, "detail": redact_secrets(str(e))}


def run_passive_recon(target):
    """Run safe passive recon (crt.sh subdomains, security.txt, GitHub repo health) for a bounty target."""
    target_url = str((target or {}).get("url") or "")
    github_repo = str((target or {}).get("github_repo") or "")
    domain = extract_domain(target_url)

    ct_res = fetch_passive_subdomains(domain) if domain else {
        "source": "crt.sh", "status": STATUS_INVALID_URL, "subdomains": [], "detail": "no domain"
    }
    sec_res = fetch_security_txt(target_url) if domain else {
        "source": "security.txt", "status": STATUS_INVALID_URL, "fields": {}, "detail": "no domain"
    }
    gh_res = fetch_github_repo_meta(github_repo) if github_repo else {
        "source": "github_meta", "status": STATUS_NO_RESULTS, "meta": {}, "detail": "no github repo"
    }
    return {
        "domain": domain,
        "crt_sh": ct_res,
        "security_txt": sec_res,
        "github_meta": gh_res,
    }
