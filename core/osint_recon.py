"""
BountyFinder Bot - Passive OSINT & Attack-Surface Recon
Pure-stdlib passive discovery inspired by Subfinder, theHarvester, and Photon:
- Certificate Transparency (crt.sh) subdomain enumeration
- /.well-known/security.txt bug bounty policy parser
- GitHub repository metadata health & triage lookup
Strictly passive and bound by SSRF/URL policy validation.
"""

import ipaddress
import json
import logging
import re
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse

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


_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,38}$")


def fetch_passive_dns(domain, timeout=6):
    """Amass/SpiderFoot-style passive DNS-over-HTTPS (A, MX, TXT) lookup via dns.google."""
    dom = scrub_untrusted_text(str(domain or "")).strip().lower().rstrip(".")
    if not dom or "." not in dom or any(ch.isspace() for ch in dom):
        return {"source": "dns_doh", "status": STATUS_INVALID_URL, "records": {"A": [], "MX": [], "TXT": []}, "detail": "invalid domain"}

    records = {"A": [], "MX": [], "TXT": []}
    any_ok = False
    last_detail = ""
    for rtype in ("A", "MX", "TXT"):
        url = f"https://dns.google/resolve?name={quote(dom)}&type={rtype}"
        if not validate_public_url(url):
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8", errors="ignore"))
            any_ok = True
            for ans in data.get("Answer") or []:
                val = scrub_untrusted_text(str(ans.get("data") or "")).strip()
                if not val:
                    continue
                if rtype == "A":
                    try:
                        ip = ipaddress.IPv4Address(val)
                        if ip.is_global and str(ip) not in records["A"]:
                            records["A"].append(str(ip))
                    except ValueError:
                        continue
                elif val not in records[rtype] and len(records[rtype]) < 15:
                    records[rtype].append(val)
        except urllib.error.HTTPError as he:
            last_detail = f"HTTP {he.code}"
            if he.code in BLOCKED_STATUS_CODES:
                return {"source": "dns_doh", "status": STATUS_BLOCKED, "records": records, "detail": last_detail}
        except Exception as e:
            last_detail = redact_secrets(str(e))

    total = sum(len(v) for v in records.values())
    st = STATUS_OK if total else (STATUS_NO_RESULTS if any_ok else STATUS_ERROR)
    return {"source": "dns_doh", "status": st, "records": records, "detail": last_detail}


def check_dev_footprint(handle, timeout=5):
    """Sherlock-inspired verified developer registry footprint check (GitHub, npm, PyPI)."""
    clean = scrub_untrusted_text(str(handle or "")).strip()
    if not clean or not _HANDLE_RE.match(clean):
        return {"source": "dev_footprint", "status": STATUS_INVALID_URL, "handle": clean, "platforms": {}}

    checks = {
        "github": f"https://api.github.com/users/{quote(clean)}",
        "npm": f"https://registry.npmjs.org/{quote(clean.lower())}",
        "pypi": f"https://pypi.org/pypi/{quote(clean)}/json",
    }
    platforms = {}
    for name, url in checks.items():
        if not validate_public_url(url):
            platforms[name] = {"found": False, "status": STATUS_INVALID_URL, "url": ""}
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                found = 200 <= getattr(resp, "status", 200) < 300
                platforms[name] = {"found": found, "status": STATUS_OK if found else STATUS_NO_RESULTS, "url": url}
        except urllib.error.HTTPError as he:
            if he.code == 404:
                platforms[name] = {"found": False, "status": STATUS_NO_RESULTS, "url": url}
            else:
                st = STATUS_BLOCKED if he.code in BLOCKED_STATUS_CODES else STATUS_ERROR
                platforms[name] = {"found": False, "status": st, "url": url}
        except Exception:
            platforms[name] = {"found": False, "status": STATUS_ERROR, "url": url}

    any_found = any(p["found"] for p in platforms.values())
    return {
        "source": "dev_footprint",
        "status": STATUS_OK if any_found else STATUS_NO_RESULTS,
        "handle": clean,
        "platforms": platforms,
    }


def build_osint_graph(recon):
    """SpiderFoot-style entity relation graph connecting domain, DNS, security contacts & repos."""
    domain = str((recon or {}).get("domain") or "").strip()
    edges = []
    seen = set()

    def _add(src, rel, dst):
        if src and dst and (src, rel, dst) not in seen:
            seen.add((src, rel, dst))
            edges.append({"source": src, "relation": rel, "target": dst})

    for sub in ((recon.get("crt_sh") or {}).get("subdomains") or [])[:25]:
        _add(domain, "HAS_SUBDOMAIN", sub)
    dns_rec = (recon.get("dns_doh") or {}).get("records") or {}
    for ip in dns_rec.get("A") or []:
        _add(domain, "RESOLVES_TO_IP", ip)
    for mx in dns_rec.get("MX") or []:
        _add(domain, "USES_MX", mx)
    for contact in (((recon.get("security_txt") or {}).get("fields") or {}).get("contact") or []):
        _add(domain, "SECURITY_CONTACT", contact)
    gh_meta = (recon.get("github_meta") or {}).get("meta") or {}
    if gh_meta.get("full_name"):
        _add(domain or "target", "HOSTS_REPO", gh_meta["full_name"])
    dev = recon.get("dev_footprint") or {}
    handle = dev.get("handle") or ""
    for plat, info in (dev.get("platforms") or {}).items():
        if info.get("found"):
            _add(handle or domain or "target", f"PRESENT_ON_{plat.upper()}", info.get("url") or plat)
    return edges


def run_passive_recon(target):
    """Run passive recon (crt.sh, dns.google DoH, security.txt, GitHub health, dev footprint, OSINT graph)."""
    target_url = str((target or {}).get("url") or "")
    github_repo = str((target or {}).get("github_repo") or "")
    domain = extract_domain(target_url)

    ct_res = fetch_passive_subdomains(domain) if domain else {
        "source": "crt.sh", "status": STATUS_INVALID_URL, "subdomains": [], "detail": "no domain"
    }
    dns_res = fetch_passive_dns(domain) if domain else {
        "source": "dns_doh", "status": STATUS_INVALID_URL, "records": {"A": [], "MX": [], "TXT": []}, "detail": "no domain"
    }
    sec_res = fetch_security_txt(target_url) if domain else {
        "source": "security.txt", "status": STATUS_INVALID_URL, "fields": {}, "detail": "no domain"
    }
    gh_res = fetch_github_repo_meta(github_repo) if github_repo else {
        "source": "github_meta", "status": STATUS_NO_RESULTS, "meta": {}, "detail": "no github repo"
    }

    handle = ""
    if github_repo and validate_github_repo_url(github_repo):
        handle = github_repo.rstrip("/").split("/")[-2]
    dev_res = check_dev_footprint(handle) if handle else {
        "source": "dev_footprint", "status": STATUS_NO_RESULTS, "handle": "", "platforms": {}
    }

    recon = {
        "domain": domain,
        "crt_sh": ct_res,
        "dns_doh": dns_res,
        "security_txt": sec_res,
        "github_meta": gh_res,
        "dev_footprint": dev_res,
    }
    recon["osint_graph"] = build_osint_graph(recon)
    return recon
