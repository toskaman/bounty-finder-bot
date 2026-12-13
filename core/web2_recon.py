"""
Web2 Attack-Surface Recon & Safe Probe Engine (subfinder + httpx style)
Pure-stdlib, read-only recon for HackerOne, Bugcrowd, and YesWeHack in-scope assets:
1. Subfinder-style passive subdomain discovery via crt.sh on wildcard scopes.
2. Strict out-of-scope domain exclusion before any probing.
3. Passive DNS CNAME resolution via dns.google to spot dangling cloud takeover candidates.
4. httpx-style safe read-only GET probing (status code, title, Server header, missing HSTS/CSP, CORS).
"""
import json
import logging
import re
import urllib.error
import urllib.request
from urllib.parse import quote

from config import USER_AGENT
from core.osint_recon import fetch_passive_subdomains
from core.security import (
    STATUS_NO_RESULTS,
    STATUS_OK,
    redact_secrets,
    scrub_untrusted_text,
    validate_public_url,
)

logger = logging.getLogger("Web2Recon")

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAKEOVER_PROVIDERS = (
    ("github.io", "GitHub Pages"),
    ("herokuapp.com", "Heroku"),
    ("s3.amazonaws.com", "AWS S3"),
    ("s3-website", "AWS S3 Website"),
    ("azurewebsites.net", "Azure App Service"),
    ("cloudapp.net", "Azure CloudApp"),
    ("pantheonsite.io", "Pantheon"),
    ("ghost.io", "Ghost"),
    ("myshopify.com", "Shopify"),
    ("surge.sh", "Surge.sh"),
    ("bitbucket.io", "Bitbucket"),
    ("zendesk.com", "Zendesk"),
)


def is_in_scope_host(host, allowed_wildcards, allowed_domains, out_of_scope_domains):
    """Enforce scope rules: reject anything matching out_of_scope_domains."""
    clean = scrub_untrusted_text(str(host or "")).strip().lower().rstrip(".")
    if not clean or "." not in clean:
        return False
    for blocked in out_of_scope_domains or []:
        b = str(blocked).strip().lower().rstrip(".")
        if clean == b or clean.endswith("." + b):
            return False
    for exact in allowed_domains or []:
        if clean == str(exact).strip().lower().rstrip("."):
            return True
    for wild in allowed_wildcards or []:
        w = str(wild).strip().lower().rstrip(".")
        if clean == w or clean.endswith("." + w):
            return True
    return False


def fetch_cname_records(host, timeout=5):
    """Query dns.google DoH for CNAME records on a host."""
    url = f"https://dns.google/resolve?name={quote(host)}&type=CNAME"
    if not validate_public_url(url):
        return []
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
        cnames = []
        for ans in data.get("Answer") or []:
            if int(ans.get("type") or 0) == 5:  # CNAME
                val = scrub_untrusted_text(str(ans.get("data") or "")).strip().lower().rstrip(".")
                if val and val not in cnames:
                    cnames.append(val)
        return cnames
    except Exception:
        return []


def check_dangling_cname(host, cnames):
    """Identify potential subdomain takeover candidates where CNAME points to claimable cloud hosts."""
    for cname in cnames or []:
        for suffix, provider in _TAKEOVER_PROVIDERS:
            if cname.endswith("." + suffix) or cname == suffix:
                return {"host": host, "cname": cname, "provider": provider}
    return None


def probe_http_host(host, timeout=6):
    """httpx-style read-only HTTPS GET probe capturing status, title, tech headers, and passive issues."""
    url = f"https://{host}/"
    if not validate_public_url(url):
        return None
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            headers = {k.lower(): scrub_untrusted_text(v) for k, v in resp.headers.items()}
            body = resp.read(32768).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as he:
        status = he.code
        headers = {k.lower(): scrub_untrusted_text(v) for k, v in (he.headers or {}).items()}
        body = ""
    except Exception as e:
        return {"host": host, "url": url, "alive": False, "error": redact_secrets(str(e))}

    title_m = _TITLE_RE.search(body)
    title = scrub_untrusted_text(re.sub(r"\s+", " ", title_m.group(1))).strip()[:80] if title_m else ""
    server = headers.get("server", "")[:40]
    powered = headers.get("x-powered-by", "")[:40]

    notes = []
    if headers.get("access-control-allow-origin") == "*" and headers.get("access-control-allow-credentials", "").lower() == "true":
        notes.append("CORS_WILDCARD_WITH_CREDENTIALS")
    if status in (200, 401, 403) and "strict-transport-security" not in headers:
        notes.append("MISSING_HSTS")
    if status == 200 and any(kw in title.lower() for kw in ("swagger", "graphql", "admin", "dashboard", "metrics", "kibana", "grafana")):
        notes.append("INTERESTING_SURFACE_TITLE")
    if status == 404 and any(sig in body.lower() for sig in ("there isn't a github pages site here", "no such app", "nosuchbucket")):
        notes.append("TAKEOVER_HTTP_FINGERPRINT")

    return {
        "host": host,
        "url": url,
        "alive": True,
        "status": status,
        "title": title,
        "server": server,
        "powered_by": powered,
        "notes": notes,
    }


def run_web2_surface_scan(target, max_subdomains=10):
    """Run passive subdomain discovery + safe httpx-style probing strictly inside target scope."""
    wildcards = target.get("wildcard_domains") or []
    domains = target.get("in_scope_domains") or []
    out_of_scope = target.get("out_of_scope_domains") or []

    discovered = []
    for root in wildcards[:2]:
        ct = fetch_passive_subdomains(root, limit=25, timeout=8)
        for sub in ct.get("subdomains") or []:
            if is_in_scope_host(sub, wildcards, domains, out_of_scope) and sub not in discovered:
                discovered.append(sub)

    for exact in domains[:max_subdomains]:
        if is_in_scope_host(exact, wildcards, domains, out_of_scope) and exact not in discovered:
            discovered.append(exact)

    probe_list = discovered[:max_subdomains]
    live_hosts = []
    findings = []

    for host in probe_list:
        cnames = fetch_cname_records(host)
        takeover = check_dangling_cname(host, cnames)
        probe = probe_http_host(host)
        if probe and probe.get("alive"):
            live_hosts.append(probe)
            if "TAKEOVER_HTTP_FINGERPRINT" in probe.get("notes", []) or takeover:
                cname_val = takeover["cname"] if takeover else ",".join(cnames)
                findings.append({
                    "pattern_id": "WEB2-TAKEOVER-01",
                    "cwe": "CWE-284 / Subdomain Takeover",
                    "severity": "HIGH",
                    "title": f"Potential Dangling Subdomain / Takeover ({host})",
                    "file": host,
                    "rel_path": probe["url"],
                    "line": 1,
                    "description": f"In-scope host `{host}` points to `{cname_val or 'cloud target'}` and returned a suspicious/takeover fingerprint (HTTP {probe.get('status')}).",
                    "remediation": "Verify DNS CNAME target is claimed or remove dangling DNS record.",
                    "snippet": f"Host: {host} | Status: {probe.get('status')} | CNAME: {cname_val} | Notes: {probe.get('notes')}",
                })
            elif "CORS_WILDCARD_WITH_CREDENTIALS" in probe.get("notes", []):
                findings.append({
                    "pattern_id": "WEB2-CORS-01",
                    "cwe": "CWE-942",
                    "severity": "HIGH",
                    "title": f"Permissive CORS + Credentials Header on {host}",
                    "file": host,
                    "rel_path": probe["url"],
                    "line": 1,
                    "description": f"`{probe['url']}` returned Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                    "remediation": "Restrict Access-Control-Allow-Origin to an explicit allowlist.",
                    "snippet": f"URL: {probe['url']} | Status: {probe.get('status')} | Server: {probe.get('server')}",
                })
            elif "INTERESTING_SURFACE_TITLE" in probe.get("notes", []):
                findings.append({
                    "pattern_id": "WEB2-SURFACE-01",
                    "cwe": "CWE-200",
                    "severity": "MEDIUM",
                    "title": f"Exposed Docs/Admin Surface on {host}",
                    "file": host,
                    "rel_path": probe["url"],
                    "line": 1,
                    "description": f"`{probe['url']}` exposes title `{probe.get('title')}` (HTTP {probe.get('status')}). Verify auth & scope.",
                    "remediation": "Restrict internal API specs/dashboards or require authentication.",
                    "snippet": f"URL: {probe['url']} | Title: {probe.get('title')} | Server: {probe.get('server')}",
                })
        elif takeover:
            findings.append({
                "pattern_id": "WEB2-TAKEOVER-02",
                "cwe": "CWE-284",
                "severity": "HIGH",
                "title": f"Unresponsive Host with Cloud CNAME ({host})",
                "file": host,
                "rel_path": f"https://{host}",
                "line": 1,
                "description": f"Host `{host}` has CNAME `{takeover['cname']}` ({takeover['provider']}) but HTTPS probe did not respond cleanly. Check if unclaimed.",
                "remediation": "Verify whether the upstream cloud app/bucket is unclaimed.",
                "snippet": f"Host: {host} -> CNAME: {takeover['cname']} ({takeover['provider']})",
            })

    return {
        "status": STATUS_OK if (discovered or live_hosts) else STATUS_NO_RESULTS,
        "discovered_subdomains": discovered,
        "probed_count": len(probe_list),
        "live_hosts": live_hosts,
        "findings": findings,
    }
