"""
Web2 Bug Bounty Miners (HackerOne, Bugcrowd, YesWeHack)
Discovers open paid bug bounty programs (including Tech/AI companies and Web2/API scopes)
with strict in-scope / out-of-scope domain separation. Zero login required.
"""
import json
import logging
import os
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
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

logger = logging.getLogger("Web2BountyMiner")

MIN_WEB2_PAYOUT_USD = 1500
MAX_PROGRAMS_PER_PLATFORM = 40

HACKERONE_DATA_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json"
BUGCROWD_DATA_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json"
YESWEHACK_DATA_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json"

_HOST_RE = re.compile(r"^(?:\*\.)?([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)$")


def _extract_domain_pattern(raw_target):
    """Normalize a scope entry into (clean_domain, is_wildcard) or (None, False)."""
    text = scrub_untrusted_text(str(raw_target or "")).strip().lower()
    if not text or " " in text:
        return None, False
    if text.startswith("http://") or text.startswith("https://"):
        host = (urlparse(text).hostname or "").strip().lower().rstrip(".")
        if not host:
            return None, False
        is_wild = host.startswith("*.")
        clean = host[2:] if is_wild else host
        return (clean, is_wild) if _HOST_RE.match(clean) else (None, False)
    is_wild = text.startswith("*.")
    candidate = text[2:] if is_wild else text
    candidate = candidate.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if _HOST_RE.match(candidate):
        return candidate, is_wild
    return None, False


def _partition_scopes(in_scope_list, out_scope_list, text_keys=("target", "uri", "asset_identifier")):
    """Split in-scope and out-of-scope entries into clean domain lists and optional GitHub repo."""
    wildcards = []
    domains = []
    out_of_scope = []
    github_repo = None

    def _iter_texts(items):
        for entry in items or []:
            if not isinstance(entry, dict):
                continue
            for key in text_keys:
                val = entry.get(key)
                if val:
                    yield entry, str(val).strip()
                    break

    for entry, val in _iter_texts(out_scope_list):
        dom, _ = _extract_domain_pattern(val)
        if dom and dom not in out_of_scope:
            out_of_scope.append(dom)

    out_set = set(out_of_scope)
    for entry, val in _iter_texts(in_scope_list):
        if entry.get("eligible_for_bounty") is False:
            continue
        asset_type = str(entry.get("asset_type") or entry.get("type") or "").upper()
        if "GITHUB" in asset_type or val.startswith("https://github.com/"):
            if not github_repo and validate_github_repo_url(val):
                github_repo = val
        dom, is_wild = _extract_domain_pattern(val)
        if not dom or dom in out_set or dom == "github.com":
            continue
        if is_wild and dom not in wildcards:
            wildcards.append(dom)
        elif dom not in domains:
            domains.append(dom)

    return wildcards[:10], domains[:15], out_of_scope[:25], github_repo


class _BaseFeedMiner:
    platform_name = "Web2"
    feed_url = ""

    def __init__(self, max_items=MAX_PROGRAMS_PER_PLATFORM):
        self.max_items = max_items
        self.headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        self.last_status = {"source": self.platform_name, "status": STATUS_NO_RESULTS, "count": 0, "detail": ""}

    def _fetch_json(self, timeout=25):
        if not validate_public_url(self.feed_url):
            self.last_status = {"source": self.platform_name, "status": STATUS_INVALID_URL, "count": 0, "detail": "unsafe URL"}
            return None
        try:
            req = urllib.request.Request(self.feed_url, headers=self.headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            return json.loads(raw)
        except urllib.error.HTTPError as he:
            st = STATUS_BLOCKED if he.code in BLOCKED_STATUS_CODES else STATUS_ERROR
            self.last_status = {"source": self.platform_name, "status": st, "count": 0, "detail": f"HTTP {he.code}"}
            logger.error(f"{self.platform_name} HTTP {he.code} ({st})")
            return None
        except Exception as e:
            detail = redact_secrets(str(e))
            self.last_status = {"source": self.platform_name, "status": STATUS_ERROR, "count": 0, "detail": detail}
            logger.error(f"{self.platform_name} fetch error: {detail}")
            return None

    def parse_programs(self, data):
        raise NotImplementedError

    def mine(self):
        logger.info(f"Mining live {self.platform_name} paid bug bounty programs...")
        data = self._fetch_json()
        if data is None:
            return []
        targets = self.parse_programs(data)
        self.last_status = {
            "source": self.platform_name,
            "status": STATUS_OK if targets else STATUS_NO_RESULTS,
            "count": len(targets),
            "detail": "",
        }
        logger.info(f"{self.platform_name} Miner extracted {len(targets)} high-signal paid targets.")
        return targets


class HackerOneMiner(_BaseFeedMiner):
    platform_name = "HackerOne"
    feed_url = HACKERONE_DATA_URL

    def parse_programs(self, data):
        if not isinstance(data, list):
            return []
        targets = []
        for item in data:
            if not isinstance(item, dict):
                continue
            if not item.get("offers_bounties"):
                continue
            if str(item.get("submission_state") or "").lower() != "open":
                continue

            handle = scrub_untrusted_text(str(item.get("handle") or "")).strip()
            name = scrub_untrusted_text(str(item.get("name") or handle)).strip()
            if not handle or not name:
                continue

            t_obj = item.get("targets") if isinstance(item.get("targets"), dict) else {}
            in_scope = t_obj.get("in_scope") or []
            out_scope = t_obj.get("out_of_scope") or []
            wildcards, domains, out_of_scope, github_repo = _partition_scopes(in_scope, out_scope)
            if not wildcards and not domains and not github_repo:
                continue

            prog_url = scrub_untrusted_text(str(item.get("url") or f"https://hackerone.com/{handle}")).strip()
            if not validate_public_url(prog_url):
                prog_url = ""

            # Rank estimate: wildcard + response efficiency + critical bounty tier
            has_crit = any(str(e.get("max_severity") or "").lower() == "critical" for e in in_scope if isinstance(e, dict))
            eff = int(item.get("response_efficiency_percentage") or 0)
            est_pool = 10000 if has_crit else 5000
            scope_weight = (2 if wildcards else 0) + (2 if github_repo else 0) + (1 if eff >= 80 else 0)

            targets.append({
                "id": f"hackerone_{handle}",
                "platform": "HackerOne",
                "name": name,
                "kind": "Web2 Bug Bounty",
                "reward_pool_usd": est_pool,
                "currency": "USD",
                "chain": "Web2 / API",
                "status": "live",
                "url": prog_url,
                "github_repo": github_repo,
                "wildcard_domains": wildcards,
                "in_scope_domains": domains,
                "out_of_scope_domains": out_of_scope,
                "response_efficiency": eff,
                "requires_kyc": False,
                "_rank_weight": (scope_weight, len(wildcards), eff, len(domains)),
            })

        targets.sort(key=lambda x: x.pop("_rank_weight", (0, 0, 0, 0)), reverse=True)
        return targets[:self.max_items]


class BugcrowdMiner(_BaseFeedMiner):
    platform_name = "Bugcrowd"
    feed_url = BUGCROWD_DATA_URL

    def parse_programs(self, data):
        if not isinstance(data, list):
            return []
        targets = []
        for idx, item in enumerate(data):
            if not isinstance(item, dict):
                continue
            try:
                max_payout = int(float(item.get("max_payout") or 0))
            except (TypeError, ValueError):
                max_payout = 0
            if max_payout < MIN_WEB2_PAYOUT_USD:
                continue

            name = scrub_untrusted_text(str(item.get("name") or "")).strip()
            prog_url = scrub_untrusted_text(str(item.get("url") or "")).strip()
            if not name:
                continue
            if prog_url and not validate_public_url(prog_url):
                prog_url = ""

            t_obj = item.get("targets") if isinstance(item.get("targets"), dict) else {}
            wildcards, domains, out_of_scope, github_repo = _partition_scopes(
                t_obj.get("in_scope") or [], t_obj.get("out_of_scope") or []
            )
            if not wildcards and not domains and not github_repo:
                continue

            slug = prog_url.rstrip("/").split("/")[-1] if prog_url else f"bc_{idx}"
            targets.append({
                "id": f"bugcrowd_{slug}",
                "platform": "Bugcrowd",
                "name": name,
                "kind": "Web2 Bug Bounty",
                "reward_pool_usd": max_payout,
                "currency": "USD",
                "chain": "Web2 / API",
                "status": "live",
                "url": prog_url,
                "github_repo": github_repo,
                "wildcard_domains": wildcards,
                "in_scope_domains": domains,
                "out_of_scope_domains": out_of_scope,
                "requires_kyc": False,
            })

        targets.sort(key=lambda x: (len(x.get("wildcard_domains", [])) > 0, x["reward_pool_usd"]), reverse=True)
        return targets[:self.max_items]


class YesWeHackMiner(_BaseFeedMiner):
    platform_name = "YesWeHack"
    feed_url = YESWEHACK_DATA_URL

    def parse_programs(self, data):
        if not isinstance(data, list):
            return []
        targets = []
        for item in data:
            if not isinstance(item, dict):
                continue
            if item.get("disabled") or not item.get("public", True):
                continue
            try:
                max_bounty = int(float(item.get("max_bounty") or 0))
            except (TypeError, ValueError):
                max_bounty = 0
            if max_bounty < MIN_WEB2_PAYOUT_USD:
                continue

            pid = scrub_untrusted_text(str(item.get("id") or "")).strip()
            name = scrub_untrusted_text(str(item.get("name") or pid)).strip()
            if not pid or not name:
                continue

            t_obj = item.get("targets") if isinstance(item.get("targets"), dict) else {}
            wildcards, domains, out_of_scope, github_repo = _partition_scopes(
                t_obj.get("in_scope") or [], t_obj.get("out_of_scope") or []
            )
            if not wildcards and not domains and not github_repo:
                continue

            prog_url = f"https://yeswehack.com/programs/{pid}"
            if not validate_public_url(prog_url):
                prog_url = ""

            targets.append({
                "id": f"yeswehack_{pid}",
                "platform": "YesWeHack",
                "name": name,
                "kind": "Web2 Bug Bounty",
                "reward_pool_usd": max_bounty,
                "currency": "EUR / USD",
                "chain": "Web2 / API",
                "status": "live",
                "url": prog_url,
                "github_repo": github_repo,
                "wildcard_domains": wildcards,
                "in_scope_domains": domains,
                "out_of_scope_domains": out_of_scope,
                "requires_kyc": False,
            })

        targets.sort(key=lambda x: (len(x.get("wildcard_domains", [])) > 0, x["reward_pool_usd"]), reverse=True)
        return targets[:self.max_items]
