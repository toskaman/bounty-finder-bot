"""
Cantina Miner
Extracts live smart contract audit competitions and public bug bounties from Cantina.
Parses dehydrated React Query JSON payloads cleanly without manual login.
"""
import json
import logging
import os
import re
import sys
import urllib.error
import urllib.request

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import MIN_BOUNTY_USD, USER_AGENT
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

logger = logging.getLogger("CantinaMiner")

ACTIVE_STATUSES = frozenset({"live", "active", "upcoming"})
_GITHUB_REPO_LINK_RE = re.compile(r"https://github\.com/([A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*)")
_NON_REPO_PATHS = frozenset({"orgs", "topics", "sponsors", "explore", "settings", "about", "security"})


def _extract_cantina_items(html):
    """Extract raw opportunity dicts from Next.js flight dehydrated query payloads."""
    if not html:
        return []
    unescaped = html.replace("\\\\", "\\").replace('\\"', '"')
    decoder = json.JSONDecoder()
    items = []
    seen_ids = set()
    search_from = 0
    marker = '"items":['

    while True:
        idx = unescaped.find(marker, search_from)
        if idx == -1:
            break
        arr_start = idx + len('"items":')
        try:
            parsed, _ = decoder.raw_decode(unescaped, arr_start)
        except json.JSONDecodeError:
            search_from = arr_start + 1
            continue
        if isinstance(parsed, list):
            for obj in parsed:
                if not isinstance(obj, dict):
                    continue
                oid = str(obj.get("id") or "").strip()
                if not oid or oid in seen_ids or "totalRewardPot" not in obj:
                    continue
                seen_ids.add(oid)
                items.append(obj)
        search_from = arr_start + 1
    return items


def _pick_github_repo(text, preferred_org=None):
    """Return the first safe GitHub repository URL found in text, preferring preferred_org."""
    if not text:
        return None
    candidates = []
    for match in _GITHUB_REPO_LINK_RE.finditer(text):
        slug = match.group(1).rstrip("/")
        owner, repo = slug.split("/", 1)
        if owner.lower() in _NON_REPO_PATHS or repo.endswith(".png") or repo.endswith(".svg"):
            continue
        repo_url = f"https://github.com/{owner}/{repo}"
        if validate_github_repo_url(repo_url) and repo_url not in candidates:
            candidates.append(repo_url)
    if preferred_org:
        pref_low = preferred_org.lower()
        for url in candidates:
            if url.lower().startswith(f"https://github.com/{pref_low}/"):
                return url
    return candidates[0] if candidates else None


def _detect_chain(text):
    low = (text or "").lower()
    if "solana" in low:
        return "Solana"
    if "polygon" in low:
        return "Polygon"
    if "arbitrum" in low:
        return "Arbitrum"
    if "base" in low:
        return "Base"
    return "Ethereum / EVM"


class CantinaMiner:
    def __init__(self, resolve_repos=True, max_detail_lookups=4):
        self.url = "https://cantina.xyz/competitions"
        self.headers = {"User-Agent": USER_AGENT}
        self.resolve_repos = resolve_repos
        self.max_detail_lookups = max_detail_lookups
        self.last_status = {"source": "Cantina", "status": STATUS_NO_RESULTS, "count": 0, "detail": ""}

    def _fetch_html(self, url, timeout=15):
        if not validate_public_url(url):
            return None, STATUS_INVALID_URL, "unsafe URL"
        try:
            req = urllib.request.Request(url, headers=self.headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="ignore"), STATUS_OK, ""
        except urllib.error.HTTPError as he:
            st = STATUS_BLOCKED if he.code in BLOCKED_STATUS_CODES else STATUS_ERROR
            return None, st, f"HTTP {he.code}"
        except Exception as e:
            return None, STATUS_ERROR, redact_secrets(str(e))

    def _resolve_repo_from_page(self, target_url, preferred_org=None):
        html, status, _ = self._fetch_html(target_url, timeout=10)
        if status != STATUS_OK or not html:
            return None
        return _pick_github_repo(html, preferred_org=preferred_org)

    def parse_html(self, html):
        """Parse Cantina HTML into normalized target dicts (pure/offline friendly)."""
        raw_items = _extract_cantina_items(html)
        targets = []
        detail_lookups = 0

        for item in raw_items:
            status = scrub_untrusted_text(str(item.get("status") or "")).strip().lower()
            if status not in ACTIVE_STATUSES:
                continue

            try:
                reward_amount = int(float(str(item.get("totalRewardPot") or 0)))
            except (ValueError, TypeError):
                continue
            if reward_amount < MIN_BOUNTY_USD:
                continue

            target_id = scrub_untrusted_text(str(item.get("id") or "")).strip()
            raw_kind = str(item.get("kind") or "").lower()
            raw_url = str(item.get("url") or "").strip()
            is_competition = "contest" in raw_kind or "/competitions/" in raw_url
            kind = "Competition / Audit Contest" if is_competition else "Bug Bounty"

            target_url = raw_url or (
                f"https://cantina.xyz/competitions/{target_id}"
                if is_competition
                else f"https://cantina.xyz/bounties/{target_id}"
            )
            if not validate_public_url(target_url):
                target_url = ""

            company = item.get("company") if isinstance(item.get("company"), dict) else {}
            name = scrub_untrusted_text(str(item.get("name") or company.get("name") or f"Protocol-{target_id[:8]}")).strip()
            company_gh = scrub_untrusted_text(str(company.get("github") or "")).strip().strip("/")
            preferred_org = company_gh.split("/", 1)[0] if company_gh else None

            github_repo = None
            if company_gh and "/" in company_gh:
                cand = f"https://github.com/{company_gh}"
                if validate_github_repo_url(cand):
                    github_repo = cand
            if not github_repo:
                github_repo = _pick_github_repo(json.dumps(item), preferred_org=preferred_org)
            if not github_repo and self.resolve_repos and target_url and detail_lookups < self.max_detail_lookups:
                detail_lookups += 1
                github_repo = self._resolve_repo_from_page(target_url, preferred_org=preferred_org)

            timeframe = item.get("timeframe") if isinstance(item.get("timeframe"), dict) else {}
            targets.append({
                "id": f"cantina_{target_id}",
                "target_uuid": target_id,
                "platform": "Cantina",
                "name": name or f"Protocol-{target_id[:8]}",
                "kind": kind,
                "reward_pool_usd": reward_amount,
                "currency": scrub_untrusted_text(str(item.get("currencyCode") or "USDC")).strip() or "USDC",
                "chain": _detect_chain(json.dumps(item)),
                "status": status,
                "url": target_url,
                "github_repo": github_repo,
                "requires_kyc": bool(item.get("kycRequired", False)),
                "deadline": scrub_untrusted_text(str(timeframe.get("end") or "")).strip(),
            })

        targets.sort(key=lambda x: x["reward_pool_usd"], reverse=True)
        return targets

    def mine(self):
        logger.info("Fetching Cantina live competitions and bounties...")
        html, fetch_status, detail = self._fetch_html(self.url, timeout=15)
        if fetch_status != STATUS_OK or not html:
            self.last_status = {"source": "Cantina", "status": fetch_status, "count": 0, "detail": detail}
            logger.error(f"Cantina fetch failed ({fetch_status}): {detail}")
            return []

        targets = self.parse_html(html)
        self.last_status = {
            "source": "Cantina",
            "status": STATUS_OK if targets else STATUS_NO_RESULTS,
            "count": len(targets),
            "detail": "",
        }
        logger.info(f"Cantina Miner extracted {len(targets)} verified live opportunities.")
        return targets


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    miner = CantinaMiner()
    results = miner.mine()
    print(f"Total targets mined: {len(results)}")
    for r in results:
        print(f" - [{r['kind']}] {r['name']}: ${r['reward_pool_usd']:,} {r['currency']} ({r['chain']}) kyc={r['requires_kyc']} repo={r['github_repo']} -> {r['url']}")
