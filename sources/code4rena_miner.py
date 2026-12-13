"""
Code4rena Miner
Extracts live & upcoming Web3 audit contests with public GitHub repos from Code4rena.
No login required.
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

logger = logging.getLogger("Code4renaMiner")

ACTIVE_STATUSES = frozenset({"live", "active", "soon", "upcoming", "pre-contest"})
_USD_AMOUNT_RE = re.compile(r"\$+\s*([0-9][0-9,]*)")


def _parse_usd_amount(formatted_amount):
    if not formatted_amount:
        return 0
    m = _USD_AMOUNT_RE.search(str(formatted_amount))
    if not m:
        return 0
    try:
        return int(m.group(1).replace(",", ""))
    except ValueError:
        return 0


def _extract_code4rena_contests(html):
    """Extract contest JSON dicts from Next.js App Router flight chunks."""
    if not html:
        return []
    unescaped = html.replace("\\\\", "\\").replace('\\"', '"')
    decoder = json.JSONDecoder()
    contests = []
    seen_slugs = set()
    search_from = 0
    marker = '{"auditType":'

    while True:
        idx = unescaped.find(marker, search_from)
        if idx == -1:
            break
        try:
            obj, _ = decoder.raw_decode(unescaped, idx)
        except json.JSONDecodeError:
            search_from = idx + 1
            continue
        if isinstance(obj, dict):
            slug = str(obj.get("slug") or obj.get("contestId") or "").strip()
            if slug and slug not in seen_slugs:
                seen_slugs.add(slug)
                contests.append(obj)
        search_from = idx + len(marker)
    return contests


class Code4renaMiner:
    def __init__(self):
        self.url = "https://code4rena.com/audits"
        self.headers = {"User-Agent": USER_AGENT}
        self.last_status = {"source": "Code4rena", "status": STATUS_NO_RESULTS, "count": 0, "detail": ""}

    def parse_html(self, html):
        contests = _extract_code4rena_contests(html)
        targets = []

        for c in contests:
            raw_status = scrub_untrusted_text(str(c.get("status") or "")).strip()
            if raw_status.lower() not in ACTIVE_STATUSES:
                continue

            reward_usd = _parse_usd_amount(c.get("formattedAmount"))
            if reward_usd < MIN_BOUNTY_USD:
                continue

            slug = scrub_untrusted_text(str(c.get("slug") or c.get("contestId") or "")).strip()
            title = scrub_untrusted_text(str(c.get("title") or slug)).strip()
            repo = scrub_untrusted_text(str(c.get("repo") or "")).strip()
            safe_repo = repo if (repo and validate_github_repo_url(repo)) else None

            contest_url = f"https://code4rena.com/audits/{slug}" if slug else self.url
            if not validate_public_url(contest_url):
                contest_url = self.url

            league = scrub_untrusted_text(str(c.get("league") or "")).strip()
            chain = league if league else "Ethereum / EVM"

            targets.append({
                "id": f"code4rena_{slug}",
                "platform": "Code4rena",
                "name": title or slug,
                "kind": f"Competition / {scrub_untrusted_text(str(c.get('auditType') or 'Audit')).strip()}",
                "reward_pool_usd": reward_usd,
                "currency": "USDC",
                "chain": chain,
                "status": "live" if raw_status.lower() in {"live", "active"} else "upcoming",
                "url": contest_url,
                "github_repo": safe_repo,
                "requires_kyc": False,
                "deadline": scrub_untrusted_text(str(c.get("endTime") or "")).strip(),
                "notes": scrub_untrusted_text(str(c.get("details") or "")).strip()[:280],
            })

        targets.sort(key=lambda x: x["reward_pool_usd"], reverse=True)
        return targets

    def mine(self):
        logger.info("Fetching Code4rena live audit contests...")
        if not validate_public_url(self.url):
            self.last_status = {"source": "Code4rena", "status": STATUS_INVALID_URL, "count": 0, "detail": "unsafe URL"}
            return []

        try:
            req = urllib.request.Request(self.url, headers=self.headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                html = resp.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as he:
            st = STATUS_BLOCKED if he.code in BLOCKED_STATUS_CODES else STATUS_ERROR
            self.last_status = {"source": "Code4rena", "status": st, "count": 0, "detail": f"HTTP {he.code}"}
            logger.error(f"Code4rena returned HTTP {he.code} ({st})")
            return []
        except Exception as e:
            detail = redact_secrets(str(e))
            self.last_status = {"source": "Code4rena", "status": STATUS_ERROR, "count": 0, "detail": detail}
            logger.error(f"Failed to fetch Code4rena audits: {detail}")
            return []

        targets = self.parse_html(html)
        self.last_status = {
            "source": "Code4rena",
            "status": STATUS_OK if targets else STATUS_NO_RESULTS,
            "count": len(targets),
            "detail": "",
        }
        logger.info(f"Code4rena Miner extracted {len(targets)} active/upcoming contests.")
        return targets


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    miner = Code4renaMiner()
    results = miner.mine()
    print(f"Total active Code4rena contests: {len(results)}")
    for r in results:
        print(f" - [{r['status']}] {r['name']}: ${r['reward_pool_usd']:,} -> {r['github_repo']}")
