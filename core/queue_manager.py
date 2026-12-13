"""
Queue Manager
Handles deduplication, priority scoring, and queue persistence.
Maps the user's Phantom payout wallets directly to target chains.
"""
import json
import logging
import sys
import os
from datetime import datetime, timezone

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import DISCOVERED_FILE, PRIORITY_QUEUE_FILE, WALLETS
from core.security import scrub_untrusted_text, validate_github_repo_url, validate_public_url

logger = logging.getLogger("QueueManager")

class QueueManager:
    def __init__(self):
        self.discovered = self._load_json(DISCOVERED_FILE, default=[])
        self.priority_queue = self._load_json(PRIORITY_QUEUE_FILE, default=[])

    def _load_json(self, path, default=None):
        if path.exists():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Error reading {path}: {e}")
        return default if default is not None else []

    def _save_json(self, path, data):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def attach_wallet(self, chain, platform=""):
        plat_low = (platform or "").lower()
        chain_lower = (chain or "").lower()
        if plat_low in ("hackerone", "bugcrowd", "yeswehack") or "web2" in chain_lower:
            return {"network": "USD / Platform Escrow", "address": ""}
        if "solana" in chain_lower:
            return {"network": "Solana", "address": WALLETS["SOL"]}
        if "bitcoin" in chain_lower or "btc" in chain_lower:
            return {"network": "Bitcoin (Taproot)", "address": WALLETS["BTC"]}
        return {"network": "Ethereum / EVM", "address": WALLETS["ETH"]}

    def calculate_actionability_score(self, target):
        """
        Score from 0 - 100 based on feasibility & payout potential (Web3 + Web2):
        - Active competition/contest OR wildcard web scope (*.domain): +40
        - Direct GitHub SOURCE_CODE repo OR >=3 in-scope web/API targets: +25
        - No KYC required: +20
        - High reward tier (>= $100k Web3, >= $10k Web2): +15
        """
        score = 0
        kind_low = str(target.get("kind") or "").lower()
        wildcards = target.get("wildcard_domains") or []
        in_domains = target.get("in_scope_domains") or []
        is_web2 = "web2" in kind_low or str(target.get("platform") or "").lower() in ("hackerone", "bugcrowd", "yeswehack")

        if "competition" in kind_low or "contest" in kind_low or len(wildcards) > 0:
            score += 40
        if target.get("github_repo") or len(in_domains) >= 3:
            score += 25
        if not target.get("requires_kyc", False):
            score += 20
        threshold = 10000 if is_web2 else 100000
        if int(target.get("reward_pool_usd") or 0) >= threshold:
            score += 15
        return score

    def sync(self, new_targets, healthy_platforms=None):
        logger.info(f"Syncing {len(new_targets)} mined targets into queue...")

        discovered_map = {t["id"]: t for t in self.discovered}
        seen_ids = set()
        new_count = 0
        updated_count = 0

        for target in new_targets:
            target["name"] = scrub_untrusted_text(target.get("name", "Unknown")).strip() or "Unknown"
            target["kind"] = scrub_untrusted_text(target.get("kind", "Bug Bounty")).strip() or "Bug Bounty"
            if target.get("url") and not validate_public_url(target["url"]):
                target["url"] = ""
            if target.get("github_repo") and not validate_github_repo_url(target["github_repo"]):
                target["github_repo"] = None

            tid = target["id"]
            seen_ids.add(tid)
            target["payout_wallet"] = self.attach_wallet(target.get("chain", "Ethereum"), platform=target.get("platform", ""))
            target["actionability_score"] = self.calculate_actionability_score(target)
            target["last_seen"] = datetime.now(timezone.utc).isoformat()

            if tid not in discovered_map:
                discovered_map[tid] = target
                new_count += 1
            else:
                discovered_map[tid].update(target)
                updated_count += 1

        # Retire stale entries for platforms that completed a healthy refresh
        retired_count = 0
        if healthy_platforms:
            healthy_low = {str(p).strip().lower() for p in healthy_platforms if p}
            for tid, item in discovered_map.items():
                plat = str(item.get("platform") or "").strip().lower()
                if plat in healthy_low and tid not in seen_ids and item.get("status") in ("live", "active", "upcoming"):
                    item["status"] = "ended"
                    retired_count += 1

        self.discovered = list(discovered_map.values())
        self._save_json(DISCOVERED_FILE, self.discovered)

        # Build priority queue: Filter out inactive/ended, sort by actionability_score then reward
        priority = [t for t in self.discovered if t.get("status") in ["live", "active", "upcoming"]]
        priority.sort(key=lambda x: (x.get("actionability_score", 0), x.get("reward_pool_usd", 0)), reverse=True)

        self.priority_queue = priority
        self._save_json(PRIORITY_QUEUE_FILE, self.priority_queue)

        logger.info(
            f"Sync Complete: {new_count} new, {updated_count} updated, "
            f"{retired_count} retired. {len(self.priority_queue)} priority targets."
        )
        return {
            "total_discovered": len(self.discovered),
            "new_count": new_count,
            "retired_count": retired_count,
            "priority_count": len(self.priority_queue),
        }

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    qm = QueueManager()
    print("Discovered count:", len(qm.discovered))
    print("Priority count:", len(qm.priority_queue))
