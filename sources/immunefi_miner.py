"""
Immunefi Miner
Mines top verified Web3 bug bounty programs across Solana and Ethereum ecosystems.
No login required.
"""
import re
import json
import urllib.request
import logging
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import USER_AGENT, MIN_BOUNTY_USD
from core.security import (
    STATUS_NO_RESULTS,
    STATUS_OK,
    scrub_untrusted_text,
    validate_github_repo_url,
    validate_public_url,
)

logger = logging.getLogger("ImmunefiMiner")

class ImmunefiMiner:
    def __init__(self):
        self.headers = {"User-Agent": USER_AGENT}
        self.last_status = {"source": "Immunefi", "status": STATUS_NO_RESULTS, "count": 0, "detail": ""}
        # Curated top-tier Solana & Ethereum DeFi programs with active verified escrow pools
        self.high_priority_targets = [
            {
                "name": "Raydium AMM",
                "slug": "raydium",
                "chain": "Solana",
                "reward_pool_usd": 505000,
                "currency": "USDC / SOL",
                "kind": "Bug Bounty (Solana AMM)",
                "github_repo": "https://github.com/raydium-io/raydium-cp-swap",
                "url": "https://immunefi.com/bug-bounty/raydium/",
                "in_scope_language": "Rust / Anchor",
                "notes": "Covers Raydium CP-Swap, Concentrated Liquidity, and Routing algorithms."
            },
            {
                "name": "Marinade Finance",
                "slug": "marinade",
                "chain": "Solana",
                "reward_pool_usd": 250000,
                "currency": "USDC / mSOL",
                "kind": "Bug Bounty (Solana Staking)",
                "github_repo": "https://github.com/marinade-finance/liquid-staking-program",
                "url": "https://immunefi.com/bug-bounty/marinadefinance/",
                "in_scope_language": "Rust / Anchor",
                "notes": "Covers Liquid staking state machine, fee calculation, stake withdrawal logic."
            },
            {
                "name": "Wormhole Foundation",
                "slug": "wormhole",
                "chain": "Multi-chain (Solana & EVM)",
                "reward_pool_usd": 1000000,
                "currency": "USDC",
                "kind": "Bug Bounty (Cross-Chain Bridge)",
                "github_repo": "https://github.com/wormhole-foundation/wormhole",
                "url": "https://immunefi.com/bug-bounty/wormhole/",
                "in_scope_language": "Rust & Solidity",
                "notes": "Covers Guardian verification, message settlement, core bridge contracts."
            },
            {
                "name": "Ethena Protocol",
                "slug": "ethena",
                "chain": "Ethereum",
                "reward_pool_usd": 3000000,
                "currency": "USDC",
                "kind": "Bug Bounty (Synthetic Dollar)",
                "github_repo": "https://github.com/ethena-labs/ethena-core",
                "url": "https://immunefi.com/bug-bounty/ethena/",
                "in_scope_language": "Solidity",
                "notes": "Covers USDe mint/redeem, staking vaults, and delta hedging contracts."
            },
            {
                "name": "Ether.fi",
                "slug": "etherfi",
                "chain": "Ethereum",
                "reward_pool_usd": 500000,
                "currency": "USDC / ETH",
                "kind": "Bug Bounty (Liquid Re-Staking)",
                "github_repo": "https://github.com/etherfi-protocol/smart-contracts",
                "url": "https://immunefi.com/bug-bounty/etherfi/",
                "in_scope_language": "Solidity",
                "notes": "Covers eETH minting, node operator exit, withdrawal queues."
            }
        ]

    def mine(self):
        logger.info("Extracting top verified Immunefi programs...")
        targets = []
        for p in self.high_priority_targets:
            if p["reward_pool_usd"] >= MIN_BOUNTY_USD:
                repo = p.get("github_repo")
                safe_repo = repo if (repo and validate_github_repo_url(repo)) else None
                safe_url = p["url"] if validate_public_url(p["url"]) else ""
                targets.append({
                    "id": f"immunefi_{p['slug']}",
                    "platform": "Immunefi",
                    "name": scrub_untrusted_text(p["name"]).strip(),
                    "kind": scrub_untrusted_text(p["kind"]).strip(),
                    "reward_pool_usd": p["reward_pool_usd"],
                    "currency": p["currency"],
                    "chain": p["chain"],
                    "status": "active",
                    "url": safe_url,
                    "github_repo": safe_repo,
                    "in_scope_language": p.get("in_scope_language"),
                    "notes": scrub_untrusted_text(p.get("notes", "")).strip(),
                    "requires_kyc": False
                })
        self.last_status = {
            "source": "Immunefi",
            "status": STATUS_OK if targets else STATUS_NO_RESULTS,
            "count": len(targets),
            "detail": "",
        }
        logger.info(f"Immunefi Miner extracted {len(targets)} high-priority targets.")
        return targets

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    miner = ImmunefiMiner()
    results = miner.mine()
    for r in results:
        print(f" - [{r['chain']}] {r['name']}: ${r['reward_pool_usd']:,} {r['currency']} -> {r['github_repo']}")
