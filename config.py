"""
Bounty Finder Bot - Configuration
Global settings, wallet addresses, and filtering thresholds
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Optional payout wallet addresses (set via environment variables)
WALLETS = {
    "ETH": os.environ.get("PAYOUT_ETH_ADDRESS", ""),
    "BTC": os.environ.get("PAYOUT_BTC_ADDRESS", ""),
    "SOL": os.environ.get("PAYOUT_SOL_ADDRESS", ""),
}

# Filtering Rules
MIN_BOUNTY_USD = 5000          # Ignore micro/dust bounties (< $5,000)
SUPPORTED_CHAINS = ["Solana", "Ethereum", "Arbitrum", "Base", "Polygon", "Multi-chain"]

# Storage Paths
QUEUE_DIR = BASE_DIR / "queue"
QUEUE_DIR.mkdir(exist_ok=True)

DISCOVERED_FILE = QUEUE_DIR / "bounties_discovered.json"
PRIORITY_QUEUE_FILE = QUEUE_DIR / "priority_targets.json"
PATROL_STATE_FILE = QUEUE_DIR / "patrol_state.json"
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(exist_ok=True)
PATROL_SUMMARY_FILE = REPORTS_DIR / "latest_patrol_summary.md"
DISPATCH_BODY_FILE = REPORTS_DIR / "high_priority_dispatch.md"
DISPATCH_META_FILE = REPORTS_DIR / "high_priority_dispatch.json"

WORKSPACE_DIR = BASE_DIR / "targets_workspace"
WORKSPACE_DIR.mkdir(exist_ok=True)

# User-Agent for ethical, high-reliability mining
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

