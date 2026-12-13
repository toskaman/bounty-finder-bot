"""
Bounty Finder Bot - Autonomous CLI Engine
Discovers genuine, high-payout Web3 bug bounties and audit contests.
No manual logins or KYC traps.
"""
import argparse
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
from tabulate import tabulate

# Ensure UTF-8 output on Windows
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from config import (
    DISCOVERED_FILE,
    DISPATCH_BODY_FILE,
    DISPATCH_META_FILE,
    PATROL_STATE_FILE,
    PATROL_SUMMARY_FILE,
    PRIORITY_QUEUE_FILE,
    WALLETS,
    WORKSPACE_DIR,
)
from core.osint_recon import run_passive_recon
from core.queue_manager import QueueManager
from core.report_generator import ReportGenerator
from core.security import STATUS_NO_RESULTS, STATUS_OK, redact_secrets, safe_slug, validate_github_repo_url
from core.vulnerability_scanner import VulnerabilityScanner
from core.web2_recon import run_web2_surface_scan
from sources.cantina_miner import CantinaMiner
from sources.code4rena_miner import Code4renaMiner
from sources.immunefi_miner import ImmunefiMiner
from sources.web2_bounty_miner import BugcrowdMiner, HackerOneMiner, YesWeHackMiner

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("BountyFinderBot")

_HEALTHY_REFRESH_STATUSES = frozenset({STATUS_OK, STATUS_NO_RESULTS})


def _collect_mined_targets():
    """Run all configured Web3 + Web2 miners and return (targets, miner_statuses, healthy_platforms)."""
    miners = [
        ("Cantina", CantinaMiner()),
        ("Code4rena", Code4renaMiner()),
        ("Immunefi", ImmunefiMiner()),
        ("HackerOne", HackerOneMiner()),
        ("Bugcrowd", BugcrowdMiner()),
        ("YesWeHack", YesWeHackMiner()),
    ]
    all_targets = []
    statuses = {}
    healthy_platforms = []

    for label, miner in miners:
        try:
            items = miner.mine()
            all_targets.extend(items)
            st = dict(getattr(miner, "last_status", {"source": label, "status": STATUS_NO_RESULTS, "count": 0}))
        except Exception as e:
            logger.error(f"{label} mining error: {redact_secrets(str(e))}")
            st = {"source": label, "status": "error", "count": 0, "detail": redact_secrets(str(e))}
        statuses[label] = st
        if st.get("status") in _HEALTHY_REFRESH_STATUSES:
            healthy_platforms.append(label)

    return all_targets, statuses, healthy_platforms


def run_mine(show_list=True):
    print("\n" + "=" * 70)
    print("[BOUNTY FINDER BOT] INITIATING DEEP WEB3 BOUNTY MINING...")
    print("=" * 70 + "\n")

    qm = QueueManager()
    all_targets, statuses, healthy_platforms = _collect_mined_targets()

    stats = qm.sync(all_targets, healthy_platforms=healthy_platforms)
    health_parts = [f"{k}={v.get('status')} ({v.get('count', 0)})" for k, v in statuses.items()]
    print("\n" + "-" * 70)
    print(f"[*] SOURCE HEALTH: {' | '.join(health_parts)}")
    print(
        f"[OK] MINING COMPLETED: {stats['new_count']} New | "
        f"{stats.get('retired_count', 0)} Retired | "
        f"{stats['priority_count']} Active Priority Targets Ranked."
    )
    print("-" * 70)

    if show_list:
        run_list()
    return qm, statuses, stats


def run_list():
    qm = QueueManager()
    queue = qm.priority_queue

    if not queue:
        print("\n[!] No priority targets found. Run with --mine first.")
        return

    table_data = []
    for i, t in enumerate(queue, 1):
        wallet_net = t.get("payout_wallet", {}).get("network", "EVM")
        table_data.append([
            f"#{i}",
            t.get("name", "Unknown")[:28],
            t.get("kind", "Bounty")[:18],
            f"${t.get('reward_pool_usd', 0):,}",
            t.get("chain", "Multi")[:10],
            f"{t.get('actionability_score', 0)}/100",
            wallet_net[:10],
        ])

    headers = ["#", "Protocol Name", "Type", "Reward Pool", "Chain", "Score", "Payout To"]
    print("\n" + tabulate(table_data, headers=headers, tablefmt="grid"))
    print("\n[*] Tip: Run 'python autopilot.py --target 1' to view full scope & submission details.")
    print("[*] Tip: Run 'python autopilot.py --scan 1' to run automated invariant bug scan.\n")


def _get_target_by_index(target_index):
    qm = QueueManager()
    queue = qm.priority_queue
    try:
        idx = int(target_index) - 1
        if idx < 0:
            raise IndexError
        return queue[idx]
    except Exception:
        print(f"[ERROR] Invalid target index: {target_index}. Must be between 1 and {len(queue)}.")
        return None


def _resolve_scan_dir(target):
    """Return local path for target's GitHub repo, shallow-cloning if needed."""
    repo_url = target.get("github_repo")
    if not repo_url:
        print(f"[ERROR] No GitHub repository linked for {target.get('name')}.")
        return None
    if not validate_github_repo_url(repo_url):
        print(f"[ERROR] Refusing unsafe repository URL for {target.get('name')}: {repo_url}")
        return None

    repo_slug = safe_slug(repo_url.rstrip("/").split("/")[-1], fallback="target_repo")
    local_base = os.environ.get("LOCAL_REPOS_DIR")
    local_candidate = Path(local_base) / repo_slug if local_base else None
    if local_candidate and local_candidate.exists():
        print(f"[+] Found existing local repository: {local_candidate}")
        return local_candidate

    scan_dir = WORKSPACE_DIR / repo_slug
    if not scan_dir.exists():
        print(f"[+] Cloning {repo_url} into {scan_dir}...")
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", "--", repo_url, str(scan_dir)],
                check=True,
                timeout=120,
            )
        except Exception as e:
            print(f"[ERROR] Git clone failed: {redact_secrets(str(e))}")
            return None
    return scan_dir


def run_target(target_index):
    target = _get_target_by_index(target_index)
    if not target:
        return

    print("\n" + "=" * 70)
    print(f"[TARGET INSPECTION] {target.get('name').upper()}")
    print("=" * 70)
    print(f"• Platform:       {target.get('platform')}")
    print(f"• Type:           {target.get('kind')}")
    print(f"• Reward Pool:    ${target.get('reward_pool_usd', 0):,} {target.get('currency')}")
    print(f"• Chain / Lang:   {target.get('chain')} ({target.get('in_scope_language', 'Solidity/Rust')})")
    print(f"• Action Score:   {target.get('actionability_score')}/100")
    print(f"• Target URL:     {target.get('url')}")
    print(f"• GitHub Repo:    {target.get('github_repo', 'N/A')}")
    print("• Assigned Payout Wallet:")
    print(f"    Network: {target.get('payout_wallet', {}).get('network')}")
    print(f"    Address: {target.get('payout_wallet', {}).get('address') or '(unset in env)'}")
    print("=" * 70 + "\n")


def run_scan(target_index, include_tests=False):
    target = _get_target_by_index(target_index)
    if not target:
        return []

    print("\n" + "=" * 70)
    print(f"[VULNERABILITY SCANNER] TARGET: {target.get('name').upper()}")
    print("=" * 70)

    scan_dir = _resolve_scan_dir(target)
    if not scan_dir:
        return []

    scanner = VulnerabilityScanner()
    findings = scanner.scan_directory(scan_dir, include_tests=include_tests)

    print("\n" + "-" * 70)
    print(f"[SCAN RESULTS] Found {len(findings)} Potential Invariant Violations in {scan_dir.name}:")
    print("-" * 70)

    if not findings:
        print("No immediate pattern matches found.")
    else:
        finding_rows = []
        for i, f in enumerate(findings[:15], 1):
            finding_rows.append([
                f"#{i}",
                f.get("severity"),
                f.get("pattern_id", "") + (f" ({f['cwe']})" if f.get("cwe") else ""),
                f.get("rel_path") or f.get("file"),
                f"L{f.get('line')}",
                f.get("title")[:40],
            ])
        print(tabulate(finding_rows, headers=["#", "Severity", "Rule / CWE", "File", "Line", "Vulnerability Pattern"], tablefmt="grid"))
        print(f"\n[*] Total findings identified: {len(findings)} (showing top 15).")
    print("=" * 70 + "\n")
    return findings


def run_recon(target_index):
    target = _get_target_by_index(target_index)
    if not target:
        return None

    print("\n" + "=" * 70)
    print(f"[PASSIVE OSINT RECON] TARGET: {target.get('name', 'Unknown').upper()}")
    print("=" * 70)
    res = run_passive_recon(target)
    print(f"• Primary Domain: {res['domain'] or 'N/A'}")
    ct = res["crt_sh"]
    print(f"• crt.sh Subdomains [{ct['status']}]: {len(ct['subdomains'])} found")
    for sub in ct["subdomains"][:10]:
        print(f"    - {sub}")
    sec = res["security_txt"]
    print(f"• security.txt [{sec['status']}]: Contacts={sec.get('fields', {}).get('contact', [])}")
    dns_res = res.get("dns_doh") or {}
    rec = dns_res.get("records") or {}
    print(f"• Passive DNS [{dns_res.get('status')}]: A={rec.get('A', [])[:3]} | MX={len(rec.get('MX', []))} | TXT={len(rec.get('TXT', []))}")
    gh = res["github_meta"]
    meta = gh.get("meta") or {}
    if meta:
        print(f"• GitHub [{gh['status']}]: {meta.get('full_name')} | Stars: {meta.get('stars')} | {meta.get('language')} | Last Push: {meta.get('pushed_at')}")
    else:
        print(f"• GitHub [{gh['status']}]: {gh.get('detail')}")
    dev = res.get("dev_footprint") or {}
    found_plats = [p for p, v in (dev.get("platforms") or {}).items() if v.get("found")]
    print(f"• Dev Footprint ({dev.get('handle') or 'N/A'}) [{dev.get('status')}]: {found_plats}")
    print(f"• OSINT Entity Graph: {len(res.get('osint_graph') or [])} correlated edges")

    if target.get("wildcard_domains") or target.get("in_scope_domains"):
        surf = run_web2_surface_scan(target, max_subdomains=10)
        res["web2_surface"] = surf
        print(f"• Web2 Subdomains (in-scope) [{surf['status']}]: {len(surf['discovered_subdomains'])} discovered, {len(surf['live_hosts'])} live")
        for host_info in surf["live_hosts"][:8]:
            print(f"    - [{host_info.get('status')}] {host_info.get('url')} | {host_info.get('title') or host_info.get('server') or ''}")
        if surf["findings"]:
            print(f"• Web2 Surface Candidates: {len(surf['findings'])}")
            for f in surf["findings"]:
                print(f"    ! [{f.get('severity')}] {f.get('title')}")
    print("=" * 70 + "\n")
    return res


def _load_patrol_state():
    if PATROL_STATE_FILE.exists():
        try:
            with open(PATROL_STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return {"scanned_targets": {}, "last_patrol_utc": ""}


def _save_patrol_state(state):
    with open(PATROL_STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def run_patrol(max_scans=3, max_web2_scans=3, min_score=35, include_kyc=False, force_rescan=False):
    """Autonomous end-to-end hunt: Mine (Web3+Web2) -> Recon & Scan -> Web2 Surface Probe -> Reports & Dispatch."""
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.isoformat()
    print("\n" + "=" * 70)
    print(f"[BOUNTY PATROL] AUTONOMOUS HUNT STARTED ({now_utc.strftime('%Y-%m-%d %H:%M UTC')})")
    print("=" * 70)

    qm, statuses, mine_stats = run_mine(show_list=False)
    queue = qm.priority_queue
    state = _load_patrol_state()
    scanned_history = state.setdefault("scanned_targets", {})

    # 1. Pick GitHub-backed targets (Web3 + HackerOne/Web2 SOURCE_CODE repos)
    candidates = [
        t for t in queue
        if t.get("github_repo") and int(t.get("actionability_score", 0)) >= min_score
    ]
    if not include_kyc:
        non_kyc = [t for t in candidates if not t.get("requires_kyc", False)]
        if non_kyc:
            candidates = non_kyc

    def _scan_priority(t):
        hist = scanned_history.get(t["id"], {})
        never_scanned = 1 if not hist else 0
        return (never_scanned, int(t.get("actionability_score", 0)), int(t.get("reward_pool_usd", 0)))

    candidates.sort(key=_scan_priority, reverse=True)

    scanner = VulnerabilityScanner()
    reporter = ReportGenerator()
    scanned_summaries = []
    generated_reports = []
    seen_repos = set()

    for target in candidates:
        if len(scanned_summaries) >= max_scans:
            break
        repo_url = target.get("github_repo", "")
        if not repo_url or repo_url in seen_repos:
            continue
        seen_repos.add(repo_url)

        recon = run_passive_recon(target)
        gh_meta = (recon.get("github_meta") or {}).get("meta") or {}
        pushed_at = str(gh_meta.get("pushed_at") or "")
        prev = scanned_history.get(target["id"]) or {}

        if not force_rescan and prev and pushed_at and prev.get("pushed_at") == pushed_at:
            logger.info(f"Skipping unchanged repo for {target['name']} (pushed_at={pushed_at}).")
            scanned_summaries.append({
                "target": target,
                "recon": recon,
                "findings_total": prev.get("findings_total", 0),
                "critical_high": prev.get("critical_high", 0),
                "top_finding": prev.get("top_finding"),
                "report_path": prev.get("report_path", ""),
                "skipped_unchanged": True,
            })
            continue

        scan_dir = _resolve_scan_dir(target)
        if not scan_dir:
            continue

        findings = scanner.scan_directory(scan_dir, include_tests=False)
        crit_high = [f for f in findings if f.get("severity") in ("CRITICAL", "HIGH")]
        top_finding = crit_high[0] if crit_high else (findings[0] if findings else None)
        report_rel = ""

        if crit_high:
            top = crit_high[0]
            rep_path = reporter.generate(target, {
                "title": f"{top.get('pattern_id', 'INV')} - {top.get('title', 'Invariant Risk')}",
                "severity": top.get("severity", "HIGH"),
                "contract": top.get("rel_path") or top.get("file", "Contract"),
                "line": top.get("line", "TBD"),
                "description": (
                    f"{top.get('description', '')}\n\n"
                    f"**Automated Patrol Tally:** {len(crit_high)} HIGH/CRITICAL candidates "
                    f"out of {len(findings)} total production-file matches."
                ),
                "impact": f"Potential {top.get('cwe', 'security')} issue impacting ${target.get('reward_pool_usd', 0):,} {target.get('currency', 'USD')} program.",
                "mitigation": top.get("remediation", "Verify manually and add PoC before disclosure."),
                "snippet": top.get("snippet", ""),
            })
            report_rel = str(rep_path.relative_to(PATROL_SUMMARY_FILE.parent.parent)).replace("\\", "/")
            generated_reports.append((target, top, len(crit_high), report_rel))

        scanned_history[target["id"]] = {
            "name": target.get("name"),
            "github_repo": repo_url,
            "pushed_at": pushed_at,
            "last_scanned_utc": now_iso,
            "findings_total": len(findings),
            "critical_high": len(crit_high),
            "top_finding": top_finding,
            "report_path": report_rel,
        }
        scanned_summaries.append({
            "target": target,
            "recon": recon,
            "findings_total": len(findings),
            "critical_high": len(crit_high),
            "top_finding": top_finding,
            "report_path": report_rel,
            "skipped_unchanged": False,
        })

    # 2. Pick Web2 attack-surface targets (HackerOne, Bugcrowd, YesWeHack wildcards/domains)
    web2_history = state.setdefault("web2_surface_targets", {})
    web2_candidates = [
        t for t in queue
        if (t.get("wildcard_domains") or t.get("in_scope_domains"))
        and int(t.get("actionability_score", 0)) >= min_score
    ]
    web2_candidates.sort(
        key=lambda t: (1 if t["id"] not in web2_history else 0, len(t.get("wildcard_domains") or []), int(t.get("reward_pool_usd") or 0)),
        reverse=True,
    )

    web2_summaries = []
    for target in web2_candidates[:max_web2_scans]:
        surf = run_web2_surface_scan(target, max_subdomains=8)
        w2_findings = surf.get("findings") or []
        w2_crit_high = [f for f in w2_findings if f.get("severity") in ("CRITICAL", "HIGH")]
        rep_rel = ""
        if w2_crit_high:
            top = w2_crit_high[0]
            rep_path = reporter.generate(target, {
                "title": f"{top.get('pattern_id', 'WEB2')} - {top.get('title', 'Attack Surface Candidate')}",
                "severity": top.get("severity", "HIGH"),
                "contract": top.get("file", "host"),
                "line": 1,
                "description": top.get("description", ""),
                "impact": f"In-scope Web2 surface finding on {target.get('platform')} program (up to ${target.get('reward_pool_usd', 0):,} {target.get('currency', 'USD')}).",
                "mitigation": top.get("remediation", "Verify manually against program scope before submission."),
                "snippet": top.get("snippet", ""),
            })
            rep_rel = str(rep_path.relative_to(PATROL_SUMMARY_FILE.parent.parent)).replace("\\", "/")
            generated_reports.append((target, top, len(w2_crit_high), rep_rel))

        web2_history[target["id"]] = {
            "name": target.get("name"),
            "last_probed_utc": now_iso,
            "subdomains": len(surf.get("discovered_subdomains") or []),
            "live_hosts": len(surf.get("live_hosts") or []),
            "findings": len(w2_findings),
            "report_path": rep_rel,
        }
        web2_summaries.append({
            "target": target,
            "subdomains": len(surf.get("discovered_subdomains") or []),
            "live_hosts": len(surf.get("live_hosts") or []),
            "findings": len(w2_findings),
            "critical_high": len(w2_crit_high),
            "report_path": rep_rel,
        })

    state["last_patrol_utc"] = now_iso
    state["source_statuses"] = statuses
    _save_patrol_state(state)

    # Write patrol summary markdown
    summary_lines = [
        "# BountyFinder Autonomous Patrol Summary",
        "",
        f"- **Run Time (UTC):** {now_utc.strftime('%Y-%m-%d %H:%M UTC')}",
        f"- **Active Priority Targets:** {len(queue)} (`{mine_stats['new_count']}` new, `{mine_stats.get('retired_count', 0)}` retired)",
        "- **Source Health:** " + " | ".join(f"`{k}`={v.get('status')} ({v.get('count', 0)})" for k, v in statuses.items()),
        "",
        "## Top Scanned Code Repositories",
        "",
        "| Protocol | Platform | Reward Pool | KYC | Repo | Critical/High Hits | Report |",
        "|---|---|---:|:---:|---|---:|---|",
    ]
    for s in scanned_summaries:
        t = s["target"]
        rep_cell = f"`{s['report_path']}`" if s["report_path"] else "—"
        note = " (cached)" if s.get("skipped_unchanged") else ""
        summary_lines.append(
            f"| {t.get('name')} | {t.get('platform')} | ${t.get('reward_pool_usd', 0):,} | "
            f"{'Yes' if t.get('requires_kyc') else 'No'} | {t.get('github_repo')} | "
            f"{s['critical_high']} / {s['findings_total']}{note} | {rep_cell} |"
        )
    if not scanned_summaries:
        summary_lines.append("| (No eligible GitHub-backed targets scanned in this window) | — | — | — | — | 0 | — |")

    summary_lines.extend([
        "",
        "## Top Web2 Attack-Surface Probes (`subfinder` + `httpx`)",
        "",
        "| Program | Platform | Max Reward | Subdomains | Live Hosts | Candidates | Report |",
        "|---|---|---:|---:|---:|---:|---|",
    ])
    for w in web2_summaries:
        t = w["target"]
        rep_cell = f"`{w['report_path']}`" if w["report_path"] else "—"
        summary_lines.append(
            f"| {t.get('name')} | {t.get('platform')} | ${t.get('reward_pool_usd', 0):,} | "
            f"{w['subdomains']} | {w['live_hosts']} | {w['critical_high']} / {w['findings']} | {rep_cell} |"
        )
    if not web2_summaries:
        summary_lines.append("| (No Web2 wildcard/domain targets probed in this window) | — | — | 0 | 0 | 0 | — |")

    summary_lines.extend(["", "## Top Priority Queue (Live)", ""])
    for i, t in enumerate(queue[:15], 1):
        scope_hint = t.get("github_repo") or (", ".join((t.get("wildcard_domains") or t.get("in_scope_domains") or [])[:2])) or "N/A"
        summary_lines.append(
            f"{i}. **{t.get('name')}** ({t.get('platform')}, {t.get('kind')}) — "
            f"${t.get('reward_pool_usd', 0):,} {t.get('currency')} | Score: {t.get('actionability_score')}/100 | "
            f"Scope: `{scope_hint}`"
        )
    PATROL_SUMMARY_FILE.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")

    # Emit GitHub Issue dispatch artifact when new reports were generated
    if generated_reports:
        top_target, top_f, ch_count, rep_rel = generated_reports[0]
        dispatch_title = (
            f"🛡️ [BOUNTY PATROL]: {top_target.get('name')} "
            f"({ch_count} HIGH/CRIT candidates | ${top_target.get('reward_pool_usd', 0):,})"
        )
        body_lines = [
            f"## {top_target.get('name')} — Automated Bounty Patrol Findings",
            "",
            f"- **Program ID:** `{top_target.get('id')}`",
            f"- **Platform:** {top_target.get('platform')} ({top_target.get('kind')})",
            f"- **Reward Pool:** ${top_target.get('reward_pool_usd', 0):,} {top_target.get('currency')}",
            f"- **Scope / Repo:** {top_target.get('github_repo') or ', '.join((top_target.get('wildcard_domains') or top_target.get('in_scope_domains') or [])[:3])}",
            f"- **Program URL:** {top_target.get('url')}",
            f"- **Top Candidate:** `{top_f.get('pattern_id')}` ({top_f.get('cwe')}) in `{top_f.get('rel_path') or top_f.get('file')}` line {top_f.get('line')}",
            f"- **Generated Report:** `{rep_rel}`",
            "",
            "> **Verification Required:** Automated static/surface candidates must be manually audited and verified against program scope before submission.",
            "",
            "Full run details: `reports/latest_patrol_summary.md`",
        ]
        DISPATCH_BODY_FILE.write_text("\n".join(body_lines) + "\n", encoding="utf-8")
        DISPATCH_META_FILE.write_text(
            json.dumps({
                "title": dispatch_title,
                "score": top_target.get("actionability_score", 0),
                "target_id": top_target.get("id"),
                "generated_utc": now_iso,
            }, indent=2),
            encoding="utf-8",
        )
    else:
        for fpath in (DISPATCH_BODY_FILE, DISPATCH_META_FILE):
            if fpath.exists():
                fpath.unlink()

    print(
        f"\n[OK] PATROL COMPLETE: {len(scanned_summaries)} code repos + "
        f"{len(web2_summaries)} Web2 surfaces evaluated | {len(generated_reports)} new reports written."
    )
    print(f"[*] Summary: {PATROL_SUMMARY_FILE}")
    return {"mine_stats": mine_stats, "scanned": scanned_summaries, "web2_scanned": web2_summaries, "reports": generated_reports}


def run_status():
    qm = QueueManager()
    total_val = sum(t.get("reward_pool_usd", 0) for t in qm.priority_queue)

    print("\n" + "=" * 70)
    print("[BOUNTY FINDER BOT] SYSTEM STATUS")
    print("=" * 70)
    print(f"• Total Discovered Programs: {len(qm.discovered)}")
    print(f"• Active Priority Targets:   {len(qm.priority_queue)}")
    print(f"• Total Active Reward Pool:  ${total_val:,} USD")
    print("\n[REGISTERED PAYOUT WALLETS]:")
    for net, addr in WALLETS.items():
        print(f"  [{net.ljust(4)}] : {addr or '(not set in env)'}")
    print("=" * 70 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Autonomous Bounty Finder Bot")
    parser.add_argument("--mine", action="store_true", help="Mine all live Web3 bounties and audit contests")
    parser.add_argument("--list", action="store_true", help="List all priority targets in queue")
    parser.add_argument("--target", type=int, help="Inspect a specific target by list number (e.g. --target 1)")
    parser.add_argument("--scan", type=int, help="Run invariant vulnerability scanner on a target (e.g. --scan 1)")
    parser.add_argument("--recon", type=int, help="Run passive OSINT recon on a target (e.g. --recon 1)")
    parser.add_argument("--patrol", action="store_true", help="Run full autonomous patrol: mine, recon, scan, and generate reports")
    parser.add_argument("--max-scans", type=int, default=3, help="Maximum repositories to clone/scan in --patrol mode")
    parser.add_argument("--max-web2-scans", type=int, default=3, help="Maximum Web2 domains to probe in --patrol mode")
    parser.add_argument("--min-score", type=int, default=35, help="Minimum actionability score in --patrol mode")
    parser.add_argument("--include-kyc", action="store_true", help="Allow scanning KYC-gated targets in --patrol mode")
    parser.add_argument("--force-rescan", action="store_true", help="Rescan repos even if GitHub pushed_at is unchanged")
    parser.add_argument("--status", action="store_true", help="View system status and registered payout wallets")

    args = parser.parse_args()

    if args.patrol:
        run_patrol(
            max_scans=args.max_scans,
            max_web2_scans=args.max_web2_scans,
            min_score=args.min_score,
            include_kyc=args.include_kyc,
            force_rescan=args.force_rescan,
        )
    elif args.mine:
        run_mine()
    elif args.list:
        run_list()
    elif args.target:
        run_target(args.target)
    elif args.scan:
        run_scan(args.scan)
    elif args.recon:
        run_recon(args.recon)
    elif args.status:
        run_status()
    else:
        run_mine()


if __name__ == "__main__":
    main()
