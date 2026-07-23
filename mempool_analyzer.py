#!/usr/bin/env python3
"""
Ethereum Mempool Analyzer
Monitors pending transactions via public RPC for gas spikes,
large transfers, MEV bot patterns, and sandwich attack detection.
"""

import json
import time
import sys
import argparse
import statistics
from datetime import datetime, timezone
from collections import defaultdict, deque
from urllib.request import Request, urlopen
from urllib.error import URLError

# ─── Public RPC Endpoints ────────────────────────────────────────────
RPC_ENDPOINTS = [
    "https://ethereum-rpc.publicnode.com",
    "https://rpc.flashbots.net",
    "https://eth.drpc.org",
    "https://1rpc.io/eth",
]


def rpc_call(method, params=None, endpoint=None):
    """Send JSON-RPC request with automatic endpoint rotation."""
    payload = {"jsonrpc": "2.0", "method": method, "params": params or [], "id": 1}
    endpoints = [endpoint] if endpoint else RPC_ENDPOINTS
    for ep in endpoints:
        try:
            req = Request(ep, data=json.dumps(payload).encode(),
                          headers={"Content-Type": "application/json"})
            resp = urlopen(req, timeout=10)
            data = json.loads(resp.read())
            if "result" in data:
                return data["result"]
        except Exception:
            continue
    return None


def get_block_number():
    """Get latest block number."""
    result = rpc_call("eth_blockNumber")
    return int(result, 16) if result else None


def get_block(block_num, full_tx=True):
    """Fetch block with full transaction data."""
    hex_num = hex(block_num)
    return rpc_call("eth_getBlockByNumber", [hex_num, full_tx])


def get_block_receipts(block_num):
    """Get all receipts for a block. Falls back to individual receipt calls."""
    hex_num = hex(block_num)
    result = rpc_call("eth_getBlockReceipts", [hex_num])
    if result:
        return result
    # Fallback: get block with tx hashes, then fetch each receipt
    block = get_block(block_num, full_tx=False)
    if not block:
        return None
    receipts = []
    for tx in block.get("transactions", []):
        tx_hash = tx if isinstance(tx, str) else tx.get("hash")
        if tx_hash:
            r = rpc_call("eth_getTransactionReceipt", [tx_hash])
            receipts.append(r)
        else:
            receipts.append(None)
    return receipts


def get_block_full(block_num):
    """Fetch block with txs and receipts in one call."""
    block = get_block(block_num, full_tx=True)
    if not block:
        return None, None
    receipts = get_block_receipts(block_num)
    return block, receipts


def wei_to_eth(wei_hex):
    """Convert hex wei to ETH float."""
    return int(wei_hex, 16) / 1e18


def wei_to_gwei(wei_hex):
    """Convert hex wei to Gwei float."""
    return int(wei_hex, 16) / 1e9


# ─── Known MEV Bot Addresses ─────────────────────────────────────────
KNOWN_MEV_BOTS = {
    "0x000000000035b5e5ad9019092c665331203b1b16": "Jaredfromsubway.eth",
    "0x000000000000084e91743124a19467c749aebd17": "MEV Bot (Generic)",
    "0x61fb5e061f83bfc1e4e3ca4d1e5a5b71c13b3c65": "Flashbots MEV",
    "0x0000006daea1723962647b7e189d311d757fB793": "MEV Refund Bot",
}

# ─── DEX Router Addresses ────────────────────────────────────────────
DEX_ROUTERS = {
    "0x7a250d5630b4cf539739df2c5dacb4c659f2488d": "Uniswap V2 Router",
    "0xe592427a0aece92de3edee1f18e0157c05861564": "Uniswap V3 Router",
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff": "0x Exchange Proxy",
    "0x1111111254eeb25477b68fb85ed929f73a960582": "1inch V5 Router",
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45": "Uniswap V3 Router 02",
    "0xef1c6e67703c7bd7107eed8303fbe6ec2554bf6b": "Uniswap Universal Router",
}


class GasTracker:
    """Tracks gas prices over recent blocks."""

    def __init__(self, window=50):
        self.window = window
        self.gas_prices = deque(maxlen=window * 500)
        self.block_base_fees = deque(maxlen=window)
        self.priority_fees = deque(maxlen=window * 500)

    def add_block(self, block, receipts):
        """Record gas data from a block."""
        if not block:
            return
        base_fee = int(block.get("baseFeePerGas", "0x0"), 16) / 1e9
        self.block_base_fees.append({
            "block": int(block["number"], 16),
            "base_fee_gwei": round(base_fee, 2),
            "timestamp": int(block["timestamp"], 16),
            "tx_count": len(block.get("transactions", [])),
            "gas_used": int(block["gasUsed"], 16),
            "gas_limit": int(block["gasLimit"], 16),
        })

        txs = block.get("transactions", [])
        for i, tx in enumerate(txs):
            if isinstance(tx, str):
                continue
            gas_price = int(tx.get("gasPrice", "0x0"), 16) / 1e9
            receipt_price = tx.get("gasPrice", "0x0")
            if receipts and i < len(receipts) and receipts[i]:
                receipt_price = receipts[i].get("effectiveGasPrice", tx.get("gasPrice", "0x0"))
            effective_gas = int(receipt_price, 16) / 1e9
            self.gas_prices.append(effective_gas)
            priority = effective_gas - base_fee
            self.priority_fees.append(max(0, priority))

    def stats(self):
        """Current gas statistics."""
        if not self.gas_prices:
            return None
        prices = list(self.gas_prices)
        p90_idx = int(len(prices) * 0.9)
        if p90_idx >= len(prices):
            p90_idx = len(prices) - 1
        return {
            "avg_gas_gwei": round(statistics.mean(prices), 2),
            "median_gas_gwei": round(statistics.median(prices), 2),
            "max_gas_gwei": round(max(prices), 2),
            "min_gas_gwei": round(min(prices), 2),
            "p90_gas_gwei": round(sorted(prices)[p90_idx], 2),
            "avg_priority_gwei": round(statistics.mean(list(self.priority_fees)), 2) if self.priority_fees else 0,
            "latest_base_fee_gwei": self.block_base_fees[-1]["base_fee_gwei"] if self.block_base_fees else 0,
        }

    def block_stats(self):
        """Per-block utilization stats."""
        if not self.block_base_fees:
            return None
        blocks = list(self.block_base_fees)
        utils = [b["gas_used"] / b["gas_limit"] * 100 if b["gas_limit"] > 0 else 0 for b in blocks]
        return {
            "avg_utilization_pct": round(statistics.mean(utils), 1),
            "avg_txs_per_block": round(statistics.mean([b["tx_count"] for b in blocks]), 1),
            "base_fee_trend": [b["base_fee_gwei"] for b in blocks[-20:]],
        }


class LargeTransferDetector:
    """Detects large ETH transfers."""

    def __init__(self, threshold_eth=100):
        self.threshold = threshold_eth
        self.transfers = []

    def analyze_block(self, block):
        """Find large transfers in a block."""
        if not block:
            return []
        found = []
        block_num = int(block["number"], 16)
        timestamp = int(block["timestamp"], 16)
        for tx in block.get("transactions", []):
            if isinstance(tx, str):
                continue
            value = wei_to_eth(tx.get("value", "0x0"))
            if value >= self.threshold:
                entry = {
                    "hash": tx["hash"],
                    "from": tx["from"],
                    "to": tx.get("to") or "Contract Creation",
                    "value_eth": round(value, 4),
                    "gas_price_gwei": round(wei_to_gwei(tx.get("gasPrice", "0x0")), 2),
                    "block": block_num,
                    "timestamp": timestamp,
                }
                found.append(entry)
                self.transfers.append(entry)
        return found


class MEVDetector:
    """Detects potential MEV activity patterns."""

    def __init__(self):
        self.known_bots_seen = defaultdict(int)
        self.sandwich_candidates = []
        self.dex_interactions = []

    def analyze_block(self, block):
        """Check for MEV patterns in a block."""
        if not block:
            return []
        findings = []
        txs = block.get("transactions", [])
        block_num = int(block["number"], 16)

        # Check for known MEV bots
        for tx in txs:
            if isinstance(tx, str):
                continue
            from_addr = tx["from"].lower()
            if from_addr in KNOWN_MEV_BOTS:
                bot_name = KNOWN_MEV_BOTS[from_addr]
                self.known_bots_seen[bot_name] += 1
                findings.append({
                    "type": "known_mev_bot",
                    "bot": bot_name,
                    "address": from_addr,
                    "tx_hash": tx["hash"],
                    "block": block_num,
                    "gas_price_gwei": round(wei_to_gwei(tx.get("gasPrice", "0x0")), 2),
                })

        # Sandwich detection: multiple DEX txs from same address in same block
        from_dex_txs = defaultdict(list)
        for tx in txs:
            if isinstance(tx, str):
                continue
            to_lower = (tx.get("to") or "").lower()
            if to_lower in DEX_ROUTERS:
                from_dex_txs[tx["from"].lower()].append({
                    "dex": DEX_ROUTERS[to_lower],
                    "tx_hash": tx["hash"],
                    "value_eth": round(wei_to_eth(tx.get("value", "0x0")), 4),
                })

        for addr, tx_list in from_dex_txs.items():
            if len(tx_list) >= 2 and addr not in KNOWN_MEV_BOTS:
                finding = {
                    "type": "possible_sandwich",
                    "address": addr,
                    "dex": tx_list[0]["dex"],
                    "tx_count": len(tx_list),
                    "tx_hashes": [t["tx_hash"] for t in tx_list],
                    "block": block_num,
                }
                findings.append(finding)
                self.sandwich_candidates.append(finding)

        # Detect high-priority-fee txs (potential front-running)
        if txs:
            gas_prices = []
            for tx in txs:
                if isinstance(tx, str):
                    continue
                gp = int(tx.get("gasPrice", "0x0"), 16) / 1e9
                gas_prices.append((gp, tx))
            if gas_prices:
                avg_gp = statistics.mean([g[0] for g in gas_prices])
                for gp, tx in gas_prices:
                    if gp > avg_gp * 5 and gp > 50:  # 5x average and >50 Gwei
                        findings.append({
                            "type": "high_priority_fee",
                            "tx_hash": tx["hash"],
                            "from": tx["from"],
                            "gas_price_gwei": round(gp, 2),
                            "avg_block_gas_gwei": round(avg_gp, 2),
                            "multiplier": round(gp / avg_gp, 1),
                            "block": block_num,
                        })

        return findings


class MempoolAnalyzer:
    """Main analyzer orchestrating all components."""

    def __init__(self, config=None):
        config = config or {}
        self.gas = GasTracker(window=config.get("window", 50))
        self.large_transfers = LargeTransferDetector(
            threshold_eth=config.get("min_eth", 100))
        self.mev = MEVDetector()
        self.blocks_analyzed = 0

    def analyze_range(self, start_block, end_block, delay=0.1):
        """Analyze a range of blocks."""
        results = []
        total = end_block - start_block + 1
        for i, block_num in enumerate(range(start_block, end_block + 1)):
            block = get_block(block_num, full_tx=True)
            receipts = get_block_receipts(block_num)
            if block:
                self.gas.add_block(block, receipts)
                transfers = self.large_transfers.analyze_block(block)
                mev_findings = self.mev.analyze_block(block)
                results.append({
                    "block": block_num,
                    "tx_count": len(block.get("transactions", [])),
                    "large_transfers": transfers,
                    "mev_findings": mev_findings,
                })
                self.blocks_analyzed += 1
            if (i + 1) % 10 == 0:
                pct = (i + 1) / total * 100
                print(f"  [{pct:.0f}%] Block {block_num} | {self.blocks_analyzed} analyzed", file=sys.stderr)
            time.sleep(delay)
        return results

    def live_monitor(self, duration_blocks=10, delay=1):
        """Monitor live blocks as they arrive."""
        current = get_block_number()
        if not current:
            print("ERROR: Cannot get block number", file=sys.stderr)
            return []
        print(f"Starting live monitor from block {current} for {duration_blocks} blocks", file=sys.stderr)
        results = []
        for i in range(duration_blocks):
            target = current + i
            actual = get_block_number()
            while actual and actual < target:
                time.sleep(delay)
                actual = get_block_number()
            block = get_block(target, full_tx=True)
            receipts = get_block_receipts(target)
            if block:
                self.gas.add_block(block, receipts)
                transfers = self.large_transfers.analyze_block(block)
                mev_findings = self.mev.analyze_block(block)
                entry = {
                    "block": target,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "tx_count": len(block.get("transactions", [])),
                    "large_transfers": transfers,
                    "mev_findings": mev_findings,
                    "gas_stats": self.gas.stats(),
                }
                results.append(entry)
                self.blocks_analyzed += 1
                self._print_block_summary(entry)
        return results

    def _print_block_summary(self, entry):
        """Print live block summary to stderr."""
        gs = entry.get("gas_stats", {})
        lt = len(entry.get("large_transfers", []))
        mv = len(entry.get("mev_findings", []))
        print(f"\n=== Block {entry['block']} ===", file=sys.stderr)
        print(f"  Txs: {entry['tx_count']} | Base: {gs.get('latest_base_fee_gwei', 0)} Gwei", file=sys.stderr)
        print(f"  Gas avg: {gs.get('avg_gas_gwei', 0)} Gwei | p90: {gs.get('p90_gas_gwei', 0)} Gwei", file=sys.stderr)
        if lt:
            print(f"  Large transfers: {lt}", file=sys.stderr)
        if mv:
            print(f"  MEV findings: {mv}", file=sys.stderr)

    def report(self):
        """Generate summary report."""
        gas = self.gas.stats()
        block_stats = self.gas.block_stats()
        mev_summary = dict(self.mev.known_bots_seen)
        report = {
            "blocks_analyzed": self.blocks_analyzed,
            "gas_stats": gas,
            "block_stats": block_stats,
            "large_transfers": {
                "count": len(self.large_transfers.transfers),
                "total_eth": round(sum(t["value_eth"] for t in self.large_transfers.transfers), 2),
                "threshold_eth": self.large_transfers.threshold,
                "recent": self.large_transfers.transfers[-10:] if self.large_transfers.transfers else [],
            },
            "mev_summary": {
                "known_bots_seen": mev_summary,
                "sandwich_candidates": len(self.mev.sandwich_candidates),
                "details": self.mev.sandwich_candidates[-5:] if self.mev.sandwich_candidates else [],
            },
        }
        return report


def print_report(report):
    """Pretty-print analyzer report."""
    print("\n" + "=" * 60)
    print("  MEMPOOL ANALYZER REPORT")
    print("=" * 60)

    print(f"\nBlocks analyzed: {report['blocks_analyzed']}")

    gs = report.get("gas_stats")
    if gs:
        print(f"\n-- Gas Statistics --")
        print(f"  Average:  {gs['avg_gas_gwei']:>10} Gwei")
        print(f"  Median:   {gs['median_gas_gwei']:>10} Gwei")
        print(f"  P90:      {gs['p90_gas_gwei']:>10} Gwei")
        print(f"  Max:      {gs['max_gas_gwei']:>10} Gwei")
        print(f"  Min:      {gs['min_gas_gwei']:>10} Gwei")
        print(f"  Base Fee: {gs['latest_base_fee_gwei']:>10} Gwei")
        print(f"  Avg Tip:  {gs['avg_priority_gwei']:>10} Gwei")

    bs = report.get("block_stats")
    if bs:
        print(f"\n-- Block Stats --")
        print(f"  Avg utilization: {bs['avg_utilization_pct']}%")
        print(f"  Avg txs/block:   {bs['avg_txs_per_block']}")
        if bs.get("base_fee_trend"):
            trend = bs["base_fee_trend"]
            direction = "UP" if trend[-1] > trend[0] else "DOWN" if trend[-1] < trend[0] else "FLAT"
            print(f"  Base fee trend:  {direction} ({trend[0]} -> {trend[-1]} Gwei)")

    lt = report.get("large_transfers", {})
    print(f"\n-- Large Transfers (>{lt.get('threshold_eth', 100)} ETH) --")
    print(f"  Count:    {lt['count']}")
    print(f"  Total:    {lt['total_eth']} ETH")
    if lt.get("recent"):
        print(f"  Recent transfers:")
        for t in lt["recent"][-5:]:
            print(f"    {t['value_eth']} ETH: {t['from'][:10]}... -> {t['to'][:10]}...  [{t['hash'][:16]}...]")

    mev = report.get("mev_summary", {})
    print(f"\n-- MEV Activity --")
    if mev.get("known_bots_seen"):
        for bot, count in mev["known_bots_seen"].items():
            print(f"  {bot}: {count} txs")
    else:
        print("  No known MEV bots detected")
    if mev.get("sandwich_candidates", 0) > 0:
        print(f"  Sandwich candidates: {mev['sandwich_candidates']}")
        for d in mev.get("details", []):
            print(f"    [{d['address'][:10]}...] via {d['dex']} ({d['tx_count']} txs)")

    print("\n" + "=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description="Ethereum Mempool Analyzer - gas, large transfers, MEV detection")
    sub = parser.add_subparsers(dest="command")

    # analyze range
    p_range = sub.add_parser("analyze", help="Analyze block range")
    p_range.add_argument("--start", type=int, help="Start block (default: latest - N)")
    p_range.add_argument("--blocks", type=int, default=50, help="Number of blocks (default: 50)")
    p_range.add_argument("--min-eth", type=float, default=100, help="Min ETH for large transfer (default: 100)")
    p_range.add_argument("--delay", type=float, default=0.15, help="Delay between RPC calls (default: 0.15s)")

    # live monitor
    p_live = sub.add_parser("live", help="Live mempool monitoring")
    p_live.add_argument("--blocks", type=int, default=10, help="Blocks to monitor (default: 10)")
    p_live.add_argument("--min-eth", type=float, default=50, help="Min ETH threshold (default: 50)")

    # gas only
    p_gas = sub.add_parser("gas", help="Quick gas snapshot")
    p_gas.add_argument("--blocks", type=int, default=20, help="Blocks to sample (default: 20)")

    # JSON output
    parser.add_argument("--json", action="store_true", help="Output as JSON")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(1)

    if args.command == "gas":
        analyzer = MempoolAnalyzer({"window": args.blocks, "min_eth": 999999})
        latest = get_block_number()
        if not latest:
            print("ERROR: Cannot connect to RPC", file=sys.stderr)
            sys.exit(1)
        print(f"Fetching {args.blocks} blocks from {latest - args.blocks + 1}...", file=sys.stderr)
        analyzer.analyze_range(latest - args.blocks + 1, latest, delay=0.1)
        gs = analyzer.gas.stats()
        bs = analyzer.gas.block_stats()
        if args.json:
            print(json.dumps({"gas": gs, "block_stats": bs}, indent=2))
        else:
            print(f"\nGas Price Summary ({args.blocks} blocks):")
            print(f"  Base Fee: {gs['latest_base_fee_gwei']} Gwei")
            print(f"  Avg:      {gs['avg_gas_gwei']} Gwei")
            print(f"  Median:   {gs['median_gas_gwei']} Gwei")
            print(f"  P90:      {gs['p90_gas_gwei']} Gwei")
            print(f"  Max:      {gs['max_gas_gwei']} Gwei")
            print(f"  Avg Tip:  {gs['avg_priority_gwei']} Gwei")
            if bs:
                print(f"  Util:     {bs['avg_utilization_pct']}%")
                print(f"  Txs/Blk:  {bs['avg_txs_per_block']}")

    elif args.command == "analyze":
        latest = get_block_number()
        if not latest:
            print("ERROR: Cannot connect to RPC", file=sys.stderr)
            sys.exit(1)
        start = args.start or (latest - args.blocks + 1)
        end = start + args.blocks - 1
        analyzer = MempoolAnalyzer({"window": args.blocks, "min_eth": args.min_eth})
        print(f"Analyzing blocks {start} -> {end}...", file=sys.stderr)
        analyzer.analyze_range(start, end, delay=args.delay)
        report = analyzer.report()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print_report(report)

    elif args.command == "live":
        analyzer = MempoolAnalyzer({"window": args.blocks * 2, "min_eth": args.min_eth})
        results = analyzer.live_monitor(duration_blocks=args.blocks)
        report = analyzer.report()
        if args.json:
            print(json.dumps({"live_results": results, "report": report}, indent=2))
        else:
            print_report(report)


if __name__ == "__main__":
    main()
