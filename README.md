# mempool-analyzer

Ethereum mempool analyzer for gas tracking, large transfer detection, and MEV bot identification. Monitors pending transactions via public RPC endpoints — no API key required for basic usage.

## Features

- **Gas Price Tracking** — avg, median, p90, max over configurable block windows
- **Large Transfer Detection** — flag ETH transfers above threshold (default 100 ETH)
- **MEV Bot Detection** — identifies known MEV bots (Jaredfromsubway, Flashbots, etc.)
- **Sandwich Attack Detection** — flags addresses with multiple DEX interactions in same block
- **High Priority Fee Alerts** — detects txs paying 5x+ average gas (potential front-running)
- **Live Monitoring** — watch blocks as they arrive with real-time stats
- **Block Utilization** — gas usage percentage and tx count per block
- **Zero Dependencies** — pure Python stdlib, no pip install needed

## Install

```bash
git clone https://github.com/technicalanalysis00005-cell/mempool-analyzer.git
cd mempool-analyzer
# No install needed — pure stdlib
```

## Usage

### Quick Gas Snapshot

```bash
python mempool_analyzer.py gas --blocks 20
```

Output:
```
Gas Price Summary (20 blocks):
  Base Fee: 12.35 Gwei
  Avg:      14.82 Gwei
  Median:   13.91 Gwei
  P90:      21.45 Gwei
  Max:      45.12 Gwei
  Avg Tip:  2.47 Gwei
  Util:     52.3%
  Txs/Blk:  142.5
```

### Analyze Block Range

```bash
# Last 50 blocks, flag transfers > 100 ETH
python mempool_analyzer.py analyze --blocks 50 --min-eth 100

# Specific block range
python mempool_analyzer.py analyze --start 19000000 --blocks 100

# JSON output for scripting
python mempool_analyzer.py analyze --blocks 30 --json
```

### Live Monitoring

```bash
# Watch next 10 blocks
python mempool_analyzer.py live --blocks 10 --min-eth 50
```

Sample live output:
```
=== Block 19123456 ===
  Txs: 142 | Base: 12.35 Gwei
  Gas avg: 15.20 Gwei | p90: 22.80 Gwei
  Large transfers: 2
  MEV findings: 3
```

### Full Report

```bash
python mempool_analyzer.py analyze --blocks 50 --min-eth 50
```

```
============================================================
  MEMPOOL ANALYZER REPORT
============================================================

Blocks analyzed: 50

-- Gas Statistics --
  Average:      14.82 Gwei
  Median:       13.91 Gwei
  P90:          21.45 Gwei
  Max:          45.12 Gwei
  Min:           8.23 Gwei
  Base Fee:     12.35 Gwei
  Avg Tip:       2.47 Gwei

-- Block Stats --
  Avg utilization: 52.3%
  Avg txs/block:   142.5
  Base fee trend:  UP (10.5 -> 14.2 Gwei)

-- Large Transfers (>50 ETH) --
  Count:    8
  Total:    2,450.50 ETH
  Recent transfers:
    500.0 ETH: 0x1234abcd... -> 0x5678ef01...  [0xabcd1234...]
    350.5 ETH: 0xdeadbeef... -> 0xcafebabe...  [0x9876fedc...]

-- MEV Activity --
  Jaredfromsubway.eth: 24 txs
  Flashbots MEV: 8 txs
  Sandwich candidates: 3
    [0xabcdef12...] via Uniswap V3 Router (3 txs)
============================================================
```

## Architecture

```
mempool_analyzer.py
├── GasTracker              — rolling window gas statistics
├── LargeTransferDetector   — threshold-based ETH transfer alerts
├── MEVDetector             — known bots + sandwich pattern detection
└── MempoolAnalyzer         — orchestrator: analyze range or live monitor
```

## How It Works

1. **RPC Calls** — Fetches blocks and receipts from public Ethereum RPC endpoints with automatic failover
2. **Gas Analysis** — Tracks effective gas prices, base fees, priority fees, and block utilization
3. **Transfer Scanning** — Iterates transactions in each block, flags ETH transfers above threshold
4. **MEV Detection** — Matches known MEV bot addresses + pattern detection (multiple DEX txs per address per block = possible sandwich)
5. **Priority Fee Alerts** — Flags transactions paying 5x+ the block average gas price

## Configuration

All config via CLI args:

| Flag | Default | Description |
|------|---------|-------------|
| `--blocks N` | 50 / 20 | Number of blocks to analyze |
| `--min-eth N` | 100 / 50 | ETH threshold for large transfer detection |
| `--delay N` | 0.15 | Seconds between RPC calls (avoid rate limits) |
| `--start N` | auto | Specific starting block number |
| `--json` | off | JSON output for piping to jq or other tools |

## Public RPC Endpoints Used

- `ethereum-rpc.publicnode.com` (primary)
- `rpc.flashbots.net`
- `eth.drpc.org`
- `1rpc.io/eth`

All endpoints are free, no API key needed. Rate limits apply — use `--delay` to throttle.

## Dependencies

None. Pure Python 3.8+ stdlib. No pip install required.

## License

MIT
