# 🚀 DEX-LISTENER "Tomahawk"

> Real-time token detection and analysis system for decentralized exchanges across 6 EVM chains

[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](Dockerfile)

**DEX-Listener** is a high-performance, real-time token detection system that monitors decentralized exchange (DEX) factories for new token pairs, performs comprehensive security analysis, calculates liquidity on-chain, and tracks token creator reputation across multiple blockchain networks.

---

## 📋 Table of Contents

- [Features](#-features)
- [Supported Chains](#-supported-chains)
- [Architecture](#-architecture)
- [Quick Start](#-quick-start)
- [Configuration](#-configuration)
- [Deployment](#-deployment)
- [Usage](#-usage)
- [API Reference](#-api-reference)
- [Development](#-development)
- [Testing](#-testing)
- [Monitoring](#-monitoring)
- [Troubleshooting](#-troubleshooting)
- [Contributing](#-contributing)
- [License](#-license)

---

## ✨ Features

### 🎧 Real-Time Event Listening
- WebSocket-based monitoring of DEX factory contracts
- Supports both Uniswap V2 (`PairCreated`) and V3 (`PoolCreated`) events
- Same-transaction log parsing for immediate liquidity detection
- 60-second observation window for delayed liquidity additions

### 💰 On-Chain Liquidity Calculation
- Manual calculation using `getReserves()` and `decimals()`
- Price derivation via base token pairs (WETH, WBNB, USDT, USDC)
- No dependency on external price oracles
- Real-time USD valuation

### 🛡️ Comprehensive Security Analysis
- **Bytecode Analysis**: Keccak256 hashing for template detection
- **Function Detection**: Identifies dangerous functions (mint, pause, blacklist)
- **Risk Scoring**: 0-100 security risk score
- **Phishing Detection**: Fake token identification
- **Contract Verification**: Unified Etherscan API v2 integration
- **Auto-Scoring**: Template-based scoring for known contracts
- **Tax Analysis**: Buy/sell tax detection and honeypot identification
- **Liquidity Risk Analysis**: LP holder concentration and risk assessment
- **Rugpull Detection**: Multi-factor rugpull detection with confidence scoring

### 👤 Creator Tracking & Reputation
- Tracks token creator addresses
- Historical analysis of all tokens created by an address
- Reputation scoring (0-100) based on:
  - Number of tokens created
  - Tokens with liquidity
  - Scam flags
  - Total liquidity provided
- Badges system (Elite Creator, Trusted, etc.)
- Warning generation for suspicious patterns

### 📊 Metrics & Analytics
- Real-time metrics collection
- Daily statistics aggregation
- Template popularity tracking
- Creator reputation trends
- MongoDB-based historical data

### 🔔 Real-Time Notifications
- Redis pub/sub for new token alerts
- Channel: `new_tokens`
- Format: `chain_id:contract_address`
- Only notifies for tradable, low-risk tokens (security score ≤ 40)

---

## 🌐 Supported Chains

| Chain | Chain ID | DEX Factories | Base Tokens |
|-------|----------|---------------|-------------|
| **Ethereum** | 1 | Uniswap V2/V3, Sushiswap | WETH, USDT, USDC |
| **BSC** | 56 | PancakeSwap V2/V3 | WBNB, USDT, USDC, BUSD |
| **Polygon** | 137 | Uniswap V3, QuickSwap, Algebra | WMATIC, USDT, USDC |
| **Optimism** | 10 | Uniswap V3, Velodrome | WETH, USDT, USDC |
| **Base** | 8453 | Uniswap V3, Aerodrome, BaseSwap | WETH, USDC |
| **Arbitrum** | 42161 | Uniswap V3, Sushiswap, Camelot | WETH, USDT, USDC |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        DEX-LISTENER                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐         │
│  │   Listener   │  │  Detection   │  │   Security   │         │
│  │              │  │              │  │              │         │
│  │ • Factory    │─▶│ • Liquidity  │─▶│ • Bytecode   │         │
│  │   Listener   │  │   Calculator │  │   Analyzer   │         │
│  │ • Event      │  │ • Token      │  │ • Scoring    │         │
│  │   Parser     │  │   Detector   │  │ • Phishing   │         │
│  │ • Pair       │  │ • Price      │  │ • Etherscan  │         │
│  │   Observer   │  │   Derivation │  │ • Templates  │         │
│  └──────────────┘  └──────────────┘  └──────────────┘         │
│         │                  │                  │                 │
│         └──────────────────┴──────────────────┘                 │
│                            │                                     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐         │
│  │   Creator    │  │   Storage    │  │   Metrics    │         │
│  │              │  │              │  │              │         │
│  │ • Tracker    │  │ • MongoDB    │  │ • Collector  │         │
│  │ • Reputation │  │ • Redis      │  │ • Stats      │         │
│  └──────────────┘  └──────────────┘  └──────────────┘         │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Components

- **Listener Module**: WebSocket-based event monitoring
- **Detection Module**: Liquidity and token detection
- **Security Module**: Bytecode analysis and risk assessment
- **Creator Module**: Token creator tracking and reputation
- **Storage Module**: MongoDB and Redis integration
- **Metrics Module**: Real-time and historical analytics

---

## 🚀 Quick Start

### Prerequisites

- **Docker** 20.10+
- **Docker Compose** 2.0+
- **Rust** 1.75+ (for local development)
- **MongoDB** 7.0+ (or use Docker)
- **Redis** 7.0+ (or use Docker)

### Option 1: Docker Compose (Recommended)

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/dex-listener.git
cd dex-listener

# 2. Copy and configure environment variables
cp env.example .env
# Edit .env with your RPC URLs and API keys

# 3. Start all services
./deploy.sh start

# 4. Check status
./deploy.sh status

# 5. View logs
./deploy.sh logs ethereum
```

### Option 2: Local Development

```bash
# 1. Install dependencies
cargo build --release

# 2. Set up environment
cp env.example .env
# Edit .env

# 3. Start MongoDB and Redis
docker-compose up -d mongodb redis

# 4. Run listener
./target/release/dex-listener --chain ethereum --mode listen
```

---

## ⚙️ Configuration

### Environment Variables

Create a `.env` file with the following variables:

```bash
# === Database ===
MONGODB_URI=mongodb://admin:password@localhost:27017/dex_listener?authSource=admin
# Note: Database name is hardcoded as "dex_listener" in the application
REDIS_URI=redis://:password@localhost:6379

# === Ethereum ===
WSS_ETH=wss://eth-mainnet.g.alchemy.com/v2/YOUR_API_KEY
HTTP_ETH=https://eth-mainnet.g.alchemy.com/v2/YOUR_API_KEY

# === BSC ===
WSS_BSC=wss://bsc-mainnet.nodereal.io/ws/v1/YOUR_API_KEY
HTTP_BSC=https://bsc-mainnet.nodereal.io/v1/YOUR_API_KEY

# === Polygon ===
WSS_POLYGON=wss://polygon-mainnet.g.alchemy.com/v2/YOUR_API_KEY
HTTP_POLYGON=https://polygon-mainnet.g.alchemy.com/v2/YOUR_API_KEY

# === Optimism ===
WSS_OPTIMISM=wss://opt-mainnet.g.alchemy.com/v2/YOUR_API_KEY
HTTP_OPTIMISM=https://opt-mainnet.g.alchemy.com/v2/YOUR_API_KEY

# === Base ===
WSS_BASE=wss://base-mainnet.g.alchemy.com/v2/YOUR_API_KEY
HTTP_BASE=https://base-mainnet.g.alchemy.com/v2/YOUR_API_KEY

# === Arbitrum ===
WSS_ARBITRUM=wss://arb-mainnet.g.alchemy.com/v2/YOUR_API_KEY
HTTP_ARBITRUM=https://arb-mainnet.g.alchemy.com/v2/YOUR_API_KEY

# === Etherscan API ===
ETHERSCAN_API_KEY=YOUR_ETHERSCAN_API_KEY

# === Application ===
RUST_LOG=info
RUST_BACKTRACE=1
```

### DEX Factories Configuration

Edit `dex-factories.yaml` to add or remove DEX factories:

```yaml
chains:
  ethereum:
    chain_id: 1
    name: "Ethereum"
    rpc_wss: "${WSS_ETH}"
    rpc_http: "${HTTP_ETH}"
    base_tokens:
      - name: "WETH"
        address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
    factories:
      - name: "Uniswap V2"
        address: "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f"
        type: "v2"
        event: "PairCreated"
```

---

## 🐳 Deployment

### Deploy All Chains

```bash
# Start everything (infrastructure + all 6 listeners)
./deploy.sh start

# View logs for specific chain
./deploy.sh logs ethereum

# Restart a specific chain
./deploy.sh restart bsc

# Stop all listeners (keeps infrastructure running)
./deploy.sh stop

# Stop everything
./deploy.sh stop-all
```

### Deploy Specific Chains

```bash
# Start only infrastructure
./deploy.sh start-infra

# Start specific chains
./deploy.sh start-listeners ethereum bsc polygon

# View status
./deploy.sh status
```

### Production Deployment

For production, we recommend:

1. **Use a process manager** (systemd, PM2, or Kubernetes)
2. **Set up monitoring** (Prometheus + Grafana)
3. **Configure log rotation**
4. **Use managed MongoDB** (MongoDB Atlas)
5. **Use managed Redis** (Redis Cloud)
6. **Set up alerting** (PagerDuty, Slack)

---

## 💻 Usage

### CLI Commands

```bash
# Run listener for Ethereum
./dex-listener --chain ethereum --mode listen

# Run with debug logging
./dex-listener --chain bsc --mode listen --log-level debug

# View help
./dex-listener --help
```

### CLI Options

```
OPTIONS:
    -c, --chain <CHAIN>          Chain to monitor [default: eth]
                                 Options: ethereum, bsc, polygon, optimism, base, arbitrum
    
    -m, --mode <MODE>            Operation mode [default: listen]
                                 Options: listen (analyze and test modes coming soon)
    
    -f, --config <FILE>          Config file path [default: dex-factories.yaml]
    
    -l, --log-level <LEVEL>      Log level [default: info]
                                 Options: debug, info, warn, error
    
    --mongodb-uri <URI>          MongoDB URI (overrides env)
    
    --redis-uri <URI>            Redis URI (overrides env)
```

---

## 📡 API Reference

### Redis Events

**Channel:** `new_tokens`

**Format:** `chain_id:contract_address`

**Example:**
```
1:0x1eba268081ce1b673b39b39ca423cb8e7cb8e6d1
56:0x0e09fabb73bd3ade0a17ecc321fd13a19e81ce82
```

**Note:** Only tokens with security score ≤ 40, tradable status, and liquidity are published.

### MongoDB Collections

#### `tokens`
Stores detected token information with full metadata.

#### `bytecode_templates`
Stores bytecode templates for contract pattern recognition.

#### `token_creators`
Stores creator addresses and reputation data.

#### `daily_metrics`
Stores daily aggregated metrics.

### Security Analysis Data

Each token includes comprehensive security analysis:

- **Security Risk Score**: 0-100 (lower is safer)
- **Tax Analysis**: Buy/sell taxes and honeypot detection
- **Liquidity Risk**: LP holder concentration analysis
- **Rugpull Analysis**: Multi-factor rugpull detection with confidence scoring
- **Contract Verification**: Etherscan verification status
- **Template Matching**: Known contract template identification

---

## 🛠️ Development

### Project Structure

```
dex-listener/
├── src/
│   ├── main.rs              # Entry point & orchestration
│   ├── config.rs            # Configuration loading
│   ├── types.rs             # Data structures
│   ├── listener/            # Event listening
│   │   ├── factory_listener.rs
│   │   ├── event_parser.rs
│   │   └── pair_observer.rs
│   ├── detection/           # Token detection
│   │   ├── liquidity_calc.rs
│   │   └── detector.rs
│   ├── security/            # Security analysis
│   │   ├── bytecode.rs
│   │   ├── analyzer.rs
│   │   ├── templates.rs
│   │   ├── scoring.rs
│   │   ├── phishing.rs
│   │   ├── etherscan.rs
│   │   ├── liquidity_risk.rs
│   │   └── tax_analyzer.rs
│   ├── creator/             # Creator tracking
│   │   ├── tracker.rs
│   │   └── reputation.rs
│   ├── storage/             # Database layer
│   │   ├── mongodb.rs
│   │   └── redis.rs
│   ├── metrics/             # Metrics collection
│   │   ├── collector.rs
│   │   └── stats.rs
│   └── utils/               # Utilities
│       ├── moralis.rs
│       └── rugpull_detector.rs
├── tests/                   # Integration tests
├── Cargo.toml               # Rust dependencies
├── Dockerfile               # Docker image
├── docker-compose.yml       # Multi-container orchestration
├── deploy.sh                # Deployment script
├── dex-factories.yaml       # DEX configuration
└── README.md                # This file
```

### Building from Source

```bash
# Debug build
cargo build

# Release build (optimized)
cargo build --release

# Run tests
cargo test

# Run with logs
RUST_LOG=debug cargo run -- --chain ethereum --mode listen
```

### Code Quality

```bash
# Format code
cargo fmt

# Lint code
cargo clippy

# Check compilation
cargo check
```

### Documentation

The codebase is fully documented with rustdoc comments. Generate and view the documentation:

```bash
# Generate documentation
cargo doc

# Generate and open documentation in browser
cargo doc --open

# Generate documentation without dependencies (faster)
cargo doc --no-deps
```

The documentation includes:
- Module-level documentation explaining purpose and components
- Public struct and trait documentation with examples
- Function documentation with parameter descriptions, return values, and error conditions
- Usage examples for major components

Documentation is available at `target/doc/dex_listener/index.html` after running `cargo doc`.

---

## 🧪 Testing

```bash
# Run all tests
cargo test

# Run specific test suites
cargo test --test liquidity_tests
cargo test --test security_tests
cargo test --test testnet_detection

# Run specific test
cargo test test_liquidity_calculation
```

---

## 📊 Monitoring

### Metrics Endpoint

Metrics are stored in MongoDB and can be queried:

```javascript
// Get daily metrics
db.daily_metrics.find({ 
  chain_id: 1, 
  date: { $gte: ISODate("2025-10-01") } 
}).sort({ date: -1 })

// Get top templates
db.bytecode_templates.find().sort({ times_seen: -1 }).limit(10)

// Get creator reputation
db.token_creators.find().sort({ reputation_score: -1 }).limit(100)
```

### Health Checks

```bash
# Check if all services are running
./deploy.sh status

# Check MongoDB
docker exec -it dex-mongodb mongosh --eval "db.serverStatus()"

# Check Redis
docker exec -it dex-redis redis-cli ping
```

---

## 🐛 Troubleshooting

### Common Issues

**Issue: WebSocket connection fails**
```
Error: Failed to connect to WebSocket
```
**Solution:** Check your RPC URL and API key in `.env`

**Issue: MongoDB connection timeout**
```
Error: Failed to connect to MongoDB
```
**Solution:** Ensure MongoDB is running: `./deploy.sh start-infra`

**Issue: High memory usage**
```
OOMKilled
```
**Solution:** Increase Docker memory limit or reduce concurrent chains

### Logs

```bash
# View all logs
docker-compose logs -f

# View specific service
./deploy.sh logs ethereum

# View last 100 lines
./deploy.sh logs bsc 100
```

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

---

## 📄 License

This project is licensed under the MIT License.

---

## 🙏 Acknowledgments

- **Uniswap** for the V2/V3 protocols
- **PancakeSwap** for BSC DEX infrastructure
- **Ethers-rs** for Ethereum interactions
- **MongoDB** for data storage
- **Redis** for pub/sub messaging

---

## 📞 Support

- **Issues:** [GitHub Issues](https://github.com/yourusername/dex-listener/issues)
- **Discussions:** [GitHub Discussions](https://github.com/yourusername/dex-listener/discussions)
- **Email:** support@yourdomain.com

---

**Built with ❤️ by Atlas**

