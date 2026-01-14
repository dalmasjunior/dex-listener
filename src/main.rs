//! # DEX-Listener - Real-Time Token Detection System
//!
//! A high-performance, real-time token detection system that monitors decentralized exchange (DEX)
//! factories for new token pairs, performs comprehensive security analysis, calculates liquidity
//! on-chain, and tracks token creator reputation across multiple blockchain networks.
//!
//! ## Features
//!
//! - **Real-Time Event Listening**: WebSocket-based monitoring of DEX factory contracts
//! - **On-Chain Liquidity Calculation**: Manual calculation using `getReserves()` and `decimals()`
//! - **Security Analysis**: Bytecode analysis, risk scoring, phishing detection, and contract verification
//! - **Creator Tracking**: Tracks token creator addresses and calculates reputation scores
//! - **Tax Analysis**: Detects buy/sell taxes and identifies honeypots
//! - **Rugpull Detection**: Multi-factor rugpull detection with confidence scoring
//!
//! ## Supported Chains
//!
//! - Ethereum (Chain ID: 1)
//! - BSC (Chain ID: 56)
//! - Polygon (Chain ID: 137)
//! - Optimism (Chain ID: 10)
//! - Base (Chain ID: 8453)
//! - Arbitrum (Chain ID: 42161)

use anyhow::{Context, Result};
use clap::Parser;
use tokio::sync::mpsc;
use tracing::{info, warn, error, debug};
use std::sync::Arc;

mod config;
mod types;
mod listener;
mod detection;
mod security;
mod creator;
mod storage;
mod metrics;
mod utils;

use config::Config;
use listener::{FactoryListener, EventParser, PairObserver};
use detection::{TokenDetector, LiquidityCalculator};
use security::{SecurityAnalyzer, TemplateCache, LiquidityRiskAnalyzer, SecurityScorer, TaxAnalyzer};
use creator::CreatorTracker;
use storage::{MongoStorage, RedisNotifier};
use metrics::{MetricsCollector, StatsAggregator};
use types::BytecodeTemplate;

#[derive(Parser, Debug)]
#[clap(name = "dex-listener")]
#[clap(about = "Real-time DEX token detection system", long_about = None)]
struct Args {
    /// Chain to monitor (eth, bsc, polygon, optimism, base, arbitrum)
    #[clap(short, long, default_value = "eth")]
    chain: String,
    
    /// Operation mode (listen, analyze, test)
    #[clap(short, long, default_value = "listen")]
    mode: String,
    
    /// Config file path
    #[clap(short = 'f', long, default_value = "dex-factories.yaml")]
    config: String,
    
    /// Log level (debug, info, warn, error)
    #[clap(short, long, default_value = "info")]
    log_level: String,
    
    /// MongoDB URI (overrides env)
    #[clap(long, env = "MONGODB_URI")]
    mongodb_uri: Option<String>,
    
    /// Redis URI (overrides env)
    #[clap(long, env = "REDIS_URI")]
    redis_uri: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Parse CLI arguments
    let args = Args::parse();
    
    // Initialize tracing
    init_logging(&args.log_level)?;
    
    info!("🚀 DEX-LISTENER v0.1.0");
    info!("📍 Chain: {}", args.chain);
    info!("🔧 Mode: {}", args.mode);
    
    // Load environment variables
    dotenv::dotenv().ok();
    
    // Run based on mode
    match args.mode.as_str() {
        "listen" => run_listener(args).await?,
        "analyze" => run_analyzer(args).await?,
        "test" => run_tests(args).await?,
        _ => {
            error!("Unknown mode: {}", args.mode);
            std::process::exit(1);
        }
    }
    
    Ok(())
}

/// Main listener mode - monitors DEX events in real-time
async fn run_listener(args: Args) -> Result<()> {
    info!("🎧 Starting listener mode...");
    
    // Load configuration
    let config = Config::from_file(&args.config)
        .context("Failed to load config")?;
    
    let chain_config = config.chains.get(&args.chain)
        .with_context(|| format!("Chain '{}' not found in config", args.chain))?;
    
    let chain_id = chain_config.chain_id;
    
    info!("⚙️ Chain ID: {}", chain_id);
    info!("📡 WS URL: {}", chain_config.rpc_wss);
    info!("🏭 Factories: {}", chain_config.factories.len());
    
    // Initialize storage
    let mongodb_uri = args.mongodb_uri
        .or_else(|| std::env::var("MONGODB_URI").ok())
        .context("MONGODB_URI not set")?;
    
    let redis_uri = args.redis_uri
        .or_else(|| std::env::var("REDIS_URI").ok())
        .context("REDIS_URI not set")?;
    
    info!("💾 Connecting to MongoDB...");
    let storage = MongoStorage::new(&mongodb_uri, "dex_listener").await?;
    storage.create_indexes().await?;
    info!("✅ MongoDB connected");
    
    info!("📮 Connecting to Redis...");
    let mut redis = RedisNotifier::new(&redis_uri, "new_tokens").await?;
    info!("✅ Redis connected");
    
    // Initialize metrics
    let metrics = MetricsCollector::new();
    let stats = StatsAggregator::new(chain_id);
    
    // Start periodic metrics save (every 1 hour)
    stats.start_periodic_save(storage.clone(), metrics.clone(), 1).await;
    
    // Initialize listener components
    info!("🔧 Initializing listener components...");
    
    let factory_listener = FactoryListener::new(
        chain_id,
        &chain_config.rpc_wss,
        chain_config.factories.clone()
    ).await?;
    
    let ws_provider = ethers::providers::Provider::new(
        ethers::providers::Ws::connect(&chain_config.rpc_wss).await?
    );
    let ws_provider = Arc::new(ws_provider);
    
    let event_parser = EventParser::new(ws_provider.clone());
    let pair_observer = PairObserver::new(ws_provider.clone());
    
    // Initialize detection components
    let http_provider = ethers::providers::Provider::<ethers::providers::Http>::try_from(&chain_config.rpc_http)?;
    
    // Initialize security components
    let etherscan_api_key = std::env::var("ETHERSCAN_API_KEY").ok();
    let etherscan_client = etherscan_api_key.as_ref().map(|key| {
        Arc::new(crate::security::EtherscanClient::new(key.clone(), &args.chain))
    });
    
    // Extract base token addresses for token identification
    let base_token_addresses: Vec<ethers::types::Address> = chain_config
        .base_tokens
        .iter()
        .map(|bt| bt.address)
        .collect();
    
    // Extract factory addresses for creator validation
    let factory_addresses: Vec<ethers::types::Address> = chain_config
        .factories
        .iter()
        .map(|f| f.address)
        .collect();
    
    let mut token_detector = TokenDetector::new(http_provider.clone(), chain_id, base_token_addresses)
        .with_factories(factory_addresses);
    if let Some(ref etherscan) = etherscan_client {
        token_detector = token_detector.with_etherscan(etherscan.clone());
    }
    
    let mut liquidity_calc = LiquidityCalculator::new(
        http_provider.clone(),
        chain_config.base_tokens.clone()
    ).with_chain_id(chain_id);
    
    // Load known threats from database (async)
    info!("🔍 Loading known threats from database...");
    let mut phishing_detector = crate::security::PhishingDetector::new();
    if let Err(e) = phishing_detector.load_threats_from_db(&storage).await {
        warn!("Could not load threats from database: {}", e);
    }
    
    let security_analyzer = SecurityAnalyzer::new(
        http_provider.clone(),
        etherscan_api_key,
        &args.chain
    );
    
    // Liquidity risk analyzer
    let liquidity_risk_analyzer = LiquidityRiskAnalyzer::new(Arc::new(http_provider.clone()))
        .with_chain_id(chain_id);
    
    // Tax analyzer
    let tax_analyzer = TaxAnalyzer::new(Arc::new(http_provider.clone()), chain_id);
    
    // Template cache
    let mut template_cache = TemplateCache::new(Some(storage.clone()));
    
    // Initialize creator tracker
    let creator_tracker = CreatorTracker::new(chain_id);
    
    // Create event channel
    let (tx, mut rx) = mpsc::unbounded_channel();
    
    // Spawn listener task
    info!("🎧 Starting factory listener...");
    let listener_handle = {
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Err(e) = factory_listener.listen(tx).await {
                error!("Listener error: {}", e);
            }
        })
    };
    
    // Spawn graceful shutdown handler
    let mut shutdown_handle = tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        warn!("🛑 Shutdown signal received");
    });
    
    // Main event processing loop
    info!("✅ All systems ready! Listening for events...");
    
    loop {
        tokio::select! {
            Some(mut event) = rx.recv() => {
                let start = std::time::Instant::now();
                
                info!("🔥 PairCreated: {} / {} ({})", event.token0, event.token1, event.factory_name);
                
                // Check if already processed
                let token_addr = event.token0; // Simplified - should identify which is new
                let token_exists_check = storage.token_exists(chain_id, &format!("{:#x}", token_addr)).await;
                let is_new_token = match token_exists_check {
                    Ok(exists) => !exists,
                    Err(e) => {
                        warn!("Failed to check if token exists: {}, continuing...", e);
                        true // Assume new if check fails
                    }
                };
                
                // Even if token exists, we may want to update holder count incrementally
                // For now, skip if token already exists (can be enhanced later for incremental updates)
                if !is_new_token {
                    debug!("⏭️ Token already processed, skipping (holder count updates can be done separately)");
                    continue;
                }
                
                // Parse same-TX logs
                match event_parser.check_same_tx_liquidity(&mut event).await {
                    Ok(has_liquidity) => {
                        if !has_liquidity {
                            // Start 60s observation
                            info!("⏱️ No immediate liquidity, starting observation...");
                            pair_observer.observe_pair(event.clone()).await;
                            continue;
                        }
                    }
                    Err(e) => {
                        warn!("Failed to check same-TX liquidity: {}", e);
                        continue;
                    }
                }
                
                // Get last_processed_block if token already exists (for incremental holder count update)
                let last_processed_block = if !is_new_token {
                    // Token exists: try to get last_processed_block from existing token
                    if let Ok(Some(existing_token)) = storage.get_token(chain_id, &format!("{:#x}", token_addr)).await {
                        existing_token.dex_hints.trading_pairs
                            .iter()
                            .find(|tp| tp.pair_address == event.pair_address)
                            .and_then(|tp| tp.last_processed_block)
                    } else {
                        None
                    }
                } else {
                    None // New token: no last_processed_block yet
                };
                
                // Detect token details
                let mut token = match token_detector.detect_from_pair_event(&event, &mut liquidity_calc, last_processed_block).await {
                    Ok(t) => t,
                    Err(e) => {
                        error!("Failed to detect token: {}", e);
                        metrics.record_error();
                        continue;
                    }
                };
                
                info!("📋 Token: {} ({}) - ${:.2} liquidity", 
                    token.token_name, token.token_symbol, token.dex_hints.total_liquidity_usd);
                
                // Security analysis
                match security_analyzer.analyze_token(
                    token.contract_address,
                    &token.token_name,
                    &token.token_symbol,
                    token.creation.creator,
                ).await {
                    Ok(analysis) => {
                        token.security_hints = analysis;
                        info!("🛡️ Security score: {}/100", token.security_hints.security_risk_score);
                    }
                    Err(e) => {
                        warn!("Security analysis failed: {}", e);
                    }
                }
                
                // Liquidity risk analysis (if we have LP data)
                if let Some(pair_address) = token.dex_hints.main_trading_pair {
                    if let Some(holder_count) = token.dex_hints.trading_pairs.first()
                        .and_then(|tp| tp.lp_token_holder_count) {
                        match liquidity_risk_analyzer.analyze_liquidity_risk(
                            pair_address,
                            token.dex_hints.largest_lp_holder,
                            token.dex_hints.largest_lp_holder_percentage,
                            holder_count,
                            token.security_hints.contract_owner,
                            token.creation.creator,
                        ).await {
                            Ok(liquidity_analysis) => {
                                token.security_hints.liquidity_analysis = Some(liquidity_analysis.clone());
                                info!("💧 Liquidity risk: {}/100 (owner LP: {:.2}%, status: {:?})", 
                                    liquidity_analysis.liquidity_risk_score,
                                    liquidity_analysis.owner_lp_percentage,
                                    liquidity_analysis.lp_status);
                                
                                // Recalculate security score with liquidity risk
                                token.security_hints.security_risk_score = SecurityScorer::calculate_score(&token.security_hints);
                                info!("🛡️ Updated security score: {}/100 (includes liquidity risk)", 
                                    token.security_hints.security_risk_score);
                            }
                            Err(e) => {
                                warn!("Liquidity risk analysis failed: {}", e);
                            }
                        }
                    }
                }
                
                // Tax Analysis (buy/sell taxes and honeypot detection)
                if let Some(pair_address) = token.dex_hints.main_trading_pair {
                    if let Some(trading_pair) = token.dex_hints.trading_pairs.first() {
                        // Identify base token (WETH, WBNB, etc.)
                        let base_token = if token.contract_address == trading_pair.token0 {
                            trading_pair.token1
                        } else {
                            trading_pair.token0
                        };
                        
                        match tax_analyzer.analyze_taxes(
                            token.contract_address,
                            base_token,
                            pair_address,
                        ).await {
                            Ok(tax_analysis) => {
                                token.security_hints.tax_analysis = Some(tax_analysis.clone());
                                
                                if tax_analysis.is_honeypot {
                                    warn!("🚨 HONEYPOT DETECTED: {} ({}) - Cannot sell tokens!", 
                                        token.token_name, token.token_symbol);
                                } else if tax_analysis.sell_tax_percentage > 0.0 || tax_analysis.buy_tax_percentage > 0.0 {
                                    info!("💰 Tax detected: Buy: {:.2}%, Sell: {:.2}% - Risk: {}", 
                                        tax_analysis.buy_tax_percentage,
                                        tax_analysis.sell_tax_percentage,
                                        tax_analysis.risk_level);
                                } else {
                                    debug!("✅ No taxes detected on token");
                                }
                            }
                            Err(e) => {
                                warn!("Tax analysis failed: {}", e);
                            }
                        }
                    }
                }
                
                // Rugpull Detection
                let (is_rugpull, confidence, risk_points, reasons) = crate::utils::RugpullDetector::is_rugpull(&token);
                let risk_level = crate::utils::RugpullDetector::get_risk_level(confidence);
                
                token.rugpull_analysis = Some(crate::types::RugpullAnalysis {
                    is_rugpull,
                    confidence,
                    risk_level: risk_level.to_string(),
                    risk_points,
                    reasons,
                });
                
                if is_rugpull {
                    warn!("🚨 RUGPULL DETECTED: {} ({}) - Confidence: {:.1}% ({}/100 points) - Risk Level: {}", 
                        token.token_name, token.token_symbol, confidence * 100.0, risk_points, risk_level);
                } else {
                    info!("✅ Token appears safe - Rugpull confidence: {:.1}% ({}/100 points)", 
                        confidence * 100.0, risk_points);
                }
                
                // Check template cache and auto-score if known template
                let bytecode_hash = &token.creation.bytecode_hash;
                if !bytecode_hash.is_empty() {
                    // Try to get existing template
                    match template_cache.get(bytecode_hash).await {
                        Ok(Some(template)) => {
                            if template.times_seen > 1 {
                                info!(
                                    "📝 Known template: {} (seen {} times, score: {}/100)",
                                    template.template_name,
                                    template.times_seen,
                                    template.security_risk_score
                                );
                                // Update token with template info
                                token.security_hints.contract_template = Some(template.template_name.clone());
                            }
                            // Increment usage count
                            if let Err(e) = template_cache.increment_usage(bytecode_hash, &format!("{:#x}", token.contract_address)).await {
                                warn!("Failed to increment template usage: {}", e);
                            }
                        }
                        Ok(None) => {
                            // Create and save new template
                            let new_template = TemplateCache::from_security_hints(
                                bytecode_hash.clone(),
                                &token.security_hints,
                                &format!("{:#x}", token.contract_address),
                            );
                            if let Err(e) = template_cache.put(new_template).await {
                                warn!("Failed to save template: {}", e);
                            } else {
                                debug!("📝 New template saved: {}", bytecode_hash);
                            }
                        }
                        Err(e) => {
                            warn!("Failed to lookup template: {}", e);
                        }
                    }
                }
                
                // Track creator
                if let Err(e) = creator_tracker.track_token_creation(
                    &storage,
                    token.chain_id,
                    token.creation.creator,
                    token.contract_address,
                    token.token_name.clone(),
                    token.token_symbol.clone(),
                    token.dex_hints.has_liquidity,
                    token.dex_hints.total_liquidity_usd,
                    token.security_hints.security_risk_score > 70,
                    token.creation.block_number,
                ).await {
                    warn!("Failed to track creator: {}", e);
                }
                
                // Save to MongoDB
                let token_saved_successfully = match storage.save_token(&token).await {
                    Ok(_) => {
                        info!("💾 Token saved to database");
                        true
                    }
                    Err(e) => {
                        error!("Failed to save token: {}", e);
                        metrics.record_error();
                        false
                    }
                };
                
                // Publish to Redis ONLY for CONFIDENT tokens
                // Only publish if token was saved successfully and is new
                if token_saved_successfully && is_new_token {
                    let message = format!("{}:{:#x}", chain_id, token.contract_address);
                    
                    // Only publish TRUSTED tokens (low risk, tradable, with liquidity)
                    // Score <= 40 = SAFE/LOW risk (0-40 range)
                    if token.dex_hints.is_tradable 
                       && token.dex_hints.has_liquidity
                       && token.security_hints.security_risk_score <= 40 {
                        if let Err(e) = redis.publish("new_tokens", &message).await {
                            warn!("Failed to publish to Redis: {}", e);
                        } else {
                            info!("📢 Published CONFIDENT token to Redis: {} (score: {})", 
                                  message, token.security_hints.security_risk_score);
                        }
                    } else {
                        debug!("⏭️ Token not published: tradable={}, has_liquidity={}, score={} (threshold: <=40)",
                               token.dex_hints.is_tradable,
                               token.dex_hints.has_liquidity,
                               token.security_hints.security_risk_score);
                    }
                }
                
                // Record metrics
                metrics.record_token_detected(
                    token.dex_hints.has_liquidity,
                    token.dex_hints.total_liquidity_usd
                );
                
                metrics.record_security_analysis(
                    token.security_hints.security_risk_score > 70,
                    token.security_hints.verified_contract,
                    token.security_hints.is_proxy,
                    token.security_hints.admin_functions.len(),
                    token.security_hints.contract_template.clone(),
                    start.elapsed().as_millis()
                );
                
                let latency = start.elapsed().as_millis();
                metrics.record_latency(latency);
                
                info!("⚡ Processed in {}ms", latency);
                
                // Log metrics every 10 tokens
                if metrics.get_snapshot().tokens_detected % 10 == 0 {
                    metrics.log_summary();
                }
            }
            
            _ = &mut shutdown_handle => {
                info!("🛑 Shutting down gracefully...");
                
                // Save final metrics - DISABLED (causing duplicate key errors)
                // let snapshot = metrics.get_snapshot();
                // if let Err(e) = stats.save_daily_metrics(&storage, &snapshot).await {
                //     error!("Failed to save final metrics: {}", e);
                // }
                
                // Clear observations
                pair_observer.clear_all().await;
                
                info!("👋 Goodbye!");
                break;
            }
        }
    }
    
    // Wait for listener to finish
    listener_handle.await.ok();
    
    Ok(())
}

/// Analyzer mode - analyze existing tokens in database
async fn run_analyzer(_args: Args) -> Result<()> {
    info!("🔍 Analyzer mode not yet implemented");
    Ok(())
}

/// Test mode - run tests
async fn run_tests(_args: Args) -> Result<()> {
    info!("🧪 Test mode not yet implemented");
    Ok(())
}

/// Initialize tracing/logging
fn init_logging(level: &str) -> Result<()> {
    use tracing_subscriber::{fmt, EnvFilter};
    
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(level));
    
    fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .init();
    
    Ok(())
}
