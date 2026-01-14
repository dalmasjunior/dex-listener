//! # Security Module
//!
//! Security analysis and bytecode scanning functionality.
//!
//! This module provides comprehensive security analysis including:
//! - [`SecurityAnalyzer`]: Main security analysis orchestrator
//! - [`BytecodeAnalyzer`]: Analyzes contract bytecode for dangerous functions
//! - [`TemplateCache`]: Caches and matches known contract templates
//! - [`SecurityScorer`]: Calculates security risk scores
//! - [`PhishingDetector`]: Detects fake/phishing tokens
//! - [`EtherscanClient`]: Interacts with Etherscan API for contract verification
//! - [`LiquidityRiskAnalyzer`]: Analyzes liquidity pool risks
//! - [`TaxAnalyzer`]: Detects buy/sell taxes and honeypots

pub mod analyzer;
pub mod bytecode;
pub mod templates;
pub mod scoring;
pub mod phishing;
pub mod etherscan;
pub mod liquidity_risk;
pub mod tax_analyzer;

pub use analyzer::SecurityAnalyzer;
pub use bytecode::BytecodeAnalyzer;
pub use templates::TemplateCache;
pub use scoring::SecurityScorer;
pub use phishing::PhishingDetector;
pub use etherscan::EtherscanClient;
pub use liquidity_risk::LiquidityRiskAnalyzer;
pub use tax_analyzer::TaxAnalyzer;

