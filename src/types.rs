//! # Types Module
//!
//! Shared types and data structures used throughout the DEX-Listener system.
//!
//! This module contains all the core data structures for tokens, security analysis,
//! liquidity information, and creator tracking.

use chrono::{DateTime, Utc};
use ethers::types::{Address, U256};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

// ============================================
// SERDE HELPERS FOR ETHERS TYPES
// ============================================

mod serde_helpers {
    use super::*;
    use std::str::FromStr;
    
    pub fn serialize_address<S>(address: &Address, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format!("{:#x}", address))
    }
    
    pub fn deserialize_address<'de, D>(deserializer: D) -> Result<Address, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Address::from_str(&s).map_err(serde::de::Error::custom)
    }
    
    // CRITICAL FIX: BSON doesn't support u128, so we MUST serialize U256 as String
    pub fn serialize_u256<S>(value: &U256, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Convert to decimal string - BSON-compatible
        let decimal_str = value.to_string();
        serializer.serialize_str(&decimal_str)
    }
    
    pub fn deserialize_u256<'de, D>(deserializer: D) -> Result<U256, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        U256::from_dec_str(&s).map_err(serde::de::Error::custom)
    }
    
    // For U256 fields in nested structs (like reserves in TradingPair)
    pub fn serialize_u256_as_string<S>(value: &U256, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wrapper(String);
        Wrapper(value.to_string()).serialize(serializer)
    }
    
    pub fn deserialize_u256_from_string<'de, D>(deserializer: D) -> Result<U256, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wrapper(String);
        let wrapper = Wrapper::deserialize(deserializer)?;
        U256::from_dec_str(&wrapper.0).map_err(serde::de::Error::custom)
    }
    
    pub fn serialize_option_address<S>(address: &Option<Address>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match address {
            Some(addr) => serializer.serialize_some(&format!("{:#x}", addr)),
            None => serializer.serialize_none(),
        }
    }
    
    pub fn deserialize_option_address<'de, D>(deserializer: D) -> Result<Option<Address>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(deserializer)?;
        match opt {
            Some(s) => Address::from_str(&s).map(Some).map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

// ============================================
// CORE TOKEN TYPES
// ============================================

/// Represents a detected token with all associated metadata and analysis.
///
/// This is the main data structure that contains all information about a token,
/// including its basic properties, security analysis, liquidity information,
/// and creator details.
///
/// # Example
///
/// ```no_run
/// use dex_listener::types::Token;
/// // Token is typically created by the TokenDetector
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    pub chain_id: u64,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub contract_address: Address,
    pub token_name: String,
    pub token_symbol: String,
    pub decimals: u8,
    // Store as String to avoid BSON u128 error
    pub total_supply: String,
    
    // Unique mint identifier for Solana compatibility
    pub mint: String,
    
    // Creation metadata
    pub creation: CreationMetadata,
    
    // Security analysis
    pub security_hints: SecurityHints,
    
    // DEX & Liquidity
    pub dex_hints: DexHints,
    
    // Pair creation event
    pub pair_created_event: Option<PairCreatedEvent>,
    
    // Discovery metadata
    pub discovery: DiscoveryMetadata,
    
    // Tags & Classification
    pub tags: Vec<String>,
    pub risk_classification: RiskClassification,
    
    // Security Alerts History
    pub security_alerts: Vec<SecurityAlert>,
    
    // Rugpull Analysis
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rugpull_analysis: Option<RugpullAnalysis>,
    
    // Timestamps
    pub detection_timestamp: DateTime<Utc>,
    pub last_updated_at: DateTime<Utc>,
}

// ============================================
// CREATION METADATA
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreationMetadata {
    pub tx_hash: String,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub creator: Address,
    pub creator_is_contract: bool,
    pub block_number: u64,
    pub block_timestamp: u64,
    pub gas_used: u64,
    pub bytecode_hash: String,  // keccak256 of bytecode
    pub code_len: usize,
    pub proxy_like: bool,
}

// ============================================
// SECURITY ALERTS
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub alert_type: AlertType,
    pub severity: AlertSeverity,
    pub title: String,
    pub description: String,
    pub detected_at: DateTime<Utc>,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AlertType {
    RugPull,
    LiquidityDrop,
    TokenAbandoned,
    SuspiciousActivity,
    HighRiskBehavior,
    ContractUpdated,
    OwnershipTransferred,
    MintingDetected,
    BlacklistActivity,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd)]
pub enum AlertSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

// ============================================
// SECURITY ANALYSIS
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityHints {
    pub contract_template: Option<String>,
    pub security_risk_score: u8,  // 0-100
    pub ownership_renounced: bool,
    #[serde(serialize_with = "serde_helpers::serialize_option_address", deserialize_with = "serde_helpers::deserialize_option_address")]
    pub contract_owner: Option<Address>,  // Owner address (None if renounced or no owner function)
    pub verified_contract: bool,
    pub has_pause_function: bool,
    pub has_blacklist_function: bool,
    pub has_mint_function: bool,
    pub is_proxy: bool,
    pub admin_functions: Vec<AdminFunction>,
    pub transfer_restrictions: Vec<TransferRestriction>,
    pub emergency_functions: Vec<EmergencyFunction>,
    pub phishing_analysis: PhishingAnalysis,
    pub liquidity_analysis: Option<LiquidityRiskAnalysis>,
    pub tax_analysis: Option<TaxAnalysis>,
    pub bytecode_analysis_time_ms: u64,
    pub etherscan_api_time_ms: Option<u64>,
    pub total_analysis_time_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminFunction {
    pub name: String,
    pub selector: String,
    pub access_control: String,
    pub risk_level: u8,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransferRestriction {
    MaxTransactionAmount(U256),
    MaxWalletAmount(U256),
    TradingDisabled,
    WhitelistOnly,
    CooldownPeriod(u64),
    TaxMechanism(u8),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyFunction {
    pub name: String,
    pub selector: String,
    pub severity: EmergencySeverity,
    pub description: String,
}

// ============================================
// TAX ANALYSIS
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxAnalysis {
    /// Whether the token has buy tax
    pub has_buy_tax: bool,
    /// Buy tax percentage (0.0-100.0)
    pub buy_tax_percentage: f64,
    /// Whether the token has sell tax
    pub has_sell_tax: bool,
    /// Sell tax percentage (0.0-100.0)
    pub sell_tax_percentage: f64,
    /// Whether the token is a honeypot (can't sell)
    pub is_honeypot: bool,
    /// Whether buy simulation was successful
    pub buy_simulation_success: bool,
    /// Whether sell simulation was successful
    pub sell_simulation_success: bool,
    /// Risk level: "normal", "suspicious", "risky", "scam", "scam_soft", "scam_strong", "honeypot"
    pub risk_level: String,
}

// ============================================
// RUGPULL ANALYSIS
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RugpullAnalysis {
    /// Whether the token is considered a potential rugpull
    pub is_rugpull: bool,
    /// Confidence level (0.0-1.0, where 1.0 = certain rugpull)
    pub confidence: f64,
    /// Risk level: "critical", "high", "medium", "low", "minimal"
    pub risk_level: String,
    /// Risk points (0-100)
    pub risk_points: u32,
    /// List of reasons indicating rugpull risk
    pub reasons: Vec<String>,
}

// ============================================
// LIQUIDITY RISK ANALYSIS
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiquidityRiskAnalysis {
    /// Largest LP token holder address
    #[serde(serialize_with = "serde_helpers::serialize_option_address", deserialize_with = "serde_helpers::deserialize_option_address")]
    pub largest_holder: Option<Address>,
    /// Percentage of LP tokens held by largest holder (0.0-100.0)
    pub largest_holder_percentage: f64,
    /// Whether the contract owner is the largest holder
    pub owner_is_largest_holder: bool,
    /// Percentage of LP tokens held by contract owner (0.0-100.0)
    pub owner_lp_percentage: f64,
    /// Status of the LP tokens
    pub lp_status: LiquidityStatus,
    /// Risk score from liquidity concentration (0-100)
    pub liquidity_risk_score: u8,
    /// Number of LP token holders
    pub holder_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum LiquidityStatus {
    /// LP tokens are locked in a known locker (Team.Finance, Unicrypt, Gnosis)
    Locked {
        locker_address: String,
        unlock_timestamp: Option<u64>,  // Unix timestamp when lock expires
    },
    /// LP tokens are burned (sent to zero address permanently)
    Burned,
    /// LP tokens are unlocked (can be removed at any time)
    Unlocked,
    /// Status unknown (could not be determined)
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EmergencySeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishingAnalysis {
    pub is_suspicious: bool,
    pub threat_level: String,
    pub threat_types: Vec<String>,
    pub risk_score: u8,
    pub description: String,
    pub recommendations: Vec<String>,
}

// ============================================
// DEX & LIQUIDITY
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexHints {
    pub is_tradable: bool,
    pub has_liquidity: bool,
    pub has_v3_liquidity: bool,
    pub total_liquidity_usd: f64,
    pub token_price_usd: Option<f64>,  // Price of the new token in USD
    pub buy_url: String,  // URL to buy on DexScreener
    pub num_trading_pairs: u32,
    #[serde(serialize_with = "serde_helpers::serialize_option_address", deserialize_with = "serde_helpers::deserialize_option_address")]
    pub main_trading_pair: Option<Address>,
    pub trading_pairs: Vec<TradingPair>,
    pub recommended_dex: Option<String>,
    pub volume_24h_usd: Option<f64>,
    #[serde(serialize_with = "serde_helpers::serialize_option_address", deserialize_with = "serde_helpers::deserialize_option_address")]
    pub largest_lp_holder: Option<Address>,
    pub largest_lp_holder_percentage: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TradingPair {
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub pair_address: Address,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub token0: Address,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub token1: Address,
    // Store as String to avoid BSON u128 error
    pub reserves0: String,
    pub reserves1: String,
    pub router_name: String,
    pub factory_name: String,
    pub lp_token_holder_count: Option<u32>,
    pub last_processed_block: Option<u64>,
}

// ============================================
// PAIR CREATED EVENT
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairCreatedEvent {
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub factory_address: Address,
    pub factory_name: String,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub pair_address: Address,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub token0: Address,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub token1: Address,
    pub tx_hash: String,
    pub block_number: u64,
    pub detected_via: DetectionMethod,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DetectionMethod {
    SameTx,       // Liquidity found in same TX
    PairEvent,    // Liquidity found via pair events
    TimeoutPoll,  // Liquidity found after 60s window
    Pending,      // No liquidity found yet
}

// ============================================
// DISCOVERY METADATA
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryMetadata {
    pub method: String,
    pub seen_first_at_ms: u64,  // Changed from u128 to u64 for BSON compatibility
    pub detection_latency_ms: u64,
}

// ============================================
// RISK CLASSIFICATION
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RiskClassification {
    Safe,       // 0-30
    Low,        // 31-50
    Medium,     // 51-70
    High,       // 71-90
    Critical,   // 91-100
}

impl RiskClassification {
    pub fn from_score(score: u8) -> Self {
        match score {
            0..=30 => Self::Safe,
            31..=50 => Self::Low,
            51..=70 => Self::Medium,
            71..=90 => Self::High,
            _ => Self::Critical,
        }
    }
}

// ============================================
// BYTECODE TEMPLATE
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BytecodeTemplate {
    pub bytecode_hash: String,
    pub template_name: String,
    pub security_risk_score: u8,
    pub risk_level: RiskClassification,
    
    // Flags
    pub has_mint_function: bool,
    pub has_pause_function: bool,
    pub has_blacklist_function: bool,
    pub ownership_renounced: bool,
    pub is_proxy: bool,
    pub is_honeypot: bool,
    
    // Function signatures detected
    pub admin_functions: Vec<AdminFunction>,
    pub dangerous_functions: Vec<String>,
    
    // Usage statistics
    pub times_seen: u64,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    
    // Examples
    pub example_tokens: Vec<String>,
    pub notes: Option<String>,
}

// ============================================
// TOKEN CREATOR
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenCreator {
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub address: Address,
    
    // Timestamps
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    
    // Statistics
    pub total_tokens_created: usize,
    pub tokens_with_liquidity: usize,
    pub tokens_flagged_as_scam: usize,
    pub total_initial_liquidity_usd: f64,
    
    // Token history
    pub tokens: Vec<CreatorTokenEntry>,
    
    // Reputation
    pub reputation_score: f64,
    pub risk_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatorTokenEntry {
    pub chain_id: u64,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub token_address: Address,
    pub token_name: String,
    pub token_symbol: String,
    pub created_at: DateTime<Utc>,
    pub block_number: u64,
    pub has_liquidity: bool,
    pub initial_liquidity_usd: f64,
    pub is_scam: bool,
    pub is_abandoned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ReputationLevel {
    Trusted,
    Neutral,
    Suspicious,
    Blacklisted,
}

// ============================================
// CONFIGURATION TYPES
// ============================================

#[derive(Debug, Clone, Deserialize)]
pub struct ChainConfig {
    pub chain_id: u64,
    pub name: String,
    pub rpc_wss: String,
    pub rpc_http: String,
    pub base_tokens: Vec<BaseToken>,
    pub factories: Vec<FactoryConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseToken {
    pub name: String,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub address: Address,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactoryConfig {
    pub name: String,
    #[serde(serialize_with = "serde_helpers::serialize_address", deserialize_with = "serde_helpers::deserialize_address")]
    pub address: Address,
    #[serde(rename = "type")]
    pub factory_type: String,  // "v2" or "v3"
    pub event: String,          // "PairCreated" or "PoolCreated"
    #[serde(default)]
    pub note: Option<String>,
}

// ============================================
// DAILY METRICS
// ============================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyMetrics {
    pub date: DateTime<Utc>,
    pub chain_id: u64,
    
    // Token statistics
    pub tokens_detected: u64,
    pub tokens_with_liquidity: u64,
    pub tokens_tradable: u64,
    
    // Security distribution
    pub safe_tokens: u64,
    pub low_risk_tokens: u64,
    pub medium_risk_tokens: u64,
    pub high_risk_tokens: u64,
    pub critical_tokens: u64,
    
    // Template popularity
    pub top_templates: Vec<TemplateCount>,
    
    // Factory statistics
    pub pairs_by_factory: std::collections::HashMap<String, u64>,
    
    // Liquidity stats
    pub total_liquidity_detected_usd: f64,
    pub avg_liquidity_usd: f64,
    pub median_liquidity_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateCount {
    pub name: String,
    pub count: u64,
}

