//! # Configuration Module
//!
//! Load and parse configuration from YAML files and environment variables.
//!
//! This module handles:
//! - Loading DEX factory configurations from YAML
//! - Expanding environment variables in configuration
//! - Parsing chain-specific settings

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;

use crate::types::{ChainConfig, BaseToken, FactoryConfig};

/// Expand environment variables in format ${VAR_NAME} in a string
fn expand_env_vars(input: &str) -> String {
    use regex::Regex;
    
    let re = Regex::new(r"\$\{([A-Z_]+)\}").unwrap();
    
    re.replace_all(input, |caps: &regex::Captures| {
        let var_name = &caps[1];
        match std::env::var(var_name) {
            Ok(value) => value,
            Err(_) => {
                // Keep the original placeholder if env var not found
                // This is OK - we only need vars for the chain we're running
                format!("${{{}}}", var_name)
            }
        }
    }).to_string()
}

/// Main configuration structure loaded from YAML file.
///
/// Contains chain configurations, Etherscan API endpoints, and optional
/// price oracle configurations.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub chains: HashMap<String, ChainConfig>,
    pub etherscan_apis: HashMap<String, String>,
    #[serde(default)]
    pub price_oracles: Option<PriceOracleConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PriceOracleConfig {
    pub chainlink: HashMap<String, HashMap<String, String>>,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    // Chain config
    pub chain: String,
    pub chain_config: ChainConfig,
    
    // Database
    pub mongodb_uri: String,
    pub mongodb_database: String,
    
    // Redis
    pub redis_uri: String,
    pub redis_channel_new_token: String,
    
    // Application settings
    pub mode: String,
    pub log_level: String,
    pub observation_window_secs: u64,
    pub max_concurrent_pairs: usize,
    
    // Performance
    pub rpc_rate_limit: u32,
    pub base_token_price_ttl: u64,
    
    // Etherscan
    pub etherscan_api_key: String,
}

impl Config {
    /// Load configuration from YAML file
    pub fn from_file(path: &str) -> Result<Self> {
        let yaml_str = fs::read_to_string(path)
            .context("Failed to read config file")?;
        
        // Expand environment variables in YAML
        let expanded_yaml = expand_env_vars(&yaml_str);
        
        let config: Config = serde_yaml::from_str(&expanded_yaml)
            .context("Failed to parse YAML config")?;
        
        Ok(config)
    }
    
    /// Get chain config by name
    pub fn get_chain(&self, chain_name: &str) -> Result<ChainConfig> {
        self.chains
            .get(chain_name)
            .cloned()
            .context(format!("Chain '{}' not found in config", chain_name))
    }
}

impl AppConfig {
    /// Load full app configuration from env vars + YAML
    pub fn load() -> Result<Self> {
        dotenv::dotenv().ok();
        
        // Load YAML config
        let yaml_config = Config::from_file("dex-factories.yaml")?;
        
        // Get chain from env
        let chain = std::env::var("CHAIN").unwrap_or_else(|_| "ethereum".to_string());
        let chain_config = yaml_config.get_chain(&chain)?;
        
        // MongoDB
        let mongodb_uri = std::env::var("MONGODB_URI")
            .unwrap_or_else(|_| "mongodb://localhost:27017".to_string());
        let mongodb_database = std::env::var("MONGODB_DATABASE")
            .unwrap_or_else(|_| "dex_listener".to_string());
        
        // Redis
        let redis_uri = std::env::var("REDIS_URI")
            .unwrap_or_else(|_| "redis://localhost:6379".to_string());
        let redis_channel_new_token = std::env::var("REDIS_CHANNEL_NEW_TOKEN")
            .unwrap_or_else(|_| "token:new".to_string());
        
        // Application settings
        let mode = std::env::var("MODE").unwrap_or_else(|_| "realtime".to_string());
        let log_level = std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
        let observation_window_secs = std::env::var("OBSERVATION_WINDOW_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(60);
        let max_concurrent_pairs = std::env::var("MAX_CONCURRENT_PAIRS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(20);
        
        // Performance
        let rpc_rate_limit = std::env::var("RPC_RATE_LIMIT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);
        let base_token_price_ttl = std::env::var("BASE_TOKEN_PRICE_TTL")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(300);
        
        // Etherscan API key based on chain
        let etherscan_api_key = match chain.as_str() {
            "ethereum" => std::env::var("ETHERSCAN_API_KEY"),
            "bsc" => std::env::var("BSCSCAN_API_KEY"),
            "polygon" => std::env::var("POLYGONSCAN_API_KEY"),
            "optimism" => std::env::var("OPTIMISM_ETHERSCAN_API_KEY"),
            "base" => std::env::var("BASESCAN_API_KEY"),
            "arbitrum" => std::env::var("ARBISCAN_API_KEY"),
            _ => Err(std::env::VarError::NotPresent),
        }
        .unwrap_or_else(|_| "YOUR_API_KEY".to_string());
        
        Ok(AppConfig {
            chain,
            chain_config,
            mongodb_uri,
            mongodb_database,
            redis_uri,
            redis_channel_new_token,
            mode,
            log_level,
            observation_window_secs,
            max_concurrent_pairs,
            rpc_rate_limit,
            base_token_price_ttl,
            etherscan_api_key,
        })
    }
}

