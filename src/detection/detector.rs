// 🔍 Token Detector
// ==================
// Main detection orchestrator

use anyhow::{Context, Result};
use ethers::prelude::*;
use std::sync::Arc;
use std::str::FromStr;
use tracing::{info, debug, warn};
use rand;

use crate::types::{Token, PairCreatedEvent, DexHints, TradingPair, DetectionMethod, DiscoveryMetadata, CreationMetadata, RiskClassification};
use super::LiquidityCalculator;

abigen!(
    ERC20,
    r#"[
        function name() external view returns (string)
        function symbol() external view returns (string)
        function decimals() external view returns (uint8)
        function totalSupply() external view returns (uint256)
    ]"#
);

/// Main token detection orchestrator.
///
/// Detects new tokens from PairCreated events, fetches token metadata,
/// identifies which token is new (vs base token), and calculates initial liquidity.
///
/// # Example
///
/// ```no_run
/// use dex_listener::detection::TokenDetector;
/// use ethers::providers::Provider;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let provider = Provider::try_from("https://...")?;
/// let base_tokens = vec![/* ... */];
/// let detector = TokenDetector::new(provider, 1, base_tokens);
/// # Ok(())
/// # }
/// ```
pub struct TokenDetector {
    provider: Arc<Provider<Http>>,
    chain_id: u64,
    etherscan_client: Option<Arc<crate::security::EtherscanClient>>,
    moralis_client: Option<crate::utils::MoralisClient>,
    base_tokens: Vec<Address>,
    factory_addresses: Vec<Address>,
}

impl TokenDetector {
    pub fn new(provider: Provider<Http>, chain_id: u64, base_tokens: Vec<Address>) -> Self {
        Self {
            provider: Arc::new(provider),
            chain_id,
            etherscan_client: None,
            moralis_client: Some(crate::utils::MoralisClient::new()),
            base_tokens,
            factory_addresses: vec![],
        }
    }
    
    pub fn with_etherscan(mut self, etherscan: Arc<crate::security::EtherscanClient>) -> Self {
        self.etherscan_client = Some(etherscan);
        self
    }
    
    pub fn with_factories(mut self, factory_addresses: Vec<Address>) -> Self {
        self.factory_addresses = factory_addresses;
        self
    }
    
    /// Get known router addresses for the current chain
    fn get_router_addresses(&self) -> Vec<Address> {
        match self.chain_id {
            // Ethereum
            1 => vec![
                "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D".parse().unwrap(), // Uniswap V2 Router
                "0xE592427A0AEce92De3Edee1F18E0157C05861564".parse().unwrap(), // Uniswap V3 Router
                "0xd9e1cE17f2641f24aE83637ab66a2cca9C378B9F".parse().unwrap(), // Sushiswap Router
            ],
            // BSC
            56 => vec![
                "0x10ED43C718714eb63d5aA57B78B54704E256024E".parse().unwrap(), // PancakeSwap V2 Router
                "0x13f4EA83D0bd40E75C8222255bc855a974568Dd4".parse().unwrap(), // PancakeSwap V3 Router
            ],
            // Polygon
            137 => vec![
                "0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff".parse().unwrap(), // QuickSwap Router
                "0xE592427A0AEce92De3Edee1F18E0157C05861564".parse().unwrap(), // Uniswap V3 Router
            ],
            // Base
            8453 => vec![
                "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24".parse().unwrap(), // Uniswap V2 Router
                "0x2626664c2603336E57B271c5C0b26F421741e481".parse().unwrap(), // Uniswap V3 Router
            ],
            // Arbitrum
            42161 => vec![
                "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24".parse().unwrap(), // Uniswap V2 Router
                "0xE592427A0AEce92De3Edee1F18E0157C05861564".parse().unwrap(), // Uniswap V3 Router
            ],
            _ => vec![], // Unknown chain
        }
    }
    
    /// Check if an address is an invalid creator (zero, factory, base token, or router)
    fn is_invalid_creator(&self, address: Address) -> bool {
        // Zero address
        if address == Address::zero() {
            return true;
        }
        
        // Base tokens
        if self.base_tokens.iter().any(|&base| base == address) {
            return true;
        }
        
        // Factory addresses
        if self.factory_addresses.iter().any(|&factory| factory == address) {
            return true;
        }
        
        // Router addresses
        let routers = self.get_router_addresses();
        if routers.iter().any(|&router| router == address) {
            return true;
        }
        
        false
    }
    
    /// Map chain_id to DexScreener chain name
    fn get_dexscreener_chain(&self) -> &'static str {
        match self.chain_id {
            1 => "ethereum",
            56 => "bsc",
            137 => "polygon",
            10 => "optimism",
            8453 => "base",
            42161 => "arbitrum",
            _ => "ethereum", // fallback
        }
    }
    
    /// Detect and analyze token from PairCreated event
    pub async fn detect_from_pair_event(
        &self,
        pair_event: &PairCreatedEvent,
        liquidity_calc: &mut LiquidityCalculator,
        last_processed_block: Option<u64>,
    ) -> Result<Token> {
        info!("🔍 Detecting token from pair {:#x}", pair_event.pair_address);
        
        // Determine which token is the "new" one (not a base token)
        let token_address = self.identify_new_token(pair_event)?;
        
        debug!("✨ New token identified: {:#x}", token_address);
        
        // Fetch basic token info
        let token_contract = ERC20::new(token_address, self.provider.clone());
        
        let (name, symbol, decimals, total_supply_u256) = tokio::try_join!(
            token_contract.name(),
            token_contract.symbol(),
            token_contract.decimals(),
            token_contract.total_supply()
        )?;
        
        // Convert U256 to String to avoid BSON u128 serialization error
        let total_supply = total_supply_u256.to_string();
        
        info!("📋 Token: {} ({}) - {} decimals", name, symbol, decimals);
        
        // Calculate liquidity with holder count
        // Use historical reconstruction + incremental pattern
        let liquidity = liquidity_calc
            .calculate_pair_liquidity_with_holders(
                pair_event.pair_address,
                &pair_event.factory_name,
                pair_event.block_number,
                last_processed_block, // Use provided last_processed_block (None for first time)
            )
            .await?;
        
        // Get creator of the new token
        // Try multiple methods: Etherscan, Transfer events, and transaction sender as fallback
        let creator_opt = self.get_token_creator(token_address, Some(pair_event.block_number), Some(&pair_event.tx_hash)).await?;
        // If creator is None, we'll use Address::zero() but log a warning
        // MongoDB will serialize Address::zero() as "0x0000000000000000000000000000000000000000"
        // We can filter these later or handle them as "unknown creator"
        let creator = creator_opt.unwrap_or_else(|| {
            warn!("⚠️ Token {:#x} has unknown creator (will be stored as zero address)", token_address);
            Address::zero()
        });
        
        // Determine the token price (identify if new token is token0 or token1)
        let token_price_usd = if token_address == liquidity.token0 {
            liquidity.token0_price_usd
        } else if token_address == liquidity.token1 {
            liquidity.token1_price_usd
        } else {
            None
        };
        
        // Generate DexScreener buy URL
        let chain_name = self.get_dexscreener_chain();
        let buy_url = format!("https://dexscreener.com/{}/{:#x}", chain_name, token_address);
        
        // Build DexHints
        let dex_hints = DexHints {
            is_tradable: liquidity.total_liquidity_usd > 0.0,
            has_liquidity: liquidity.total_liquidity_usd > 0.0,
            has_v3_liquidity: false,
            total_liquidity_usd: liquidity.total_liquidity_usd,
            token_price_usd,
            buy_url,
            num_trading_pairs: 1,
            main_trading_pair: Some(pair_event.pair_address),
            trading_pairs: vec![TradingPair {
                pair_address: pair_event.pair_address,
                token0: liquidity.token0,
                token1: liquidity.token1,
                reserves0: liquidity.reserve0_raw.to_string(),
                reserves1: liquidity.reserve1_raw.to_string(),
                router_name: pair_event.factory_name.clone(),
                factory_name: pair_event.factory_name.clone(),
                lp_token_holder_count: liquidity.lp_token_holder_count,
                last_processed_block: liquidity.last_processed_block,
            }],
            largest_lp_holder: liquidity.largest_lp_holder,
            largest_lp_holder_percentage: liquidity.largest_lp_holder_percentage,
            recommended_dex: Some(pair_event.factory_name.clone()),
            volume_24h_usd: None,
        };
        
        // Get bytecode for hash
        let bytecode = self.provider.get_code(token_address, None).await?;
        let bytecode_hash = format!("0x{}", hex::encode(
            ethers::utils::keccak256(&bytecode)
        ));
        
        // Get block timestamp
        let block_timestamp = match self.provider.get_block(pair_event.block_number).await {
            Ok(Some(block)) => block.timestamp.as_u64(),
            Ok(None) => {
                warn!("Block {} not found, using current timestamp", pair_event.block_number);
                chrono::Utc::now().timestamp() as u64
            }
            Err(e) => {
                warn!("Failed to get block timestamp: {}, using current timestamp", e);
                chrono::Utc::now().timestamp() as u64
            }
        };
        
        // Get gas used from transaction receipt
        let tx_hash: H256 = pair_event.tx_hash.parse()
            .unwrap_or_else(|_| H256::zero());
        let gas_used = match self.provider.get_transaction_receipt(tx_hash).await {
            Ok(Some(receipt)) => receipt.gas_used.map(|g| g.as_u64()).unwrap_or(0),
            Ok(None) => {
                warn!("Transaction receipt not found for {}", pair_event.tx_hash);
                0
            }
            Err(e) => {
                warn!("Failed to get transaction receipt: {}", e);
                0
            }
        };
        
        // Check if creator is a contract (only if creator is valid)
        let creator_is_contract = if creator != Address::zero() {
            match self.provider.get_code(creator, None).await {
                Ok(code) => code.len() > 0,
                Err(e) => {
                    warn!("Failed to check if creator is contract: {}", e);
                    false
                }
            }
        } else {
            false // Unknown creator, assume not a contract
        };
        
        // Build token
        // Generate unique mint identifier with high entropy
        let timestamp_ms = chrono::Utc::now().timestamp_millis();
        let random_suffix = format!("{:x}", rand::random::<u64>());
        let mint = format!("{}_{}_{}_{}", 
            self.chain_id, 
            token_address.to_string().to_lowercase(),
            timestamp_ms,
            random_suffix
        );
        
        let token = Token {
            chain_id: self.chain_id,
            contract_address: token_address,
            token_name: name,
            token_symbol: symbol,
            decimals,
            total_supply,
            mint,
            
            creation: CreationMetadata {
                tx_hash: pair_event.tx_hash.clone(),
                creator,
                creator_is_contract,
                block_number: pair_event.block_number,
                block_timestamp,
                gas_used,
                bytecode_hash,
                code_len: bytecode.len(),
                proxy_like: false, // Will be determined by security analysis
            },
            
            security_hints: crate::types::SecurityHints {
                contract_template: None,
                security_risk_score: 0,
                ownership_renounced: false,
                contract_owner: None,
                verified_contract: false,
                has_pause_function: false,
                has_blacklist_function: false,
                has_mint_function: false,
                is_proxy: false,
                admin_functions: vec![],
                transfer_restrictions: vec![],
                emergency_functions: vec![],
                phishing_analysis: crate::types::PhishingAnalysis {
                    is_suspicious: false,
                    threat_level: "Unknown".to_string(),
                    threat_types: vec![],
                    risk_score: 0,
                    description: "Pending analysis".to_string(),
                    recommendations: vec![],
                },
                liquidity_analysis: None,
                tax_analysis: None,
                bytecode_analysis_time_ms: 0,
                etherscan_api_time_ms: None,
                total_analysis_time_ms: 0,
            },
            
            dex_hints,
            
            pair_created_event: Some(pair_event.clone()),
            
            discovery: DiscoveryMetadata {
                method: "PairCreated".to_string(),
                seen_first_at_ms: chrono::Utc::now().timestamp_millis() as u64,
                detection_latency_ms: 0,
            },
            
            tags: vec!["ERC20".to_string()],
            risk_classification: RiskClassification::Medium, // Will be updated by security analysis
            
            security_alerts: vec![], // Initialize empty alerts array
            
            rugpull_analysis: None, // Will be filled after security and liquidity analysis
            
            detection_timestamp: chrono::Utc::now(),
            last_updated_at: chrono::Utc::now(),
        };
        
        Ok(token)
    }
    
    /// Identify which token is the "new" one (not a base token)
    fn identify_new_token(&self, pair_event: &PairCreatedEvent) -> Result<Address> {
        // Check if token0 is a base token
        let token0_is_base = self.base_tokens.iter().any(|base| {
            format!("{:#x}", base).to_lowercase() == format!("{:#x}", pair_event.token0).to_lowercase()
        });
        
        // Check if token1 is a base token
        let token1_is_base = self.base_tokens.iter().any(|base| {
            format!("{:#x}", base).to_lowercase() == format!("{:#x}", pair_event.token1).to_lowercase()
        });
        
        // Logic: If token0 is base, return token1; if token1 is base, return token0
        // If neither is base, return token0; if both are base (rare), return token1
        if token0_is_base && !token1_is_base {
            debug!("✅ Token0 is base, returning token1: {:#x}", pair_event.token1);
            Ok(pair_event.token1)
        } else if token1_is_base && !token0_is_base {
            debug!("✅ Token1 is base, returning token0: {:#x}", pair_event.token0);
            Ok(pair_event.token0)
        } else if !token0_is_base && !token1_is_base {
            debug!("⚠️  Neither token is base, defaulting to token0: {:#x}", pair_event.token0);
            Ok(pair_event.token0)
        } else {
            // Both are base tokens (rare edge case)
            debug!("⚠️  Both tokens are base, defaulting to token1: {:#x}", pair_event.token1);
            Ok(pair_event.token1)
        }
    }
    
    /// Try to get creator from Etherscan API
    async fn try_etherscan_creator(&self, token_address: Address) -> Result<Option<Address>> {
        if let Some(ref etherscan) = self.etherscan_client {
            match etherscan.get_contract_creation(token_address).await {
                Ok(Some(creation)) => {
                    let creator = creation.contract_creator.parse()
                        .context("Failed to parse creator address")?;
                    debug!("✅ Found token creator via Etherscan: {:#x}", creator);
                    return Ok(Some(creator));
                }
                Ok(None) => {
                    debug!("⚠️ Etherscan returned no creator info for {:#x}", token_address);
                }
                Err(e) => {
                    debug!("⚠️ Etherscan API failed: {}", e);
                }
            }
        }
        Ok(None)
    }
    
    /// Try to find creator via Transfer events (fallback method)
    /// Searches for Transfer(address(0), ...) events which indicate token minting
    /// 
    /// Parameters:
    /// - token_address: The token contract address
    /// - creation_block: Optional block number where token was created (if known)
    async fn try_transfer_events_creator(
        &self,
        token_address: Address,
        creation_block: Option<u64>,
    ) -> Result<Option<Address>> {
        // Fallback: Try to find Transfer(address(0), ...) event in contract creation
        // This indicates a mint, and the 'to' address is usually the creator
        let transfer_topic = H256::from_str("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")
            .unwrap();
        
        // Determine search window
        let (from_block, to_block) = if let Some(creation) = creation_block {
            // If we know when token was created, search from creation to creation + window
            const SEARCH_WINDOW: u64 = 1000; // Search up to 1000 blocks after creation
            let current_block = match self.provider.get_block_number().await {
                Ok(n) => n.as_u64(),
                Err(e) => {
                    warn!("Failed to get current block number: {}", e);
                    return Ok(None);
                }
            };
            let to_block = std::cmp::min(creation + SEARCH_WINDOW, current_block);
            (creation, to_block)
        } else {
            // If creation block unknown, search recent blocks only
            let current_block = match self.provider.get_block_number().await {
                Ok(n) => n.as_u64(),
                Err(e) => {
                    warn!("Failed to get current block number: {}", e);
                    return Ok(None);
                }
            };
            const SEARCH_WINDOW: u64 = 1000;
            let from_block = current_block.saturating_sub(SEARCH_WINDOW);
            (from_block, current_block)
        };
        
        debug!("🔍 Searching Transfer events in blocks {} to {} (token creation: {:?})", 
            from_block, to_block, creation_block);
        
        // Split into chunks of 10 blocks (Alchemy limit)
        const CHUNK_SIZE: u64 = 10;
        let mut search_from = from_block;
        
        while search_from <= to_block {
            let search_to = std::cmp::min(search_from + CHUNK_SIZE, to_block);
            
            let filter = Filter::new()
                .address(token_address)
                .topic0(transfer_topic)
                .from_block(search_from)
                .to_block(search_to);
            
            match self.provider.get_logs(&filter).await {
                Ok(logs) => {
                    // Find the first Transfer from address(0) - this is the mint/creation
                    for log in logs {
                        if log.topics.len() >= 3 {
                            let from = Address::from(log.topics[1]);
                            if from == Address::zero() {
                                // The 'to' address in the first mint is usually the creator
                                let to = Address::from(log.topics[2]);
                                debug!("✅ Found token creator via Transfer event: {:#x}", to);
                                return Ok(Some(to));
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!("Failed to query Transfer events in chunk {} to {}: {}", 
                        search_from, search_to, e);
                    // Continue with next chunk
                }
            }
            
            search_from = search_to + 1;
        }
        
        Ok(None)
    }
    
    /// Try to validate if token is base token using Moralis API
    /// Returns true if token is confirmed as base token
    async fn try_moralis_validate_base_token(&self, token_address: Address) -> Result<bool> {
        if let Some(ref moralis) = self.moralis_client {
            match moralis.is_base_token(&format!("{:#x}", token_address), self.chain_id).await {
                Ok(is_base) => {
                    if is_base {
                        debug!("⚠️ Moralis confirmed {:#x} is a base token", token_address);
                    }
                    return Ok(is_base);
                }
                Err(e) => {
                    debug!("⚠️ Moralis API error: {}", e);
                }
            }
        }
        Ok(false)
    }
    
    /// Try to get creator from transaction sender (fallback method)
    /// This is useful when token is created in the same TX as the pair
    async fn try_tx_sender_creator(&self, tx_hash: &str) -> Result<Option<Address>> {
        let tx_hash_h256: H256 = match tx_hash.parse() {
            Ok(h) => h,
            Err(_) => return Ok(None),
        };
        
        match self.provider.get_transaction(tx_hash_h256).await {
            Ok(Some(tx)) => {
                let sender = tx.from;
                // Validate: sender should not be zero, factory, or router
                if !self.is_invalid_creator(sender) {
                    debug!("✅ Found token creator via transaction sender: {:#x}", sender);
                    return Ok(Some(sender));
                } else {
                    debug!("⚠️ Transaction sender {:#x} is invalid (factory/router/base)", sender);
                }
            }
            Ok(None) => {
                debug!("⚠️ Transaction {} not found", tx_hash);
            }
            Err(e) => {
                debug!("⚠️ Failed to get transaction {}: {}", tx_hash, e);
            }
        }
        Ok(None)
    }
    
    /// Get token creator from transaction with validation and retry logic
    /// Returns None if creator cannot be determined or is invalid
    /// 
    /// Parameters:
    /// - token_address: The token contract address
    /// - creation_block: Optional block number where token was created (for Transfer event search)
    /// - tx_hash: Optional transaction hash (for getting transaction sender as fallback)
    async fn get_token_creator(
        &self,
        token_address: Address,
        creation_block: Option<u64>,
        tx_hash: Option<&str>,
    ) -> Result<Option<Address>> {
        // Step 1: Try Etherscan first (most accurate)
        if let Some(creator) = self.try_etherscan_creator(token_address).await? {
            // Validate creator
            if !self.is_invalid_creator(creator) {
                return Ok(Some(creator));
            } else {
                warn!("⚠️ Etherscan returned invalid creator {:#x} for token {:#x} (zero/factory/base/router), will retry", 
                    creator, token_address);
            }
        }
        
        // Step 2: If Etherscan failed or returned invalid, try Transfer events
        // Use creation_block if available to search from token creation
        if let Some(creator) = self.try_transfer_events_creator(token_address, creation_block).await? {
            // Validate creator
            if !self.is_invalid_creator(creator) {
                return Ok(Some(creator));
            } else {
                warn!("⚠️ Transfer events returned invalid creator {:#x} for token {:#x} (zero/factory/base/router), trying Moralis validation", 
                    creator, token_address);
                
                // Step 3: Use Moralis to validate if token is base token
                if let Ok(true) = self.try_moralis_validate_base_token(token_address).await {
                    // Moralis confirmed it's a base token, skip
                    warn!("⚠️ Moralis confirmed token is base token, skipping invalid creator");
                }
                
                // Step 4: If Transfer events returned invalid, force Etherscan retry
                if let Some(etherscan_creator) = self.try_etherscan_creator(token_address).await? {
                    if !self.is_invalid_creator(etherscan_creator) {
                        info!("✅ Etherscan retry succeeded: {:#x}", etherscan_creator);
                        return Ok(Some(etherscan_creator));
                    } else {
                        warn!("⚠️ Etherscan retry also returned invalid creator {:#x}", etherscan_creator);
                    }
                } else {
                    warn!("⚠️ Etherscan retry failed or not available");
                }
            }
        }
        
        // Step 5: Try transaction sender as last resort (if tx_hash provided)
        if let Some(tx_hash) = tx_hash {
            if let Some(creator) = self.try_tx_sender_creator(tx_hash).await? {
                if !self.is_invalid_creator(creator) {
                    info!("✅ Found token creator via transaction sender: {:#x}", creator);
                    return Ok(Some(creator));
                }
            }
        }
        
        // Step 6: If all methods failed, return None
        warn!("❌ Could not determine valid token creator for {:#x} (returning None)", token_address);
        Ok(None)
    }
    
    /// Check if token already exists in our database
    pub async fn token_exists(&self, address: Address, storage: &crate::storage::MongoStorage) -> Result<bool> {
        storage.token_exists(self.chain_id, &format!("{:#x}", address)).await
    }
    
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_identify_new_token() {
        let detector = TokenDetector::new(
            Provider::<Http>::try_from("https://eth.llamarpc.com").unwrap(),
            1
        );
        
        let mut event = PairCreatedEvent {
            factory_address: Address::zero(),
            factory_name: "test".to_string(),
            pair_address: Address::zero(),
            token0: "0x0000000000000000000000000000000000000001".parse().unwrap(),
            token1: "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2".parse().unwrap(), // WETH
            tx_hash: "0x0".to_string(),
            block_number: 0,
            detected_via: DetectionMethod::SameTx,
        };
        
        let new_token = detector.identify_new_token(&event).unwrap();
        assert_eq!(new_token, event.token0); // Should identify token0 as new
        
        // Swap tokens
        std::mem::swap(&mut event.token0, &mut event.token1);
        let new_token2 = detector.identify_new_token(&event).unwrap();
        assert_eq!(new_token2, event.token1); // Should identify token1 as new
    }
}
