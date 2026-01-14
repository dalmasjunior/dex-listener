// 🌐 Moralis API Client
// =====================
// Fetches token prices and metadata from Moralis API

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{debug, warn};

const MORALIS_API_BASE: &str = "https://deep-index.moralis.io/api/v2.2";
const MORALIS_API_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJub25jZSI6IjlmMDIxMjQ0LTFlNGQtNDM5Ny05NDBmLTJlZTJiNjM3ODA0ZCIsIm9yZ0lkIjoiNDg0MjY5IiwidXNlcklkIjoiNDk4MjIzIiwidHlwZUlkIjoiY2IyYWUyYWItMjc4MC00YjIzLThlNjgtMTQ3YjlmMWYyMzU4IiwidHlwZSI6IlBST0pFQ1QiLCJpYXQiOjE3NjQ3MDczOTksImV4cCI6NDkyMDQ2NzM5OX0.-lPn5vlvjdNJTgXWw83_2MhEvwsCWwN_8w8SfbIoCmA";

#[derive(Deserialize, Debug)]
struct MoralisPriceResponse {
    #[serde(rename = "usdPrice")]
    usd_price: String,
    #[serde(rename = "exchangeAddress")]
    exchange_address: Option<String>,
    #[serde(rename = "exchangeName")]
    exchange_name: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct MoralisTokenMetadata {
    pub name: Option<String>,
    pub symbol: Option<String>,
    pub decimals: Option<String>,
    #[serde(rename = "contractType")]
    pub contract_type: Option<String>,
}

pub struct MoralisClient {
    client: reqwest::Client,
    price_cache: Arc<RwLock<HashMap<String, (f64, std::time::Instant)>>>,
    cache_ttl: Duration,
}

impl MoralisClient {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
            price_cache: Arc::new(RwLock::new(HashMap::new())),
            cache_ttl: Duration::from_secs(5 * 60), // 5 minutes
        }
    }
    
    /// Get token price in USD from Moralis API
    /// Uses cache to avoid hitting API on every request
    pub async fn get_token_price(
        &self,
        token_address: &str,
        chain_id: u64,
    ) -> Result<Option<f64>> {
        let cache_key = format!("{}:{}", chain_id, token_address.to_lowercase());
        
        // Check cache first
        {
            let cache = self.price_cache.read().await;
            if let Some((price, cached_at)) = cache.get(&cache_key) {
                if cached_at.elapsed() < self.cache_ttl {
                    debug!("💾 Cache hit for token price: {} = ${}", token_address, price);
                    return Ok(Some(*price));
                }
            }
        }
        
        // Cache miss or expired - fetch from API
        let chain_name = Self::chain_id_to_name(chain_id)?;
        let url = format!(
            "{}/erc20/{}/price?chain={}",
            MORALIS_API_BASE,
            token_address,
            chain_name
        );
        
        debug!("🌐 Fetching price from Moralis: {}", url);
        
        let response = self
            .client
            .get(&url)
            .header("accept", "application/json")
            .header("X-API-Key", MORALIS_API_KEY)
            .send()
            .await
            .context("Failed to send request to Moralis API")?;
        
        if !response.status().is_success() {
            warn!("⚠️ Moralis API returned error: {} for token {}", response.status(), token_address);
            return Ok(None);
        }
        
        let price_data: MoralisPriceResponse = response
            .json()
            .await
            .context("Failed to parse Moralis price response")?;
        
        let price = price_data
            .usd_price
            .parse::<f64>()
            .context("Failed to parse USD price")?;
        
        // Update cache (price_cache is not async, use regular HashMap)
        {
            let mut cache = self.price_cache.write().await;
            cache.insert(cache_key, (price, std::time::Instant::now()));
        }
        
        debug!("✅ Fetched price from Moralis: {} = ${}", token_address, price);
        Ok(Some(price))
    }
    
    /// Get token metadata (name, symbol, decimals) from Moralis
    /// Returns true if token appears to be a base token (WETH, WBNB, etc)
    pub async fn is_base_token(
        &self,
        token_address: &str,
        chain_id: u64,
    ) -> Result<bool> {
        let chain_name = Self::chain_id_to_name(chain_id)?;
        let url = format!(
            "{}/erc20/metadata?chain={}&addresses={}",
            MORALIS_API_BASE,
            chain_name,
            token_address
        );
        
        debug!("🌐 Fetching metadata from Moralis: {}", url);
        
        let response = self
            .client
            .get(&url)
            .header("accept", "application/json")
            .header("X-API-Key", MORALIS_API_KEY)
            .send()
            .await
            .context("Failed to send request to Moralis API")?;
        
        if !response.status().is_success() {
            warn!("⚠️ Moralis API returned error: {} for token metadata {}", response.status(), token_address);
            return Ok(false);
        }
        
        let metadata: Vec<MoralisTokenMetadata> = response
            .json()
            .await
            .context("Failed to parse Moralis metadata response")?;
        
        if let Some(meta) = metadata.into_iter().next() {
            if let Some(ref symbol) = meta.symbol {
                let symbol_upper = symbol.to_uppercase();
                let is_base = matches!(
                    symbol_upper.as_str(),
                    "WETH" | "ETH" | "WBNB" | "BNB" | "WMATIC" | "MATIC" | "USDT" | "USDC" | "DAI" | "BUSD"
                );
                if is_base {
                    debug!("✅ Moralis confirmed {} is a base token", symbol);
                }
                return Ok(is_base);
            }
        }
        
        Ok(false)
    }
    
    /// Convert chain ID to Moralis chain name
    fn chain_id_to_name(chain_id: u64) -> Result<&'static str> {
        match chain_id {
            1 => Ok("eth"),
            56 => Ok("bsc"),
            137 => Ok("polygon"),
            10 => Ok("optimism"),
            8453 => Ok("base"),
            42161 => Ok("arbitrum"),
            _ => Err(anyhow::anyhow!("Unsupported chain ID: {}", chain_id)),
        }
    }
    
    /// Clear expired cache entries (should be called periodically)
    pub async fn cleanup_cache(&self) {
        let mut cache = self.price_cache.write().await;
        let now = std::time::Instant::now();
        cache.retain(|_, (_, cached_at)| cached_at.elapsed() < self.cache_ttl);
        debug!("🧹 Cleaned up price cache, {} entries remaining", cache.len());
    }
}

impl Default for MoralisClient {
    fn default() -> Self {
        Self::new()
    }
}

