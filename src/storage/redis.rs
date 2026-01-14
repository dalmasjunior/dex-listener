// 📢 Redis Notifier
// ==================
// Publishes real-time notifications for new tradeable tokens

use anyhow::{Context, Result};
use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Client};
use tracing::{info, warn, error};

use crate::types::Token;

pub struct RedisNotifier {
    conn: ConnectionManager,
    channel: String,
}

impl RedisNotifier {
    /// Initialize Redis connection
    pub async fn new(uri: &str, channel: &str) -> Result<Self> {
        info!("🔌 Connecting to Redis at {}", uri);
        
        let client = Client::open(uri)
            .context("Failed to create Redis client")?;
        
        let conn = ConnectionManager::new(client)
            .await
            .context("Failed to create Redis connection manager")?;
        
        // Test connection
        let mut test_conn = conn.clone();
        let _: String = redis::cmd("PING")
            .query_async(&mut test_conn)
            .await
            .context("Failed to ping Redis")?;
        
        info!("✅ Redis connection established");
        info!("📢 Will publish to channel: {}", channel);
        
        Ok(Self {
            conn,
            channel: channel.to_string(),
        })
    }
    
    /// Publish new token notification
    /// Format: "chain_id:contract_address"
    /// Example: "1:0x1eba268081ce1b673b39b39ca423cb8e7cb8e6d1"
    pub async fn notify_new_token(&mut self, token: &Token) -> Result<()> {
        // Only notify if token is tradeable and has liquidity
        if !token.dex_hints.is_tradable || !token.dex_hints.has_liquidity {
            return Ok(());
        }
        
        let message = format!(
            "{}:{}",
            token.chain_id,
            token.contract_address.to_string().to_lowercase()
        );
        
        let subscribers: i32 = self.conn
            .publish(&self.channel, &message)
            .await
            .context("Failed to publish to Redis")?;
        
        if subscribers > 0 {
            info!(
                "📢 Notified {} subscribers: {} ({})",
                subscribers, token.token_symbol, message
            );
        } else {
            // No subscribers, but that's okay
            tracing::debug!("📢 Published (no subscribers): {}", message);
        }
        
        Ok(())
    }
    
    /// Publish custom event to a specific channel
    pub async fn publish(&mut self, channel: &str, message: &str) -> Result<()> {
        let subscribers: i32 = self.conn
            .publish(channel, message)
            .await
            .context("Failed to publish to Redis")?;
        
        info!("📢 Published to '{}': {} subscribers", channel, subscribers);
        
        Ok(())
    }
    
    /// Check if Redis is healthy
    pub async fn health_check(&mut self) -> Result<bool> {
        match redis::cmd("PING").query_async::<_, String>(&mut self.conn).await {
            Ok(response) => Ok(response == "PONG"),
            Err(e) => {
                error!("❌ Redis health check failed: {}", e);
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethers::types::Address;
    use chrono::Utc;
    use crate::types::*;
    
    #[tokio::test]
    #[ignore] // Requires Redis running
    async fn test_redis_connection() {
        let mut notifier = RedisNotifier::new("redis://localhost:6379", "token:new")
            .await
            .expect("Failed to connect to Redis");
        
        assert!(notifier.health_check().await.unwrap());
    }
    
    #[tokio::test]
    #[ignore] // Requires Redis running
    async fn test_publish_notification() {
        let mut notifier = RedisNotifier::new("redis://localhost:6379", "token:test")
            .await
            .expect("Failed to connect to Redis");
        
        // Create mock token
        let token = Token {
            chain_id: 1,
            contract_address: "0x1234567890123456789012345678901234567890".parse().unwrap(),
            token_name: "Test Token".to_string(),
            token_symbol: "TEST".to_string(),
            decimals: 18,
            total_supply: ethers::types::U256::from(1000000).to_string(),
            mint: "1_0x1234567890123456789012345678901234567890_1234567890".to_string(),
            creation: CreationMetadata {
                tx_hash: "0xabc".to_string(),
                creator: "0x0000000000000000000000000000000000000000".parse().unwrap(),
                creator_is_contract: false,
                block_number: 123456,
                block_timestamp: 1234567890,
                gas_used: 500000,
                bytecode_hash: "0xdef".to_string(),
                code_len: 1000,
                proxy_like: false,
            },
            security_hints: SecurityHints {
                contract_template: Some("StandardERC20".to_string()),
                security_risk_score: 30,
                ownership_renounced: true,
                contract_owner: None,
                verified_contract: false,
                has_pause_function: false,
                has_blacklist_function: false,
                has_mint_function: false,
                is_proxy: false,
                admin_functions: vec![],
                transfer_restrictions: vec![],
                emergency_functions: vec![],
                phishing_analysis: PhishingAnalysis {
                    is_suspicious: false,
                    threat_level: "Low".to_string(),
                    threat_types: vec![],
                    risk_score: 10,
                    description: "Test".to_string(),
                    recommendations: vec![],
                },
                liquidity_analysis: None,
            tax_analysis: None,
                bytecode_analysis_time_ms: 100,
                etherscan_api_time_ms: None,
                total_analysis_time_ms: 150,
            },
            dex_hints: DexHints {
                is_tradable: true,
                has_liquidity: true,
                has_v3_liquidity: false,
                total_liquidity_usd: 50000.0,
                num_trading_pairs: 1,
                main_trading_pair: None,
                trading_pairs: vec![],
                recommended_dex: Some("Uniswap V2".to_string()),
                volume_24h_usd: None,
            },
            pair_created_event: None,
            discovery: DiscoveryMetadata {
                method: "PairCreated".to_string(),
                seen_first_at_ms: 1234567890000,
                detection_latency_ms: 500,
            },
            tags: vec!["ERC20".to_string()],
            risk_classification: RiskClassification::Low,
            detection_timestamp: Utc::now(),
            last_updated_at: Utc::now(),
        };
        
        notifier.notify_new_token(&token).await.expect("Failed to publish");
    }
}
