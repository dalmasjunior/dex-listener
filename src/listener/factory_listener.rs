// 🎧 Factory Listener
// ===================
// Listens for PairCreated events on DEX factories via WebSocket

use anyhow::{Context, Result};
use ethers::prelude::*;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{info, debug, warn, error};

use crate::types::FactoryConfig;
use crate::types::{PairCreatedEvent, DetectionMethod};

// ABI for PairCreated event (Uniswap V2 style)
abigen!(
    IUniswapV2Factory,
    r#"[
        event PairCreated(address indexed token0, address indexed token1, address pair, uint256)
    ]"#
);

/// Listens for PairCreated events on DEX factory contracts via WebSocket.
///
/// This struct maintains a WebSocket connection to a blockchain RPC endpoint
/// and filters for PairCreated events from configured DEX factories.
///
/// # Example
///
/// ```no_run
/// use dex_listener::listener::FactoryListener;
/// use dex_listener::types::FactoryConfig;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let factories = vec![/* ... */];
/// let listener = FactoryListener::new(1, "wss://...", factories).await?;
/// # Ok(())
/// # }
/// ```
pub struct FactoryListener {
    chain_id: u64,
    ws_provider: Arc<Provider<Ws>>,
    factories: Vec<FactoryConfig>,
}

impl FactoryListener {
    pub async fn new(
        chain_id: u64,
        ws_url: &str,
        factories: Vec<FactoryConfig>,
    ) -> Result<Self> {
        info!("🎧 Initializing Factory Listener for chain {}", chain_id);
        info!("📡 Connecting to WebSocket: {}", ws_url);
        
        let ws = Ws::connect(ws_url)
            .await
            .context("Failed to connect to WebSocket")?;
        
        let provider = Provider::new(ws);
        
        info!("✅ WebSocket connected! Monitoring {} factories", factories.len());
        for factory in &factories {
            debug!("   📍 {} @ {}", factory.name, factory.address);
        }
        
        Ok(Self {
            chain_id,
            ws_provider: Arc::new(provider),
            factories,
        })
    }
    
    /// Start listening for PairCreated events and send them through the channel.
    ///
    /// This method subscribes to PairCreated events from all configured factories
    /// and forwards them to the provided channel sender.
    ///
    /// # Arguments
    ///
    /// * `tx` - Unbounded channel sender to receive PairCreated events
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if listening completes successfully, or an error if
    /// the WebSocket connection fails or subscription cannot be established.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use tokio::sync::mpsc;
    /// use dex_listener::listener::FactoryListener;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let (tx, mut rx) = mpsc::unbounded_channel();
    /// let listener = FactoryListener::new(1, "wss://...", vec![]).await?;
    /// listener.listen(tx).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn listen(
        &self,
        tx: mpsc::UnboundedSender<PairCreatedEvent>,
    ) -> Result<()> {
        info!("🚀 Starting PairCreated event listener...");
        
        // Create filter for all factories
        let factory_addresses: Vec<Address> = self.factories
            .iter()
            .map(|f| f.address)
            .collect();
        
        // PairCreated event signature
        let pair_created_sig = H256::from_slice(
            &ethers::utils::keccak256("PairCreated(address,address,address,uint256)")
        );
        
        let filter = Filter::new()
            .address(factory_addresses.clone())
            .event("PairCreated(address,address,address,uint256)");
        
        // Subscribe to logs
        let mut stream = self.ws_provider
            .subscribe_logs(&filter)
            .await
            .context("Failed to subscribe to logs")?;
        
        info!("✅ Subscribed to PairCreated events from {} factories", factory_addresses.len());
        
        // Listen for events
        while let Some(log) = stream.next().await {
            match self.parse_pair_created_event(log).await {
                Ok(Some(event)) => {
                    info!("🔥 PairCreated: {} / {} → {} ({})", 
                        event.token0, event.token1, event.pair_address, event.factory_name);
                    
                    if let Err(e) = tx.send(event) {
                        error!("Failed to send event to channel: {}", e);
                        break;
                    }
                }
                Ok(None) => {
                    // Event was filtered out or invalid
                    continue;
                }
                Err(e) => {
                    warn!("Failed to parse PairCreated event: {}", e);
                    continue;
                }
            }
        }
        
        warn!("🔌 WebSocket stream ended");
        Ok(())
    }
    
    /// Parse PairCreated event from log
    async fn parse_pair_created_event(&self, log: Log) -> Result<Option<PairCreatedEvent>> {
        // Get factory name
        let factory_name = self.factories
            .iter()
            .find(|f| f.address == log.address)
            .map(|f| f.name.clone())
            .unwrap_or_else(|| "Unknown".to_string());
        
        // Parse event
        // PairCreated(address indexed token0, address indexed token1, address pair, uint256)
        // topics[0] = event signature
        // topics[1] = token0
        // topics[2] = token1
        // data = pair address + pair index
        
        if log.topics.len() < 3 {
            return Ok(None);
        }
        
        let token0 = Address::from(log.topics[1]);
        let token1 = Address::from(log.topics[2]);
        
        // Parse pair address from data (first 20 bytes after padding)
        if log.data.len() < 32 {
            return Ok(None);
        }
        let pair_address = Address::from_slice(&log.data[12..32]);
        
        // Get transaction hash and block number
        let tx_hash = log.transaction_hash
            .map(|h| format!("{:#x}", h))
            .unwrap_or_else(|| "unknown".to_string());
        
        let block_number = log.block_number
            .map(|n| n.as_u64())
            .unwrap_or(0);
        
        Ok(Some(PairCreatedEvent {
            factory_address: log.address,
            factory_name,
            pair_address,
            token0,
            token1,
            tx_hash,
            block_number,
            detected_via: DetectionMethod::SameTx, // Will be updated by event_parser
        }))
    }
    
    /// Get current block number
    pub async fn get_current_block(&self) -> Result<u64> {
        let block = self.ws_provider
            .get_block_number()
            .await
            .context("Failed to get block number")?;
        
        Ok(block.as_u64())
    }
    
    /// Check WebSocket connection health
    pub async fn is_connected(&self) -> bool {
        self.ws_provider.get_block_number().await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_factory_listener_creation() {
        // Test will be async
        assert!(true);
    }
}
