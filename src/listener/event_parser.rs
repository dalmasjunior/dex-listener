// 📜 Event Parser
// ================
// Parses same-TX logs for Mint, Transfer, Sync, and Swap events

use anyhow::{Context, Result};
use ethers::prelude::*;
use std::sync::Arc;
use tracing::{debug, warn};

use crate::types::{PairCreatedEvent, DetectionMethod};

pub struct EventParser {
    pub provider: Arc<Provider<Ws>>,
}

// Event signatures
const MINT_SIG: &str = "Mint(address,uint256,uint256)";
const TRANSFER_SIG: &str = "Transfer(address,address,uint256)";
const SYNC_SIG: &str = "Sync(uint112,uint112)";
const SWAP_SIG: &str = "Swap(address,uint256,uint256,uint256,uint256,address)";

impl EventParser {
    pub fn new(provider: Arc<Provider<Ws>>) -> Self {
        Self { provider }
    }
    
    /// Check if pair has liquidity by analyzing same-TX logs
    pub async fn check_same_tx_liquidity(
        &self,
        event: &mut PairCreatedEvent,
    ) -> Result<bool> {
        debug!("📜 Checking same-TX liquidity for pair {:#x}", event.pair_address);
        
        // Parse tx hash
        let tx_hash = event.tx_hash.parse::<H256>()
            .context("Invalid transaction hash")?;
        
        // Get transaction receipt
        let receipt = self.provider
            .get_transaction_receipt(tx_hash)
            .await?
            .context("Transaction receipt not found")?;
        
        // Analyze logs
        let has_liquidity = self.analyze_logs(&receipt.logs, event.pair_address).await;
        
        if has_liquidity {
            event.detected_via = DetectionMethod::SameTx;
            debug!("✅ Liquidity detected in same TX");
        } else {
            event.detected_via = DetectionMethod::Pending;
            debug!("⏳ No immediate liquidity, will observe");
        }
        
        Ok(has_liquidity)
    }
    
    /// Analyze logs for liquidity-related events
    async fn analyze_logs(&self, logs: &[Log], pair_address: Address) -> bool {
        let mint_topic = H256::from_slice(&ethers::utils::keccak256(MINT_SIG));
        let transfer_topic = H256::from_slice(&ethers::utils::keccak256(TRANSFER_SIG));
        let sync_topic = H256::from_slice(&ethers::utils::keccak256(SYNC_SIG));
        let swap_topic = H256::from_slice(&ethers::utils::keccak256(SWAP_SIG));
        
        for log in logs {
            // Check if log is from the pair contract
            if log.address != pair_address {
                continue;
            }
            
            if log.topics.is_empty() {
                continue;
            }
            
            let event_sig = log.topics[0];
            
            // Check for Mint event (liquidity addition)
            if event_sig == mint_topic {
                debug!("🔥 Found Mint event in same TX");
                return true;
            }
            
            // Check for Sync event (reserves update)
            if event_sig == sync_topic {
                // Parse reserves from data
                if log.data.len() >= 64 {
                    let reserve0 = U256::from_big_endian(&log.data[0..32]);
                    let reserve1 = U256::from_big_endian(&log.data[32..64]);
                    
                    if !reserve0.is_zero() && !reserve1.is_zero() {
                        debug!("🔥 Found Sync event with reserves: {} / {}", reserve0, reserve1);
                        return true;
                    }
                }
            }
            
            // Check for Swap event (trading already started)
            if event_sig == swap_topic {
                debug!("🔥 Found Swap event in same TX");
                return true;
            }
            
            // Check for Transfer TO pair (liquidity being added)
            if event_sig == transfer_topic && log.topics.len() >= 3 {
                let to = Address::from(log.topics[2]);
                if to == pair_address {
                    // Verify amount is significant (> 0)
                    if log.data.len() >= 32 {
                        let amount = U256::from_big_endian(&log.data[0..32]);
                        if !amount.is_zero() {
                            debug!("🔥 Found Transfer to pair: {} tokens", amount);
                            return true;
                        }
                    }
                }
            }
        }
        
        false
    }
    
    /// Get transaction details for analysis
    pub async fn get_transaction_info(
        &self,
        tx_hash: &str,
    ) -> Result<TransactionInfo> {
        let tx_hash_parsed = tx_hash.parse::<H256>()
            .context("Invalid transaction hash")?;
        
        let (tx, receipt) = tokio::try_join!(
            self.provider.get_transaction(tx_hash_parsed),
            self.provider.get_transaction_receipt(tx_hash_parsed)
        )?;
        
        let tx = tx.context("Transaction not found")?;
        let receipt = receipt.context("Receipt not found")?;
        
        Ok(TransactionInfo {
            from: tx.from,
            to: tx.to,
            value: tx.value,
            gas_used: receipt.gas_used.unwrap_or_default(),
            gas_price: tx.gas_price.unwrap_or_default(),
            status: receipt.status.map(|s| s.as_u64() == 1).unwrap_or(false),
            logs_count: receipt.logs.len(),
        })
    }
    
    /// Check if a pair has any activity (Mint/Sync/Swap/Transfer)
    pub async fn has_pair_activity(
        &self,
        pair_address: Address,
        from_block: u64,
        to_block: u64,
    ) -> Result<bool> {
        debug!("🔍 Checking pair activity from block {} to {}", from_block, to_block);
        
        // CRITICAL FIX: Alchemy Free tier limits eth_getLogs to 10 blocks
        // If range > 10, split into multiple queries
        const MAX_BLOCK_RANGE: u64 = 10;
        
        let block_range = to_block.saturating_sub(from_block);
        
        if block_range <= MAX_BLOCK_RANGE {
            // Single query (fast path)
            let filter = Filter::new()
                .address(pair_address)
                .from_block(from_block)
                .to_block(to_block);
            
            let logs = self.provider
                .get_logs(&filter)
                .await
                .context("Failed to get logs")?;
            
            if logs.is_empty() {
                return Ok(false);
            }
            
            // Analyze logs
            let has_activity = self.analyze_logs(&logs, pair_address).await;
            return Ok(has_activity);
        }
        
        // CHUNKED QUERIES: Split range into chunks of MAX_BLOCK_RANGE
        debug!("⚠️  Range {} blocks > limit {}, using chunked queries", block_range, MAX_BLOCK_RANGE);
        
        let mut current_from = from_block;
        
        while current_from <= to_block {
            let current_to = std::cmp::min(current_from + MAX_BLOCK_RANGE, to_block);
            
            debug!("🔍 Chunk: blocks {} to {}", current_from, current_to);
            
            let filter = Filter::new()
                .address(pair_address)
                .from_block(current_from)
                .to_block(current_to);
            
            match self.provider.get_logs(&filter).await {
                Ok(logs) => {
                    if !logs.is_empty() {
                        // Found activity in this chunk
                        let has_activity = self.analyze_logs(&logs, pair_address).await;
                        if has_activity {
                            return Ok(true);
                        }
                    }
                }
                Err(e) => {
                    warn!("Failed to get logs for chunk {} to {}: {}", current_from, current_to, e);
                    // Continue with next chunk instead of failing completely
                }
            }
            
            current_from = current_to + 1;
        }
        
        // No activity found in any chunk
        Ok(false)
    }
}

#[derive(Debug, Clone)]
pub struct TransactionInfo {
    pub from: Address,
    pub to: Option<Address>,
    pub value: U256,
    pub gas_used: U256,
    pub gas_price: U256,
    pub status: bool,
    pub logs_count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_event_signatures() {
        let mint_sig = ethers::utils::id(MINT_SIG);
        let transfer_sig = ethers::utils::id(TRANSFER_SIG);
        let sync_sig = ethers::utils::id(SYNC_SIG);
        let swap_sig = ethers::utils::id(SWAP_SIG);
        
        // Verify signatures are different
        assert_ne!(mint_sig, transfer_sig);
        assert_ne!(mint_sig, sync_sig);
        assert_ne!(mint_sig, swap_sig);
        assert_ne!(transfer_sig, sync_sig);
    }
}
