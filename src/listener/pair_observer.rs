// ⏱️ Pair Observer
// =================
// Observes pairs for 60 seconds to detect delayed liquidity

use anyhow::Result;
use ethers::prelude::*;
use std::sync::Arc;
use std::collections::HashMap;
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};
use tracing::{info, debug, warn};

use crate::types::PairCreatedEvent;
use super::EventParser;

impl Clone for EventParser {
    fn clone(&self) -> Self {
        Self {
            provider: self.provider.clone(),
        }
    }
}

const OBSERVATION_WINDOW_SECS: u64 = 60;
const CHECK_INTERVAL_SECS: u64 = 5;

pub struct PairObserver {
    provider: Arc<Provider<Ws>>,
    event_parser: EventParser,
    observing_pairs: Arc<RwLock<HashMap<Address, ObservationTask>>>,
}

#[derive(Debug, Clone)]
struct ObservationTask {
    pair_address: Address,
    started_at: std::time::Instant,
    last_checked_block: u64,
    event: PairCreatedEvent,
}

impl PairObserver {
    pub fn new(provider: Arc<Provider<Ws>>) -> Self {
        Self {
            provider: provider.clone(),
            event_parser: EventParser::new(provider),
            observing_pairs: Arc::new(RwLock::new(HashMap::new())),
        }
    }
    
    /// Start observing a pair for 60 seconds
    pub async fn observe_pair(
        &self,
        event: PairCreatedEvent,
    ) -> tokio::task::JoinHandle<Result<Option<PairCreatedEvent>>> {
        let pair_address = event.pair_address;
        let provider = self.provider.clone();
        let event_parser = self.event_parser.clone();
        
        info!("⏱️ Starting 60s observation for pair {:#x}", pair_address);
        
        // Get current block
        let current_block = provider
            .get_block_number()
            .await
            .map(|n| n.as_u64())
            .unwrap_or(0);
        
        // Add to observing pairs
        {
            let mut observing = self.observing_pairs.write().await;
            observing.insert(pair_address, ObservationTask {
                pair_address,
                started_at: std::time::Instant::now(),
                last_checked_block: current_block,
                event: event.clone(),
            });
        }
        
        // Spawn observation task
        let observing_pairs = self.observing_pairs.clone();
        
        tokio::spawn(async move {
            let start_time = std::time::Instant::now();
            let mut last_checked_block = current_block;
            
            loop {
                // Check if observation window has expired
                if start_time.elapsed().as_secs() >= OBSERVATION_WINDOW_SECS {
                    debug!("⏰ Observation window expired for pair {:#x}", pair_address);
                    
                    // Remove from observing list
                    {
                        let mut observing = observing_pairs.write().await;
                        observing.remove(&pair_address);
                    }
                    
                    // No liquidity found
                    return Ok(None);
                }
                
                // Wait before next check
                sleep(Duration::from_secs(CHECK_INTERVAL_SECS)).await;
                
                // Get current block
                let current_block = match provider.get_block_number().await {
                    Ok(n) => n.as_u64(),
                    Err(e) => {
                        warn!("Failed to get block number: {}", e);
                        continue;
                    }
                };
                
                // Check for activity in new blocks
                if current_block > last_checked_block {
                    debug!("🔍 Checking blocks {} to {} for pair {:#x}", 
                        last_checked_block + 1, current_block, pair_address);
                    
                    match event_parser.has_pair_activity(
                        pair_address,
                        last_checked_block + 1,
                        current_block
                    ).await {
                        Ok(true) => {
                            info!("✅ Liquidity detected during observation for pair {:#x}", pair_address);
                            
                            // Remove from observing list
                            {
                                let mut observing = observing_pairs.write().await;
                                observing.remove(&pair_address);
                            }
                            
                            // Return updated event
                            return Ok(Some(event));
                        }
                        Ok(false) => {
                            debug!("⏳ No activity yet for pair {:#x}", pair_address);
                        }
                        Err(e) => {
                            warn!("Failed to check pair activity: {}", e);
                        }
                    }
                    
                    last_checked_block = current_block;
                }
            }
        })
    }
    
    /// Get number of pairs currently being observed
    pub async fn get_observing_count(&self) -> usize {
        let observing = self.observing_pairs.read().await;
        observing.len()
    }
    
    /// Get list of pairs being observed
    pub async fn get_observing_pairs(&self) -> Vec<Address> {
        let observing = self.observing_pairs.read().await;
        observing.keys().copied().collect()
    }
    
    /// Stop observing a specific pair
    pub async fn stop_observing(&self, pair_address: Address) {
        let mut observing = self.observing_pairs.write().await;
        if observing.remove(&pair_address).is_some() {
            info!("🛑 Stopped observing pair {:#x}", pair_address);
        }
    }
    
    /// Clear all observations (useful for shutdown)
    pub async fn clear_all(&self) {
        let mut observing = self.observing_pairs.write().await;
        let count = observing.len();
        observing.clear();
        info!("🧹 Cleared {} observations", count);
    }
    
    /// Get observation status for a pair
    pub async fn get_observation_status(&self, pair_address: Address) -> Option<ObservationStatus> {
        let observing = self.observing_pairs.read().await;
        observing.get(&pair_address).map(|task| {
            let elapsed = task.started_at.elapsed().as_secs();
            let remaining = OBSERVATION_WINDOW_SECS.saturating_sub(elapsed);
            
            ObservationStatus {
                pair_address: task.pair_address,
                elapsed_secs: elapsed,
                remaining_secs: remaining,
                last_checked_block: task.last_checked_block,
            }
        })
    }
}

#[derive(Debug, Clone)]
pub struct ObservationStatus {
    pub pair_address: Address,
    pub elapsed_secs: u64,
    pub remaining_secs: u64,
    pub last_checked_block: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_observation_constants() {
        assert_eq!(OBSERVATION_WINDOW_SECS, 60);
        assert_eq!(CHECK_INTERVAL_SECS, 5);
        assert!(CHECK_INTERVAL_SECS < OBSERVATION_WINDOW_SECS);
    }
}
