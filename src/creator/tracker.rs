// 👤 Creator Tracker
// ==================
// Tracks token creators and their history

use anyhow::Result;
use ethers::prelude::*;
use tracing::{info, debug, warn};

use crate::types::{TokenCreator, CreatorTokenEntry};
use crate::storage::MongoStorage;

/// Tracks token creators and their creation history.
///
/// Maintains a database of token creators, their tokens, and calculates
/// reputation scores based on their behavior.
///
/// # Example
///
/// ```no_run
/// use dex_listener::creator::CreatorTracker;
///
/// let tracker = CreatorTracker::new(1); // Chain ID 1 = Ethereum
/// ```
pub struct CreatorTracker {
    chain_id: u64,
}

impl CreatorTracker {
    pub fn new(chain_id: u64) -> Self {
        Self { chain_id }
    }
    
    /// Track a new token creation by a creator.
    ///
    /// Updates the creator's history with the new token and recalculates
    /// their reputation score based on all their tokens.
    ///
    /// # Arguments
    ///
    /// * `storage` - MongoDB storage instance
    /// * `chain_id` - Chain ID where the token was created
    /// * `creator_address` - Address of the token creator
    /// * `token_address` - Address of the created token
    /// * `token_name` - Name of the token
    /// * `token_symbol` - Symbol of the token
    /// * `has_liquidity` - Whether the token has liquidity
    /// * `initial_liquidity_usd` - Initial liquidity in USD
    /// * `is_scam` - Whether the token is flagged as a scam
    /// * `block_number` - Block number where the token was created
    ///
    /// # Errors
    ///
    /// Returns an error if database operations fail.
    pub async fn track_token_creation(
        &self,
        storage: &MongoStorage,
        chain_id: u64,
        creator_address: Address,
        token_address: Address,
        token_name: String,
        token_symbol: String,
        has_liquidity: bool,
        initial_liquidity_usd: f64,
        is_scam: bool,
        block_number: u64,
    ) -> Result<()> {
        info!("👤 Tracking token creation by {:#x}", creator_address);
        
        // Get existing creator or create new
        let mut creator = match storage.get_token_creator(creator_address).await? {
            Some(c) => c,
            None => {
                debug!("✨ New creator discovered: {:#x}", creator_address);
                TokenCreator {
                    address: creator_address,
                    first_seen_at: chrono::Utc::now(),
                    last_seen_at: chrono::Utc::now(),
                    total_tokens_created: 0,
                    tokens_with_liquidity: 0,
                    tokens_flagged_as_scam: 0,
                    total_initial_liquidity_usd: 0.0,
                    tokens: vec![],
                    reputation_score: 0.0,
                    risk_level: "Unknown".to_string(),
                }
            }
        };
        
        // Add new token to creator's history
        creator.tokens.push(CreatorTokenEntry {
            chain_id,
            token_address,
            token_name: token_name.clone(),
            token_symbol: token_symbol.clone(),
            created_at: chrono::Utc::now(),
            block_number,
            has_liquidity,
            initial_liquidity_usd,
            is_scam,
            is_abandoned: false, // Will be updated by tracking service
        });
        
        // Update statistics
        creator.total_tokens_created += 1;
        if has_liquidity {
            creator.tokens_with_liquidity += 1;
        }
        if is_scam {
            creator.tokens_flagged_as_scam += 1;
        }
        creator.total_initial_liquidity_usd += initial_liquidity_usd;
        creator.last_seen_at = chrono::Utc::now();
        
        // Calculate reputation (will be enhanced by reputation.rs)
        creator.reputation_score = self.calculate_basic_reputation(&creator);
        creator.risk_level = self.classify_risk_level(creator.reputation_score);
        
        // Save to MongoDB
        storage.upsert_token_creator(&creator).await?;
        
        info!(
            "✅ Creator tracked: {} tokens created ({} with liquidity, {} scams)",
            creator.total_tokens_created,
            creator.tokens_with_liquidity,
            creator.tokens_flagged_as_scam
        );
        
        Ok(())
    }
    
    /// Calculate basic reputation score (0-100)
    fn calculate_basic_reputation(&self, creator: &TokenCreator) -> f64 {
        if creator.total_tokens_created == 0 {
            return 50.0; // Neutral for new creators
        }
        
        let mut score = 50.0;
        
        // Penalty for scams (-10 points per scam, max -40)
        let scam_penalty = (creator.tokens_flagged_as_scam as f64 * 10.0).min(40.0);
        score -= scam_penalty;
        
        // Bonus for tokens with liquidity (+5 points per token, max +30)
        let liquidity_bonus = (creator.tokens_with_liquidity as f64 * 5.0).min(30.0);
        score += liquidity_bonus;
        
        // Bonus for high total liquidity
        if creator.total_initial_liquidity_usd > 100_000.0 {
            score += 20.0;
        } else if creator.total_initial_liquidity_usd > 50_000.0 {
            score += 15.0;
        } else if creator.total_initial_liquidity_usd > 10_000.0 {
            score += 10.0;
        }
        
        // Penalty for many tokens without liquidity
        let tokens_without_liquidity = creator.total_tokens_created - creator.tokens_with_liquidity;
        if tokens_without_liquidity > 5 {
            score -= (tokens_without_liquidity as f64 * 2.0).min(20.0);
        }
        
        // Clamp to 0-100
        score.max(0.0).min(100.0)
    }
    
    /// Classify risk level based on reputation score
    fn classify_risk_level(&self, score: f64) -> String {
        match score {
            s if s >= 80.0 => "Low".to_string(),
            s if s >= 60.0 => "Medium".to_string(),
            s if s >= 40.0 => "High".to_string(),
            _ => "Critical".to_string(),
        }
    }
    
    /// Get creator statistics
    pub async fn get_creator_stats(
        &self,
        storage: &MongoStorage,
        creator_address: Address,
    ) -> Result<Option<TokenCreator>> {
        storage.get_token_creator(creator_address).await
    }
    
    /// Mark a token as scam and update creator reputation
    pub async fn flag_token_as_scam(
        &self,
        storage: &MongoStorage,
        creator_address: Address,
        token_address: Address,
    ) -> Result<()> {
        let mut creator = match storage.get_token_creator(creator_address).await? {
            Some(c) => c,
            None => {
                warn!("Creator {:#x} not found", creator_address);
                return Ok(());
            }
        };
        
        // Find and flag the token
        if let Some(token) = creator.tokens.iter_mut().find(|t| t.token_address == token_address) {
            if !token.is_scam {
                token.is_scam = true;
                creator.tokens_flagged_as_scam += 1;
                
                // Recalculate reputation
                creator.reputation_score = self.calculate_basic_reputation(&creator);
                creator.risk_level = self.classify_risk_level(creator.reputation_score);
                
                // Save
                storage.upsert_token_creator(&creator).await?;
                
                info!("🚨 Token {:#x} flagged as scam for creator {:#x}", token_address, creator_address);
            }
        }
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_calculate_basic_reputation() {
        let tracker = CreatorTracker::new(1);
        
        // New creator - neutral score
        let new_creator = TokenCreator {
            address: Address::zero(),
            first_seen_at: chrono::Utc::now(),
            last_seen_at: chrono::Utc::now(),
            total_tokens_created: 0,
            tokens_with_liquidity: 0,
            tokens_flagged_as_scam: 0,
            total_initial_liquidity_usd: 0.0,
            tokens: vec![],
            reputation_score: 0.0,
            risk_level: "Unknown".to_string(),
        };
        assert_eq!(tracker.calculate_basic_reputation(&new_creator), 50.0);
        
        // Good creator - many tokens with liquidity
        let mut good_creator = new_creator.clone();
        good_creator.total_tokens_created = 10;
        good_creator.tokens_with_liquidity = 8;
        good_creator.total_initial_liquidity_usd = 150_000.0;
        let score = tracker.calculate_basic_reputation(&good_creator);
        assert!(score >= 90.0);
        
        // Bad creator - many scams
        let mut bad_creator = new_creator.clone();
        bad_creator.total_tokens_created = 10;
        bad_creator.tokens_flagged_as_scam = 5;
        bad_creator.tokens_with_liquidity = 1;
        let score = tracker.calculate_basic_reputation(&bad_creator);
        assert!(score <= 20.0);
    }
    
    #[test]
    fn test_classify_risk_level() {
        let tracker = CreatorTracker::new(1);
        
        assert_eq!(tracker.classify_risk_level(90.0), "Low");
        assert_eq!(tracker.classify_risk_level(70.0), "Medium");
        assert_eq!(tracker.classify_risk_level(50.0), "High");
        assert_eq!(tracker.classify_risk_level(20.0), "Critical");
    }
}
