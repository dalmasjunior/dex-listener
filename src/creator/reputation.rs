// ⭐ Reputation System
// ====================
// Advanced reputation analysis for token creators

use anyhow::Result;
use std::collections::HashMap;
use tracing::{debug, info};

use crate::types::TokenCreator;

pub struct ReputationAnalyzer {
    // Weights for different factors
    liquidity_weight: f64,
    scam_weight: f64,
    consistency_weight: f64,
    volume_weight: f64,
}

impl Default for ReputationAnalyzer {
    fn default() -> Self {
        Self {
            liquidity_weight: 0.30,
            scam_weight: 0.35,
            consistency_weight: 0.20,
            volume_weight: 0.15,
        }
    }
}

impl ReputationAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Calculate comprehensive reputation score (0-100)
    pub fn calculate_comprehensive_score(&self, creator: &TokenCreator) -> ReputationScore {
        if creator.total_tokens_created == 0 {
            return ReputationScore {
                overall_score: 50.0,
                liquidity_score: 50.0,
                scam_score: 50.0,
                consistency_score: 50.0,
                volume_score: 50.0,
                risk_level: "Unknown".to_string(),
                badges: vec![],
                warnings: vec!["New creator".to_string()],
            };
        }
        
        // Calculate individual scores
        let liquidity_score = self.calculate_liquidity_score(creator);
        let scam_score = self.calculate_scam_score(creator);
        let consistency_score = self.calculate_consistency_score(creator);
        let volume_score = self.calculate_volume_score(creator);
        
        // Weighted overall score
        let overall_score = (
            liquidity_score * self.liquidity_weight +
            scam_score * self.scam_weight +
            consistency_score * self.consistency_weight +
            volume_score * self.volume_weight
        ).max(0.0).min(100.0);
        
        // Determine risk level
        let risk_level = self.classify_risk_level(overall_score);
        
        // Assign badges
        let badges = self.assign_badges(creator, &overall_score);
        
        // Generate warnings
        let warnings = self.generate_warnings(creator);
        
        info!(
            "⭐ Reputation calculated: {:.1}/100 ({}) - {} badges, {} warnings",
            overall_score,
            risk_level,
            badges.len(),
            warnings.len()
        );
        
        ReputationScore {
            overall_score,
            liquidity_score,
            scam_score,
            consistency_score,
            volume_score,
            risk_level,
            badges,
            warnings,
        }
    }
    
    /// Calculate liquidity score (0-100)
    /// Higher score = more tokens with good liquidity
    fn calculate_liquidity_score(&self, creator: &TokenCreator) -> f64 {
        if creator.total_tokens_created == 0 {
            return 50.0;
        }
        
        // Ratio of tokens with liquidity
        let liquidity_ratio = creator.tokens_with_liquidity as f64 / creator.total_tokens_created as f64;
        
        // Average liquidity per token
        let avg_liquidity = if creator.tokens_with_liquidity > 0 {
            creator.total_initial_liquidity_usd / creator.tokens_with_liquidity as f64
        } else {
            0.0
        };
        
        // Base score from ratio (0-60 points)
        let mut score = liquidity_ratio * 60.0;
        
        // Bonus for high average liquidity (0-40 points)
        if avg_liquidity >= 100_000.0 {
            score += 40.0;
        } else if avg_liquidity >= 50_000.0 {
            score += 30.0;
        } else if avg_liquidity >= 10_000.0 {
            score += 20.0;
        } else if avg_liquidity >= 1_000.0 {
            score += 10.0;
        }
        
        score.min(100.0)
    }
    
    /// Calculate scam score (0-100)
    /// Higher score = fewer scams
    fn calculate_scam_score(&self, creator: &TokenCreator) -> f64 {
        if creator.total_tokens_created == 0 {
            return 50.0;
        }
        
        let scam_ratio = creator.tokens_flagged_as_scam as f64 / creator.total_tokens_created as f64;
        
        // Inverse score: 0 scams = 100, all scams = 0
        let base_score = (1.0 - scam_ratio) * 100.0;
        
        // Heavy penalty for multiple scams
        if creator.tokens_flagged_as_scam >= 5 {
            base_score * 0.5 // -50% if 5+ scams
        } else if creator.tokens_flagged_as_scam >= 3 {
            base_score * 0.7 // -30% if 3-4 scams
        } else if creator.tokens_flagged_as_scam >= 1 {
            base_score * 0.85 // -15% if 1-2 scams
        } else {
            base_score
        }
    }
    
    /// Calculate consistency score (0-100)
    /// Higher score = consistent pattern of good tokens
    fn calculate_consistency_score(&self, creator: &TokenCreator) -> f64 {
        if creator.total_tokens_created <= 1 {
            return 50.0;
        }
        
        let mut score = 50.0;
        
        // Analyze token pattern
        let liquidity_ratio = creator.tokens_with_liquidity as f64 / creator.total_tokens_created as f64;
        let scam_ratio = creator.tokens_flagged_as_scam as f64 / creator.total_tokens_created as f64;
        
        // Bonus for high consistency in adding liquidity
        if liquidity_ratio >= 0.9 {
            score += 30.0;
        } else if liquidity_ratio >= 0.7 {
            score += 20.0;
        } else if liquidity_ratio >= 0.5 {
            score += 10.0;
        }
        
        // Penalty for inconsistency (many tokens without liquidity)
        if liquidity_ratio < 0.3 {
            score -= 20.0;
        }
        
        // Penalty for scams
        if scam_ratio > 0.0 {
            score -= 30.0 * scam_ratio;
        }
        
        // Bonus for many successful tokens
        if creator.tokens_with_liquidity >= 10 {
            score += 20.0;
        } else if creator.tokens_with_liquidity >= 5 {
            score += 10.0;
        }
        
        score.max(0.0).min(100.0)
    }
    
    /// Calculate volume score (0-100)
    /// Based on total tokens created and total liquidity
    fn calculate_volume_score(&self, creator: &TokenCreator) -> f64 {
        let mut score = 0.0;
        
        // Points for number of tokens
        if creator.total_tokens_created >= 20 {
            score += 30.0;
        } else if creator.total_tokens_created >= 10 {
            score += 25.0;
        } else if creator.total_tokens_created >= 5 {
            score += 20.0;
        } else {
            score += creator.total_tokens_created as f64 * 4.0; // 4 points per token
        }
        
        // Points for total liquidity
        if creator.total_initial_liquidity_usd >= 1_000_000.0 {
            score += 70.0;
        } else if creator.total_initial_liquidity_usd >= 500_000.0 {
            score += 60.0;
        } else if creator.total_initial_liquidity_usd >= 100_000.0 {
            score += 50.0;
        } else if creator.total_initial_liquidity_usd >= 50_000.0 {
            score += 40.0;
        } else if creator.total_initial_liquidity_usd >= 10_000.0 {
            score += 30.0;
        } else {
            score += (creator.total_initial_liquidity_usd / 1000.0).min(30.0);
        }
        
        score.min(100.0)
    }
    
    /// Classify risk level
    fn classify_risk_level(&self, score: f64) -> String {
        match score {
            s if s >= 85.0 => "Trusted".to_string(),
            s if s >= 70.0 => "Low".to_string(),
            s if s >= 50.0 => "Medium".to_string(),
            s if s >= 30.0 => "High".to_string(),
            _ => "Critical".to_string(),
        }
    }
    
    /// Assign badges based on achievements
    fn assign_badges(&self, creator: &TokenCreator, overall_score: &f64) -> Vec<String> {
        let mut badges = vec![];
        
        // Excellence badges
        if *overall_score >= 90.0 {
            badges.push("🏆 Elite Creator".to_string());
        } else if *overall_score >= 80.0 {
            badges.push("⭐ Trusted Creator".to_string());
        }
        
        // Activity badges
        if creator.total_tokens_created >= 50 {
            badges.push("🔥 Prolific Creator".to_string());
        } else if creator.total_tokens_created >= 20 {
            badges.push("💎 Active Creator".to_string());
        } else if creator.total_tokens_created >= 10 {
            badges.push("🌟 Regular Creator".to_string());
        }
        
        // Liquidity badges
        if creator.total_initial_liquidity_usd >= 1_000_000.0 {
            badges.push("💰 Whale Liquidity Provider".to_string());
        } else if creator.total_initial_liquidity_usd >= 100_000.0 {
            badges.push("💵 Major Liquidity Provider".to_string());
        }
        
        // Quality badges
        if creator.total_tokens_created >= 5 {
            let liquidity_ratio = creator.tokens_with_liquidity as f64 / creator.total_tokens_created as f64;
            if liquidity_ratio >= 0.95 && creator.tokens_flagged_as_scam == 0 {
                badges.push("✅ Quality Assured".to_string());
            }
        }
        
        // Warning badges
        if creator.tokens_flagged_as_scam >= 3 {
            badges.push("⚠️ Multiple Scams Detected".to_string());
        }
        
        badges
    }
    
    /// Generate warnings
    fn generate_warnings(&self, creator: &TokenCreator) -> Vec<String> {
        let mut warnings = vec![];
        
        // Scam warnings
        if creator.tokens_flagged_as_scam > 0 {
            warnings.push(format!(
                "{} token{} flagged as scam",
                creator.tokens_flagged_as_scam,
                if creator.tokens_flagged_as_scam > 1 { "s" } else { "" }
            ));
        }
        
        // Low liquidity warning
        if creator.total_tokens_created > 0 {
            let liquidity_ratio = creator.tokens_with_liquidity as f64 / creator.total_tokens_created as f64;
            if liquidity_ratio < 0.3 {
                warnings.push("Most tokens created without liquidity".to_string());
            }
        }
        
        // New creator warning
        if creator.total_tokens_created <= 2 {
            warnings.push("Limited history - new creator".to_string());
        }
        
        // Abandoned tokens warning
        let abandoned_count = creator.tokens.iter().filter(|t| t.is_abandoned).count();
        if abandoned_count >= 3 {
            warnings.push(format!("{} abandoned tokens", abandoned_count));
        }
        
        warnings
    }
}

#[derive(Debug, Clone)]
pub struct ReputationScore {
    pub overall_score: f64,
    pub liquidity_score: f64,
    pub scam_score: f64,
    pub consistency_score: f64,
    pub volume_score: f64,
    pub risk_level: String,
    pub badges: Vec<String>,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethers::prelude::Address;
    
    fn create_test_creator(
        total: usize,
        with_liquidity: usize,
        scams: usize,
        total_liquidity: f64,
    ) -> TokenCreator {
        TokenCreator {
            address: Address::zero(),
            first_seen_at: chrono::Utc::now(),
            last_seen_at: chrono::Utc::now(),
            total_tokens_created: total,
            tokens_with_liquidity: with_liquidity,
            tokens_flagged_as_scam: scams,
            total_initial_liquidity_usd: total_liquidity,
            tokens: vec![],
            reputation_score: 0.0,
            risk_level: "Unknown".to_string(),
        }
    }
    
    #[test]
    fn test_excellent_creator() {
        let analyzer = ReputationAnalyzer::new();
        let creator = create_test_creator(10, 9, 0, 500_000.0);
        let score = analyzer.calculate_comprehensive_score(&creator);
        
        assert!(score.overall_score >= 80.0);
        assert_eq!(score.risk_level, "Trusted");
        assert!(!score.badges.is_empty());
    }
    
    #[test]
    fn test_scammer_creator() {
        let analyzer = ReputationAnalyzer::new();
        let creator = create_test_creator(10, 2, 5, 1_000.0);
        let score = analyzer.calculate_comprehensive_score(&creator);
        
        assert!(score.overall_score <= 40.0);
        assert!(score.risk_level == "High" || score.risk_level == "Critical");
        assert!(!score.warnings.is_empty());
    }
    
    #[test]
    fn test_new_creator() {
        let analyzer = ReputationAnalyzer::new();
        let creator = create_test_creator(0, 0, 0, 0.0);
        let score = analyzer.calculate_comprehensive_score(&creator);
        
        assert_eq!(score.overall_score, 50.0);
        assert_eq!(score.risk_level, "Unknown");
    }
}
