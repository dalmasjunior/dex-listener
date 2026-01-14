// 🎯 Security Scoring System
// ===========================
// Calculates risk scores for tokens (0-100, higher = more risk)

use tracing::info;
use crate::types::{AdminFunction, SecurityHints};

pub struct SecurityScorer;

impl SecurityScorer {
    /// Calculate overall security risk score
    /// Returns: 0-100 (0 = safest, 100 = most dangerous)
    /// Starts at baseline risk and adjusts based on security features
    pub fn calculate_score(hints: &SecurityHints) -> u8 {
        let mut score = 50u32; // Start at medium risk baseline
        
        // 1. Dangerous Functions - INCREASE risk, but REDUCED if ownership renounced
        // If ownership is renounced, dangerous functions cannot be used, so reduce their impact
        let ownership_renounced = hints.ownership_renounced;
        
        if hints.has_mint_function {
            // Mint risk: 20 if not renounced, 7 if renounced (67% reduction)
            let mint_risk = if ownership_renounced { 7u32 } else { 20u32 };
            score = score.saturating_add(mint_risk); // Mint risk reduced if ownership renounced
        }
        if hints.has_pause_function {
            // Pause risk: 15 if not renounced, 5 if renounced (67% reduction)
            let pause_risk = if ownership_renounced { 5u32 } else { 15u32 };
            score = score.saturating_add(pause_risk); // Pause risk greatly reduced if ownership renounced
        }
        if hints.has_blacklist_function {
            // Blacklist risk: 25 if not renounced, 8 if renounced (67% reduction)
            let blacklist_risk = if ownership_renounced { 8u32 } else { 25u32 };
            score = score.saturating_add(blacklist_risk); // Blacklist risk reduced if ownership renounced
        }
        
        // 2. Ownership Status (-20 if renounced, +15 if not renounced)
        // Increased bonus for renounced ownership since it neutralizes dangerous functions
        if hints.ownership_renounced {
            score = score.saturating_sub(20); // Renounced ownership is very safe - significant REDUCE risk
        } else {
            score = score.saturating_add(15); // Owner control is risky - INCREASE risk
        }
        
        // 3. Proxy Contracts (+20 if proxy)
        if hints.is_proxy {
            score = score.saturating_add(20); // Upgradeable proxy is risky - INCREASE risk
        }
        
        // 4. Contract Verification (-10 if verified, +10 if not verified)
        if hints.verified_contract {
            score = score.saturating_sub(10); // Verified contract is safe - REDUCE risk
        } else {
            score = score.saturating_add(10); // Not verified is risky - INCREASE risk
        }
        
        // 5. Admin Functions Risk - INCREASE risk
        let admin_risk = Self::calculate_admin_risk(&hints.admin_functions);
        score = score.saturating_add(admin_risk);
        
        // 6. Transfer Restrictions (+5 per restriction) - INCREASE risk
        let restriction_penalty = (hints.transfer_restrictions.len() as u32) * 5;
        score = score.saturating_add(restriction_penalty.min(20));
        
        // 7. Emergency Functions (+10 to +30) - INCREASE risk
        let emergency_risk = Self::calculate_emergency_risk(hints);
        score = score.saturating_add(emergency_risk);
        
        // 8. Phishing Risk - INCREASE risk
        let phishing_penalty = hints.phishing_analysis.risk_score as u32;
        score = score.saturating_add(phishing_penalty / 2); // Scale down phishing impact but INCREASE risk
        
        // 9. Liquidity Risk - INCREASE risk based on LP concentration
        if let Some(ref liquidity_analysis) = hints.liquidity_analysis {
            // Use the liquidity risk score calculated by LiquidityRiskAnalyzer
            // It already accounts for owner LP %, lock status, etc.
            let liquidity_risk = liquidity_analysis.liquidity_risk_score as u32;
            score = score.saturating_add(liquidity_risk / 2); // Scale down to avoid double-counting, but still significant
            
            // If owner is largest holder and ownership not renounced = maximum risk
            if liquidity_analysis.owner_is_largest_holder && !hints.ownership_renounced {
                score = 100; // Maximum risk
                info!("🚨 CRITICAL: Owner is largest LP holder and ownership not renounced - MAXIMUM RISK");
            }
        }
        
        // Ensure score is in valid range [0, 100]
        score.min(100) as u8
    }
    
    /// Calculate risk from admin functions
    fn calculate_admin_risk(admin_functions: &[AdminFunction]) -> u32 {
        let mut risk = 0u32;
        
        for func in admin_functions {
            risk += match func.risk_level {
                0..=30 => 0,
                31..=60 => 5,
                61..=80 => 10,
                _ => 15,
            } as u32;
        }
        
        risk.min(30) // Cap at 30 points
    }
    
    /// Calculate risk from emergency functions
    fn calculate_emergency_risk(hints: &SecurityHints) -> u32 {
        use crate::types::EmergencySeverity;
        
        let mut risk = 0u32;
        
        for func in &hints.emergency_functions {
            risk += match func.severity {
                EmergencySeverity::Low => 5,
                EmergencySeverity::Medium => 10,
                EmergencySeverity::High => 20,
                EmergencySeverity::Critical => 30,
            };
        }
        
        risk.min(30) // Cap at 30 points
    }
    
    /// Determine risk level from score
    pub fn get_risk_level(score: u8) -> &'static str {
        match score {
            0..=30 => "SAFE",
            31..=50 => "LOW",
            51..=70 => "MEDIUM",
            71..=85 => "HIGH",
            86..=95 => "CRITICAL",
            _ => "HONEYPOT",
        }
    }
    
    /// Get color code for UI display
    pub fn get_risk_color(score: u8) -> &'static str {
        match score {
            0..=30 => "green",
            31..=50 => "blue",
            51..=70 => "yellow",
            71..=85 => "orange",
            _ => "red",
        }
    }
    
    /// Check if token is tradeable based on risk score
    pub fn is_tradeable(score: u8) -> bool {
        score < 80 // Below 80 is considered tradeable
    }
    
    /// Generate risk summary
    pub fn generate_summary(hints: &SecurityHints) -> String {
        let score = Self::calculate_score(hints);
        let level = Self::get_risk_level(score);
        
        let mut reasons = Vec::new();
        
        if hints.has_mint_function {
            reasons.push("has mint function");
        }
        if hints.has_pause_function {
            reasons.push("has pause function");
        }
        if hints.has_blacklist_function {
            reasons.push("has blacklist function");
        }
        if !hints.ownership_renounced {
            reasons.push("owner not renounced");
        }
        if hints.is_proxy {
            reasons.push("upgradeable proxy");
        }
        if !hints.verified_contract {
            reasons.push("not verified");
        }
        if hints.phishing_analysis.is_suspicious {
            reasons.push("phishing suspected");
        }
        
        if reasons.is_empty() {
            format!("Risk: {}/100 ({})", score, level)
        } else {
            format!("Risk: {}/100 ({}) - {}", score, level, reasons.join(", "))
        }
    }
}

/// Detailed risk breakdown
#[derive(Debug, Clone)]
pub struct RiskBreakdown {
    pub total_score: u8,
    pub risk_level: String,
    pub dangerous_functions: u8,
    pub ownership_risk: u8,
    pub proxy_risk: u8,
    pub verification_bonus: i8,
    pub admin_functions_risk: u8,
    pub phishing_risk: u8,
}

impl RiskBreakdown {
    pub fn from_hints(hints: &SecurityHints) -> Self {
        let mut dangerous = 0u8;
        if hints.has_mint_function { dangerous += 20; }
        if hints.has_pause_function { dangerous += 15; }
        if hints.has_blacklist_function { dangerous += 25; }
        
        let ownership = if hints.ownership_renounced { 0 } else { 15 };
        let proxy = if hints.is_proxy { 20 } else { 0 };
        let verification = if hints.verified_contract { -10 } else { 10 };
        let admin = SecurityScorer::calculate_admin_risk(&hints.admin_functions) as u8;
        let phishing = hints.phishing_analysis.risk_score / 2;
        
        let total = SecurityScorer::calculate_score(hints);
        let level = SecurityScorer::get_risk_level(total).to_string();
        
        Self {
            total_score: total,
            risk_level: level,
            dangerous_functions: dangerous,
            ownership_risk: ownership,
            proxy_risk: proxy,
            verification_bonus: verification,
            admin_functions_risk: admin,
            phishing_risk: phishing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PhishingAnalysis, TransferRestriction};
    
    fn create_test_hints() -> SecurityHints {
        SecurityHints {
            contract_template: Some("Test".to_string()),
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
            phishing_analysis: PhishingAnalysis {
                is_suspicious: false,
                threat_level: "Low".to_string(),
                threat_types: vec![],
                risk_score: 0,
                description: String::new(),
                recommendations: vec![],
            },
            liquidity_analysis: None,
            tax_analysis: None,
            bytecode_analysis_time_ms: 0,
            etherscan_api_time_ms: None,
            total_analysis_time_ms: 0,
        }
    }
    
    #[test]
    fn test_safe_token() {
        let mut hints = create_test_hints();
        hints.ownership_renounced = true;
        hints.verified_contract = true;
        
        let score = SecurityScorer::calculate_score(&hints);
        assert!(score <= 30, "Safe token should have score <= 30, got {}", score);
        assert_eq!(SecurityScorer::get_risk_level(score), "SAFE");
    }
    
    #[test]
    fn test_dangerous_token() {
        let mut hints = create_test_hints();
        hints.has_mint_function = true;
        hints.has_blacklist_function = true;
        hints.has_pause_function = true;
        hints.is_proxy = true;
        
        let score = SecurityScorer::calculate_score(&hints);
        assert!(score >= 70, "Dangerous token should have score >= 70, got {}", score);
    }
    
    #[test]
    fn test_ownership_renounced_bonus() {
        let mut hints = create_test_hints();
        hints.verified_contract = true;
        
        let score_with_owner = SecurityScorer::calculate_score(&hints);
        
        hints.ownership_renounced = true;
        let score_without_owner = SecurityScorer::calculate_score(&hints);
        
        assert!(score_without_owner < score_with_owner, 
            "Renounced ownership should reduce risk");
    }
    
    #[test]
    fn test_risk_levels() {
        assert_eq!(SecurityScorer::get_risk_level(20), "SAFE");
        assert_eq!(SecurityScorer::get_risk_level(40), "LOW");
        assert_eq!(SecurityScorer::get_risk_level(60), "MEDIUM");
        assert_eq!(SecurityScorer::get_risk_level(75), "HIGH");
        assert_eq!(SecurityScorer::get_risk_level(90), "CRITICAL");
        assert_eq!(SecurityScorer::get_risk_level(100), "HONEYPOT");
    }
    
    #[test]
    fn test_is_tradeable() {
        assert!(SecurityScorer::is_tradeable(30));
        assert!(SecurityScorer::is_tradeable(79));
        assert!(!SecurityScorer::is_tradeable(80));
        assert!(!SecurityScorer::is_tradeable(100));
    }
    
    #[test]
    fn test_risk_breakdown() {
        let mut hints = create_test_hints();
        hints.has_mint_function = true;
        hints.has_blacklist_function = true;
        
        let breakdown = RiskBreakdown::from_hints(&hints);
        
        assert_eq!(breakdown.dangerous_functions, 45); // 20 + 25
        assert!(breakdown.total_score > 0);
    }
}
