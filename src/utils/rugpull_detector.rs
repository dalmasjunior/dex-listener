//! # Rugpull Detection
//!
//! Determines if a token is a potential rugpull based on multiple indicators.
//!
//! This module provides a comprehensive rugpull detection system that analyzes
//! multiple factors including security scores, liquidity risks, tax analysis,
//! and creator reputation.

use crate::types::{Token, LiquidityStatus};

/// Rugpull detection analyzer.
///
/// Analyzes tokens for rugpull indicators using a multi-factor scoring system.
/// Returns a confidence score (0.0-1.0) and risk points (0-100) along with
/// detailed reasons for the assessment.
pub struct RugpullDetector;

impl RugpullDetector {
    /// Determine if a token is a potential rugpull.
    ///
    /// Analyzes multiple factors to determine rugpull risk:
    /// - Security risk score (0-40 points)
    /// - Liquidity risk score (0-30 points)
    /// - Tax analysis results (0-20 points)
    /// - Creator reputation (0-10 points)
    ///
    /// # Arguments
    ///
    /// * `token` - The token to analyze
    ///
    /// # Returns
    ///
    /// Returns a tuple containing:
    /// - `bool`: Whether the token is considered a rugpull
    /// - `f64`: Confidence level (0.0-1.0, where 1.0 = certain rugpull)
    /// - `u32`: Risk points (0-100)
    /// - `Vec<String>`: List of reasons for the assessment
    ///
    /// # Example
    ///
    /// ```no_run
    /// use dex_listener::utils::RugpullDetector;
    /// use dex_listener::types::Token;
    ///
    /// # fn example(token: &Token) {
    /// let (is_rugpull, confidence, risk_points, reasons) = RugpullDetector::is_rugpull(token);
    /// if is_rugpull {
    ///     println!("Rugpull detected with {:.1}% confidence", confidence * 100.0);
    /// }
    /// # }
    /// ```
    pub fn is_rugpull(token: &Token) -> (bool, f64, u32, Vec<String>) {
        let mut reasons = Vec::new();
        let mut risk_points = 0u32;
        let max_points = 100u32;

        // 1. Security Risk Score (0-40 points)
        let security_score = token.security_hints.security_risk_score;
        if security_score >= 100 {
            risk_points += 40;
            reasons.push("Security risk score is maximum (100/100)".to_string());
        } else if security_score >= 90 {
            risk_points += 35;
            reasons.push(format!("Security risk score is very high ({}/100)", security_score));
        } else if security_score >= 80 {
            risk_points += 25;
            reasons.push(format!("Security risk score is high ({}/100)", security_score));
        } else if security_score >= 70 {
            risk_points += 15;
            reasons.push(format!("Security risk score is elevated ({}/100)", security_score));
        }

        // 2. Liquidity Risk Score (0-30 points)
        if let Some(ref liquidity) = token.security_hints.liquidity_analysis {
            let liquidity_score = liquidity.liquidity_risk_score;
            if liquidity_score >= 100 {
                risk_points += 30;
                reasons.push("Liquidity risk score is maximum (100/100)".to_string());
            } else if liquidity_score >= 90 {
                risk_points += 25;
                reasons.push(format!("Liquidity risk score is very high ({}/100)", liquidity_score));
            } else if liquidity_score >= 80 {
                risk_points += 20;
                reasons.push(format!("Liquidity risk score is high ({}/100)", liquidity_score));
            } else if liquidity_score >= 70 {
                risk_points += 10;
                reasons.push(format!("Liquidity risk score is elevated ({}/100)", liquidity_score));
            }

            // 3. LP Concentration (0-20 points)
            if liquidity.largest_holder_percentage >= 100.0 {
                risk_points += 20;
                reasons.push("100% of LP tokens held by single address".to_string());
            } else if liquidity.largest_holder_percentage >= 80.0 {
                risk_points += 15;
                reasons.push(format!("{:.1}% of LP tokens held by single address", liquidity.largest_holder_percentage));
            } else if liquidity.largest_holder_percentage >= 50.0 {
                risk_points += 10;
                reasons.push(format!("{:.1}% of LP tokens held by single address", liquidity.largest_holder_percentage));
            }

            // 4. Owner/Creator LP Control (0-15 points)
            if liquidity.owner_is_largest_holder && !token.security_hints.ownership_renounced {
                risk_points += 15;
                reasons.push("Owner is largest LP holder and ownership not renounced".to_string());
            } else if liquidity.owner_lp_percentage >= 50.0 {
                risk_points += 12;
                reasons.push(format!("Owner/creator controls {:.1}% of LP tokens", liquidity.owner_lp_percentage));
            } else if liquidity.owner_lp_percentage >= 25.0 {
                risk_points += 8;
                reasons.push(format!("Owner/creator controls {:.1}% of LP tokens", liquidity.owner_lp_percentage));
            }

            // 5. LP Status (0-10 points)
            match liquidity.lp_status {
                LiquidityStatus::Unlocked => {
                    if liquidity.largest_holder_percentage >= 50.0 {
                        risk_points += 10;
                        reasons.push("LP is unlocked and highly concentrated".to_string());
                    } else {
                        risk_points += 5;
                        reasons.push("LP is unlocked (can be removed at any time)".to_string());
                    }
                }
                LiquidityStatus::Locked { unlock_timestamp: Some(ts), .. } => {
                    // Check if lock expires soon (within 7 days)
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let days_until_unlock = (ts.saturating_sub(now)) / 86400;
                    if days_until_unlock <= 7 {
                        risk_points += 5;
                        reasons.push(format!("LP lock expires in {} days", days_until_unlock));
                    }
                }
                LiquidityStatus::Burned => {
                    // LP burned = safe, no points
                }
                LiquidityStatus::Locked { unlock_timestamp: None, .. } => {
                    // Indefinite lock = safer, no points
                }
                LiquidityStatus::Unknown => {
                    risk_points += 3;
                    reasons.push("LP status unknown".to_string());
                }
            }
        }

        // 6. Ownership Status (0-10 points)
        if !token.security_hints.ownership_renounced {
            risk_points += 10;
            reasons.push("Contract ownership not renounced".to_string());
        }

        // 7. Dangerous Functions (0-10 points)
        if token.security_hints.has_mint_function {
            risk_points += 5;
            reasons.push("Contract has mint function (can create new tokens)".to_string());
        }
        if token.security_hints.has_pause_function {
            risk_points += 5;
            reasons.push("Contract has pause function (can freeze transfers)".to_string());
        }
        if token.security_hints.has_blacklist_function {
            risk_points += 5;
            reasons.push("Contract has blacklist function (can block addresses)".to_string());
        }

        // 8. Phishing Analysis (0-5 points)
        if token.security_hints.phishing_analysis.is_suspicious {
            risk_points += 5;
            reasons.push(format!("Phishing analysis: {}", token.security_hints.phishing_analysis.threat_level));
        }

        // Calculate confidence (0.0-1.0)
        let confidence = (risk_points as f64 / max_points as f64).min(1.0);

        // Determine if rugpull (threshold: 60 points = 60% confidence)
        let is_rugpull = risk_points >= 60;

        (is_rugpull, confidence, risk_points, reasons)
    }

    /// Get rugpull risk level as string
    /// Get risk level string based on confidence score.
    ///
    /// # Arguments
    ///
    /// * `confidence` - Confidence score (0.0-1.0)
    ///
    /// # Returns
    ///
    /// Returns a risk level string: "critical", "high", "medium", "low", or "minimal"
    pub fn get_risk_level(confidence: f64) -> &'static str {
        if confidence >= 0.9 {
            "critical"
        } else if confidence >= 0.7 {
            "high"
        } else if confidence >= 0.5 {
            "medium"
        } else if confidence >= 0.3 {
            "low"
        } else {
            "minimal"
        }
    }
}

