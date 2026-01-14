// 🚨 Phishing & Scam Detection Engine
// =====================================
// Detects fake tokens and phishing attempts

use std::collections::{HashMap, HashSet};
use ethers::types::Address;
use tracing::{debug, info};

use crate::types::PhishingAnalysis;

pub struct PhishingDetector {
    /// Legitimate known tokens (symbol -> addresses)
    legitimate_tokens: HashMap<String, Vec<Address>>,
    /// Known malicious creators
    malicious_creators: HashSet<Address>,
    /// Known phishing token addresses
    known_phishing_tokens: HashSet<Address>,
    /// Suspicious patterns in names/symbols
    suspicious_patterns: Vec<String>,
}

impl Default for PhishingDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl PhishingDetector {
    pub fn new() -> Self {
        let mut detector = Self {
            legitimate_tokens: HashMap::new(),
            malicious_creators: HashSet::new(),
            known_phishing_tokens: HashSet::new(),
            suspicious_patterns: Vec::new(),
        };
        
        detector.load_legitimate_tokens();
        detector.load_suspicious_patterns();
        detector.load_known_threats();
        
        info!("✅ Phishing detector initialized with {} known legitimate tokens", 
            detector.legitimate_tokens.len());
        
        detector
    }
    
    /// Load known legitimate tokens
    fn load_legitimate_tokens(&mut self) {
        let legitimate = [
            // Ethereum
            ("USDT", vec!["0xdac17f958d2ee523a2206206994597c13d831ec7"]),
            ("USDC", vec!["0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"]),
            ("WETH", vec!["0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"]),
            ("DAI", vec!["0x6b175474e89094c44da98b954eedeac495271d0f"]),
            ("WBTC", vec!["0x2260fac5e5542a773aa44fbcfedf7c193bc2c599"]),
            ("UNI", vec!["0x1f9840a85d5af5bf1d1762f925bdaddc4201f984"]),
            ("LINK", vec!["0x514910771af9ca656af840dff83e8264ecf986ca"]),
            ("AAVE", vec!["0x7fc66500c84a76ad7e9c93437bfc5ac33e2ddae9"]),
            // BSC
            ("WBNB", vec!["0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c"]),
            ("CAKE", vec!["0x0e09fabb73bd3ade0a17ecc321fd13a19e81ce82"]),
            ("BUSD", vec!["0xe9e7cea3dedca5984780bafc599bd69add087d56"]),
        ];
        
        for (symbol, addresses) in legitimate {
            let addr_vec: Vec<Address> = addresses.iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            self.legitimate_tokens.insert(symbol.to_string(), addr_vec);
        }
    }
    
    /// Load suspicious patterns
    fn load_suspicious_patterns(&mut self) {
        self.suspicious_patterns = vec![
            "airdrop".to_string(),
            "claim".to_string(),
            "reward".to_string(),
            "bonus".to_string(),
            "free".to_string(),
            "gift".to_string(),
            "promo".to_string(),
            "winner".to_string(),
            "lucky".to_string(),
            "prize".to_string(),
            "visit".to_string(),
            "eth-".to_string(),
            "uniswap".to_string(), // Unless it's actual Uniswap
        ];
    }
    
    /// Load known threats (sync version - loads empty set)
    fn load_known_threats(&mut self) {
        // Initial empty set - will be populated via load_threats_from_db
        debug!("Initialized empty phishing tokens set");
    }
    
    /// Load known threats from MongoDB (async)
    pub async fn load_threats_from_db(
        &mut self,
        storage: &crate::storage::MongoStorage,
    ) -> anyhow::Result<()> {
        use mongodb::bson::doc;
        
        // Load known phishing tokens (tokens flagged as scams)
        let scam_filter = doc! {
            "is_scam": true
        };
        
        match storage.get_tokens_collection().find(scam_filter, None).await {
            Ok(mut cursor) => {
                use futures::stream::StreamExt;
                let mut count = 0;
                
                while let Some(result) = cursor.next().await {
                    if let Ok(doc) = result {
                        if let Ok(contract_address) = doc.get_str("contract_address") {
                            if let Ok(addr) = contract_address.parse::<Address>() {
                                self.known_phishing_tokens.insert(addr);
                                count += 1;
                            }
                        }
                    }
                }
                
                info!("✅ Loaded {} known phishing tokens from database", count);
            }
            Err(e) => {
                debug!("Could not load phishing tokens from DB: {}", e);
            }
        }
        
        // Load malicious creators (creators with multiple scam tokens)
        let creator_filter = doc! {
            "tokens_flagged_as_scam": { "$gte": 2 }
        };
        
        if let Ok(collection) = storage.get_creators_collection() {
            match collection.find(creator_filter, None).await {
                Ok(mut cursor) => {
                    use futures::stream::StreamExt;
                    let mut count = 0;
                    
                    while let Some(result) = cursor.next().await {
                        if let Ok(doc) = result {
                            if let Ok(creator_address) = doc.get_str("address") {
                                if let Ok(addr) = creator_address.parse::<Address>() {
                                    self.malicious_creators.insert(addr);
                                    count += 1;
                                }
                            }
                        }
                    }
                    
                    info!("✅ Loaded {} known malicious creators from database", count);
                }
                Err(e) => {
                    debug!("Could not load malicious creators from DB: {}", e);
                }
            }
        }
        
        Ok(())
    }
    
    /// Analyze token for phishing/scam indicators
    pub fn analyze_token(
        &self,
        address: Address,
        name: &str,
        symbol: &str,
        creator: Address,
        is_verified: bool,
        _age_days: u32,
    ) -> PhishingAnalysis {
        let mut risk_score = 0u8;
        let mut threats = Vec::new();
        let mut recommendations = Vec::new();
        
        // 1. Check if token is in known phishing list
        if self.known_phishing_tokens.contains(&address) {
            risk_score = 100;
            threats.push("Known phishing token".to_string());
            recommendations.push("⚠️ AVOID: Token is on phishing blacklist".to_string());
            
            return PhishingAnalysis {
                is_suspicious: true,
                risk_score,
                threat_level: "Critical".to_string(),
                threat_types: threats,
                recommendations,
                description: format!("CRITICAL: {} ({}) is a known phishing token", name, symbol),
            };
        }
        
        // 2. Check for fake token duplicates
        if let Some(legit_addresses) = self.legitimate_tokens.get(symbol) {
            if !legit_addresses.contains(&address) {
                risk_score += 70;
                threats.push(format!("Fake {} duplicate", symbol));
                recommendations.push(format!(
                    "⚠️ WARNING: {} symbol matches legitimate token but different address", 
                    symbol
                ));
            }
        }
        
        // 3. Check for suspicious patterns in name
        let name_lower = name.to_lowercase();
        let symbol_lower = symbol.to_lowercase();
        
        for pattern in &self.suspicious_patterns {
            if name_lower.contains(pattern) || symbol_lower.contains(pattern) {
                risk_score = risk_score.saturating_add(20);
                threats.push(format!("Suspicious pattern: {}", pattern));
            }
        }
        
        // 4. Check for suspicious creator
        if self.malicious_creators.contains(&creator) {
            risk_score = risk_score.saturating_add(50);
            threats.push("Creator is known scammer".to_string());
            recommendations.push("⚠️ CRITICAL: Token creator is blacklisted".to_string());
        }
        
        // 5. Unverified contract penalty
        if !is_verified {
            risk_score = risk_score.saturating_add(15);
            recommendations.push("Consider verification status".to_string());
        }
        
        // 6. Check for common scam naming patterns
        if Self::has_scam_naming_pattern(name, symbol) {
            risk_score = risk_score.saturating_add(30);
            threats.push("Scam naming pattern detected".to_string());
        }
        
        // Determine threat level
        let threat_level = match risk_score {
            0..=25 => "Low",
            26..=50 => "Medium",
            51..=80 => "High",
            _ => "Critical",
        };
        
        let is_suspicious = risk_score > 30;
        
        PhishingAnalysis {
            is_suspicious,
            risk_score,
            threat_level: threat_level.to_string(),
            threat_types: threats,
            recommendations,
            description: format!("{} ({}) - Risk assessment completed", name, symbol),
        }
    }
    
    /// Check for common scam naming patterns
    fn has_scam_naming_pattern(name: &str, symbol: &str) -> bool {
        let name_lower = name.to_lowercase();
        let symbol_lower = symbol.to_lowercase();
        
        // Pattern 1: Token name/symbol contains URL or domain
        if name_lower.contains(".com") || name_lower.contains(".io") || 
           name_lower.contains("http") || name_lower.contains("www.") {
            return true;
        }
        
        // Pattern 2: Excessive use of emojis or special chars
        let special_chars = name.chars().filter(|c| !c.is_alphanumeric() && !c.is_whitespace()).count();
        if special_chars > 5 {
            return true;
        }
        
        // Pattern 3: All caps with numbers (e.g., "TOKEN2024")
        if symbol_lower.chars().any(|c| c.is_numeric()) && symbol.chars().all(|c| c.is_uppercase() || c.is_numeric()) {
            return true;
        }
        
        // Pattern 4: Very long names (>50 chars) with promotional content
        if name.len() > 50 && (name_lower.contains("join") || name_lower.contains("visit")) {
            return true;
        }
        
        false
    }
    
    /// Add token to phishing blacklist
    pub fn add_to_blacklist(&mut self, address: Address) {
        self.known_phishing_tokens.insert(address);
        info!("🚨 Added token {:#x} to phishing blacklist", address);
    }
    
    /// Add creator to malicious list
    pub fn add_malicious_creator(&mut self, address: Address) {
        self.malicious_creators.insert(address);
        info!("🚨 Added creator {:#x} to malicious list", address);
    }
    
    /// Check if address is blacklisted
    pub fn is_blacklisted(&self, address: &Address) -> bool {
        self.known_phishing_tokens.contains(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_legitimate_token() {
        let detector = PhishingDetector::new();
        let usdt_addr: Address = "0xdac17f958d2ee523a2206206994597c13d831ec7".parse().unwrap();
        let creator: Address = "0x0000000000000000000000000000000000000000".parse().unwrap();
        
        let analysis = detector.analyze_token(
            usdt_addr,
            "Tether USD",
            "USDT",
            creator,
            true,
            1000,
        );
        
        assert!(!analysis.is_suspicious);
        assert!(analysis.risk_score < 30);
    }
    
    #[test]
    fn test_fake_usdt() {
        let detector = PhishingDetector::new();
        let fake_addr: Address = "0x1111111111111111111111111111111111111111".parse().unwrap();
        let creator: Address = "0x0000000000000000000000000000000000000000".parse().unwrap();
        
        let analysis = detector.analyze_token(
            fake_addr,
            "Tether USD",
            "USDT",
            creator,
            false,
            1,
        );
        
        assert!(analysis.is_suspicious);
        assert!(analysis.risk_score >= 70); // Fake duplicate penalty
    }
    
    #[test]
    fn test_suspicious_patterns() {
        let detector = PhishingDetector::new();
        let addr: Address = "0x2222222222222222222222222222222222222222".parse().unwrap();
        let creator: Address = "0x0000000000000000000000000000000000000000".parse().unwrap();
        
        let analysis = detector.analyze_token(
            addr,
            "Free Airdrop Token",
            "FREE",
            creator,
            false,
            1,
        );
        
        assert!(analysis.is_suspicious);
        assert!(!analysis.threat_types.is_empty());
    }
    
    #[test]
    fn test_scam_naming_pattern() {
        assert!(PhishingDetector::has_scam_naming_pattern("Visit www.scam.com", "SCAM"));
        assert!(PhishingDetector::has_scam_naming_pattern("TOKEN2024", "TOKEN2024"));
        assert!(!PhishingDetector::has_scam_naming_pattern("Standard Token", "STD"));
    }
}
