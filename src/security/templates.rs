// 💾 Template Cache
// ==================
// Multi-layer cache for bytecode templates (Memory + MongoDB)

use anyhow::Result;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::types::{BytecodeTemplate, SecurityHints, RiskClassification};
use crate::storage::MongoStorage;

pub struct TemplateCache {
    /// Layer 1: In-memory cache (fast)
    memory_cache: HashMap<String, (BytecodeTemplate, Instant)>,
    /// Layer 2: MongoDB (persistent)
    mongo_storage: Option<MongoStorage>,
    /// TTL for memory cache (default: 30 minutes)
    memory_ttl: Duration,
}

impl TemplateCache {
    pub fn new(mongo_storage: Option<MongoStorage>) -> Self {
        Self {
            memory_cache: HashMap::new(),
            mongo_storage,
            memory_ttl: Duration::from_secs(30 * 60), // 30 minutes
        }
    }
    
    /// Lookup template by bytecode hash
    /// Checks L1 (memory) first, then L2 (MongoDB)
    pub async fn get(&mut self, bytecode_hash: &str) -> Result<Option<BytecodeTemplate>> {
        // L1: Check memory cache
        if let Some((template, cached_at)) = self.memory_cache.get(bytecode_hash) {
            if cached_at.elapsed() < self.memory_ttl {
                tracing::debug!("🎯 Cache HIT (memory): {}", bytecode_hash);
                return Ok(Some(template.clone()));
            } else {
                // Expired, remove from memory
                self.memory_cache.remove(bytecode_hash);
            }
        }
        
        // L2: Check MongoDB
        if let Some(ref storage) = self.mongo_storage {
            if let Some(template) = storage.get_template(bytecode_hash).await? {
                tracing::debug!("🎯 Cache HIT (MongoDB): {}", bytecode_hash);
                
                // Update memory cache
                self.memory_cache.insert(
                    bytecode_hash.to_string(),
                    (template.clone(), Instant::now()),
                );
                
                return Ok(Some(template));
            }
        }
        
        tracing::debug!("❌ Cache MISS: {}", bytecode_hash);
        Ok(None)
    }
    
    /// Store template in cache
    pub async fn put(&mut self, template: BytecodeTemplate) -> Result<()> {
        let hash = template.bytecode_hash.clone();
        
        // L1: Store in memory
        self.memory_cache.insert(
            hash.clone(),
            (template.clone(), Instant::now()),
        );
        
        // L2: Store in MongoDB
        if let Some(ref storage) = self.mongo_storage {
            storage.upsert_template(&template).await?;
        }
        
        tracing::info!("💾 Cached template: {} ({})", hash, template.template_name);
        Ok(())
    }
    
    /// Increment template usage count
    pub async fn increment_usage(&mut self, bytecode_hash: &str, example_token: &str) -> Result<()> {
        if let Some(ref storage) = self.mongo_storage {
            storage.increment_template_count(bytecode_hash, example_token).await?;
        }
        
        Ok(())
    }
    
    /// Create template from security hints
    pub fn from_security_hints(
        bytecode_hash: String,
        hints: &SecurityHints,
        example_token: &str,
    ) -> BytecodeTemplate {
        use chrono::Utc;
        
        BytecodeTemplate {
            bytecode_hash,
            template_name: hints.contract_template.clone().unwrap_or("Unknown".to_string()),
            security_risk_score: hints.security_risk_score,
            risk_level: RiskClassification::from_score(hints.security_risk_score),
            
            // Flags
            has_mint_function: hints.has_mint_function,
            has_pause_function: hints.has_pause_function,
            has_blacklist_function: hints.has_blacklist_function,
            ownership_renounced: hints.ownership_renounced,
            is_proxy: hints.is_proxy,
            is_honeypot: hints.security_risk_score >= 96,
            
            // Functions
            admin_functions: hints.admin_functions.clone(),
            dangerous_functions: Self::extract_dangerous_functions(hints),
            
            // Statistics
            times_seen: 1,
            first_seen_at: Utc::now(),
            last_seen_at: Utc::now(),
            
            // Examples
            example_tokens: vec![example_token.to_string()],
            notes: None,
        }
    }
    
    /// Extract dangerous function names from hints
    fn extract_dangerous_functions(hints: &SecurityHints) -> Vec<String> {
        let mut dangerous = Vec::new();
        
        if hints.has_mint_function {
            dangerous.push("mint(address,uint256)".to_string());
        }
        if hints.has_pause_function {
            dangerous.push("pause()".to_string());
        }
        if hints.has_blacklist_function {
            dangerous.push("blacklist(address)".to_string());
        }
        
        dangerous
    }
    
    /// Clear memory cache
    pub fn clear_memory(&mut self) {
        self.memory_cache.clear();
        tracing::info!("🧹 Memory cache cleared");
    }
    
    /// Get cache statistics
    pub fn stats(&self) -> CacheStats {
        CacheStats {
            memory_entries: self.memory_cache.len(),
            memory_ttl_secs: self.memory_ttl.as_secs(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CacheStats {
    pub memory_entries: usize,
    pub memory_ttl_secs: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;
    use chrono::Utc;
    
    fn create_test_hints() -> SecurityHints {
        SecurityHints {
            contract_template: Some("StandardERC20".to_string()),
            security_risk_score: 30,
            ownership_renounced: true,
            contract_owner: None,
            verified_contract: true,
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
                description: String::new(),
                recommendations: vec![],
            },
            liquidity_analysis: None,
            tax_analysis: None,
            bytecode_analysis_time_ms: 100,
            etherscan_api_time_ms: None,
            total_analysis_time_ms: 150,
        }
    }
    
    #[test]
    fn test_from_security_hints() {
        let hints = create_test_hints();
        let template = TemplateCache::from_security_hints(
            "0xabc123".to_string(),
            &hints,
            "0x1234...",
        );
        
        assert_eq!(template.bytecode_hash, "0xabc123");
        assert_eq!(template.template_name, "StandardERC20");
        assert_eq!(template.security_risk_score, 30);
        assert!(!template.has_mint_function);
    }
    
    #[tokio::test]
    async fn test_memory_cache() {
        let mut cache = TemplateCache::new(None);
        
        let hints = create_test_hints();
        let template = TemplateCache::from_security_hints(
            "0xtest".to_string(),
            &hints,
            "0xtoken",
        );
        
        // Store in cache
        cache.put(template.clone()).await.unwrap();
        
        // Retrieve from memory
        let retrieved = cache.get("0xtest").await.unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().bytecode_hash, "0xtest");
    }
    
    #[test]
    fn test_cache_stats() {
        let cache = TemplateCache::new(None);
        let stats = cache.stats();
        
        assert_eq!(stats.memory_entries, 0);
        assert_eq!(stats.memory_ttl_secs, 30 * 60);
    }
}
