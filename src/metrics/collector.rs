// 📊 Metrics Collector
// ====================
// Collects and aggregates operational metrics

use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tracing::{debug, info};

#[derive(Debug, Clone)]
pub struct MetricsCollector {
    metrics: Arc<RwLock<MetricsData>>,
}

#[derive(Debug, Clone, Default)]
struct MetricsData {
    // Detection metrics
    tokens_detected: u64,
    pairs_created: u64,
    tokens_with_liquidity: u64,
    tokens_without_liquidity: u64,
    
    // Liquidity metrics
    total_liquidity_usd: f64,
    avg_liquidity_usd: f64,
    min_liquidity_usd: f64,
    max_liquidity_usd: f64,
    
    // Security metrics
    tokens_analyzed: u64,
    scams_detected: u64,
    verified_contracts: u64,
    proxies_detected: u64,
    dangerous_functions_count: u64,
    
    // Template metrics
    template_usage: HashMap<String, u64>,
    
    // Creator metrics
    unique_creators: u64,
    repeat_creators: u64,
    flagged_creators: u64,
    
    // Performance metrics
    avg_detection_latency_ms: f64,
    avg_analysis_time_ms: f64,
    total_processing_time_ms: u128,
    
    // Errors
    errors_count: u64,
    warnings_count: u64,
    
    // Timestamps
    started_at: chrono::DateTime<chrono::Utc>,
    last_updated_at: chrono::DateTime<chrono::Utc>,
}

impl MetricsCollector {
    pub fn new() -> Self {
        Self {
            metrics: Arc::new(RwLock::new(MetricsData {
                started_at: chrono::Utc::now(),
                last_updated_at: chrono::Utc::now(),
                ..Default::default()
            })),
        }
    }
    
    /// Record a new token detection
    pub fn record_token_detected(&self, has_liquidity: bool, liquidity_usd: f64) {
        let mut metrics = self.metrics.write().unwrap();
        metrics.tokens_detected += 1;
        metrics.pairs_created += 1;
        
        if has_liquidity {
            metrics.tokens_with_liquidity += 1;
            metrics.total_liquidity_usd += liquidity_usd;
            
            // Update min/max
            if metrics.min_liquidity_usd == 0.0 || liquidity_usd < metrics.min_liquidity_usd {
                metrics.min_liquidity_usd = liquidity_usd;
            }
            if liquidity_usd > metrics.max_liquidity_usd {
                metrics.max_liquidity_usd = liquidity_usd;
            }
            
            // Update average
            metrics.avg_liquidity_usd = metrics.total_liquidity_usd / metrics.tokens_with_liquidity as f64;
        } else {
            metrics.tokens_without_liquidity += 1;
        }
        
        metrics.last_updated_at = chrono::Utc::now();
    }
    
    /// Record security analysis
    pub fn record_security_analysis(
        &self,
        is_scam: bool,
        is_verified: bool,
        is_proxy: bool,
        dangerous_functions: usize,
        template: Option<String>,
        analysis_time_ms: u128,
    ) {
        let mut metrics = self.metrics.write().unwrap();
        metrics.tokens_analyzed += 1;
        
        if is_scam {
            metrics.scams_detected += 1;
        }
        if is_verified {
            metrics.verified_contracts += 1;
        }
        if is_proxy {
            metrics.proxies_detected += 1;
        }
        metrics.dangerous_functions_count += dangerous_functions as u64;
        
        // Record template usage
        if let Some(template_name) = template {
            *metrics.template_usage.entry(template_name).or_insert(0) += 1;
        }
        
        // Update average analysis time
        metrics.total_processing_time_ms += analysis_time_ms;
        metrics.avg_analysis_time_ms = 
            metrics.total_processing_time_ms as f64 / metrics.tokens_analyzed as f64;
        
        metrics.last_updated_at = chrono::Utc::now();
    }
    
    /// Record creator tracking
    pub fn record_creator(&self, is_new: bool, is_flagged: bool) {
        let mut metrics = self.metrics.write().unwrap();
        
        if is_new {
            metrics.unique_creators += 1;
        } else {
            metrics.repeat_creators += 1;
        }
        
        if is_flagged {
            metrics.flagged_creators += 1;
        }
        
        metrics.last_updated_at = chrono::Utc::now();
    }
    
    /// Record detection latency
    pub fn record_latency(&self, latency_ms: u128) {
        let mut metrics = self.metrics.write().unwrap();
        
        // Simple moving average
        let alpha = 0.1; // Weight for new value
        metrics.avg_detection_latency_ms = 
            alpha * latency_ms as f64 + (1.0 - alpha) * metrics.avg_detection_latency_ms;
        
        metrics.last_updated_at = chrono::Utc::now();
    }
    
    /// Record error
    pub fn record_error(&self) {
        let mut metrics = self.metrics.write().unwrap();
        metrics.errors_count += 1;
        metrics.last_updated_at = chrono::Utc::now();
    }
    
    /// Record warning
    pub fn record_warning(&self) {
        let mut metrics = self.metrics.write().unwrap();
        metrics.warnings_count += 1;
        metrics.last_updated_at = chrono::Utc::now();
    }
    
    /// Get current metrics snapshot
    pub fn get_snapshot(&self) -> MetricsSnapshot {
        let metrics = self.metrics.read().unwrap();
        
        MetricsSnapshot {
            // Detection
            tokens_detected: metrics.tokens_detected,
            pairs_created: metrics.pairs_created,
            tokens_with_liquidity: metrics.tokens_with_liquidity,
            tokens_without_liquidity: metrics.tokens_without_liquidity,
            liquidity_ratio: if metrics.tokens_detected > 0 {
                metrics.tokens_with_liquidity as f64 / metrics.tokens_detected as f64
            } else {
                0.0
            },
            
            // Liquidity
            total_liquidity_usd: metrics.total_liquidity_usd,
            avg_liquidity_usd: metrics.avg_liquidity_usd,
            min_liquidity_usd: metrics.min_liquidity_usd,
            max_liquidity_usd: metrics.max_liquidity_usd,
            
            // Security
            tokens_analyzed: metrics.tokens_analyzed,
            scams_detected: metrics.scams_detected,
            scam_ratio: if metrics.tokens_analyzed > 0 {
                metrics.scams_detected as f64 / metrics.tokens_analyzed as f64
            } else {
                0.0
            },
            verified_contracts: metrics.verified_contracts,
            proxies_detected: metrics.proxies_detected,
            dangerous_functions_count: metrics.dangerous_functions_count,
            
            // Templates
            template_usage: metrics.template_usage.clone(),
            most_popular_template: metrics.template_usage.iter()
                .max_by_key(|(_, count)| *count)
                .map(|(name, _)| name.clone()),
            
            // Creators
            unique_creators: metrics.unique_creators,
            repeat_creators: metrics.repeat_creators,
            flagged_creators: metrics.flagged_creators,
            
            // Performance
            avg_detection_latency_ms: metrics.avg_detection_latency_ms,
            avg_analysis_time_ms: metrics.avg_analysis_time_ms,
            
            // Errors
            errors_count: metrics.errors_count,
            warnings_count: metrics.warnings_count,
            
            // Uptime
            uptime_seconds: (chrono::Utc::now() - metrics.started_at).num_seconds() as u64,
            started_at: metrics.started_at,
            last_updated_at: metrics.last_updated_at,
        }
    }
    
    /// Log metrics summary
    pub fn log_summary(&self) {
        let snapshot = self.get_snapshot();
        
        info!("📊 === METRICS SUMMARY ===");
        info!("🔍 Detection: {} tokens detected ({} with liquidity, {:.1}% ratio)", 
            snapshot.tokens_detected,
            snapshot.tokens_with_liquidity,
            snapshot.liquidity_ratio * 100.0
        );
        
        info!("💰 Liquidity: ${:.2} total (avg: ${:.2}, min: ${:.2}, max: ${:.2})",
            snapshot.total_liquidity_usd,
            snapshot.avg_liquidity_usd,
            snapshot.min_liquidity_usd,
            snapshot.max_liquidity_usd
        );
        
        info!("🛡️ Security: {} analyzed, {} scams ({:.1}%), {} verified",
            snapshot.tokens_analyzed,
            snapshot.scams_detected,
            snapshot.scam_ratio * 100.0,
            snapshot.verified_contracts
        );
        
        if let Some(popular_template) = &snapshot.most_popular_template {
            info!("📝 Most popular template: {}", popular_template);
        }
        
        info!("👤 Creators: {} unique, {} repeat, {} flagged",
            snapshot.unique_creators,
            snapshot.repeat_creators,
            snapshot.flagged_creators
        );
        
        info!("⚡ Performance: {:.1}ms detection latency, {:.1}ms analysis time",
            snapshot.avg_detection_latency_ms,
            snapshot.avg_analysis_time_ms
        );
        
        info!("⏱️ Uptime: {}s ({} errors, {} warnings)",
            snapshot.uptime_seconds,
            snapshot.errors_count,
            snapshot.warnings_count
        );
    }
    
    /// Reset metrics (useful for testing)
    pub fn reset(&self) {
        let mut metrics = self.metrics.write().unwrap();
        *metrics = MetricsData {
            started_at: chrono::Utc::now(),
            last_updated_at: chrono::Utc::now(),
            ..Default::default()
        };
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MetricsSnapshot {
    // Detection metrics
    pub tokens_detected: u64,
    pub pairs_created: u64,
    pub tokens_with_liquidity: u64,
    pub tokens_without_liquidity: u64,
    pub liquidity_ratio: f64,
    
    // Liquidity metrics
    pub total_liquidity_usd: f64,
    pub avg_liquidity_usd: f64,
    pub min_liquidity_usd: f64,
    pub max_liquidity_usd: f64,
    
    // Security metrics
    pub tokens_analyzed: u64,
    pub scams_detected: u64,
    pub scam_ratio: f64,
    pub verified_contracts: u64,
    pub proxies_detected: u64,
    pub dangerous_functions_count: u64,
    
    // Template metrics
    pub template_usage: HashMap<String, u64>,
    pub most_popular_template: Option<String>,
    
    // Creator metrics
    pub unique_creators: u64,
    pub repeat_creators: u64,
    pub flagged_creators: u64,
    
    // Performance metrics
    pub avg_detection_latency_ms: f64,
    pub avg_analysis_time_ms: f64,
    
    // Errors
    pub errors_count: u64,
    pub warnings_count: u64,
    
    // Uptime
    pub uptime_seconds: u64,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub last_updated_at: chrono::DateTime<chrono::Utc>,
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_record_token_detected() {
        let collector = MetricsCollector::new();
        
        collector.record_token_detected(true, 10_000.0);
        collector.record_token_detected(true, 20_000.0);
        collector.record_token_detected(false, 0.0);
        
        let snapshot = collector.get_snapshot();
        assert_eq!(snapshot.tokens_detected, 3);
        assert_eq!(snapshot.tokens_with_liquidity, 2);
        assert_eq!(snapshot.tokens_without_liquidity, 1);
        assert_eq!(snapshot.total_liquidity_usd, 30_000.0);
        assert_eq!(snapshot.avg_liquidity_usd, 15_000.0);
    }
    
    #[test]
    fn test_record_security_analysis() {
        let collector = MetricsCollector::new();
        
        collector.record_security_analysis(true, false, false, 3, Some("ERC20".to_string()), 100);
        collector.record_security_analysis(false, true, false, 0, Some("ERC20".to_string()), 200);
        
        let snapshot = collector.get_snapshot();
        assert_eq!(snapshot.tokens_analyzed, 2);
        assert_eq!(snapshot.scams_detected, 1);
        assert_eq!(snapshot.verified_contracts, 1);
        assert_eq!(snapshot.dangerous_functions_count, 3);
        assert_eq!(snapshot.template_usage.get("ERC20"), Some(&2));
    }
}
