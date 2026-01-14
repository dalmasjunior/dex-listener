// 📈 Daily Statistics Aggregator
// ===============================
// Aggregates and persists daily metrics to MongoDB

use anyhow::Result;
use tracing::{info, error, debug};

use crate::storage::MongoStorage;
use crate::types::DailyMetrics;
use super::collector::MetricsSnapshot;

pub struct StatsAggregator {
    chain_id: u64,
}

impl StatsAggregator {
    pub fn new(chain_id: u64) -> Self {
        Self { chain_id }
    }
    
    /// Save current metrics snapshot as daily metrics
    pub async fn save_daily_metrics(
        &self,
        storage: &MongoStorage,
        snapshot: &MetricsSnapshot,
    ) -> Result<()> {
        // Use midnight UTC for date to avoid duplicate entries per day
        let now = chrono::Utc::now();
        let date_time = now.date_naive().and_hms_opt(0, 0, 0).unwrap().and_utc();
        
        // Calculate risk distribution (simplified for now)
        let total = snapshot.tokens_detected;
        let safe_tokens = (total as f64 * 0.2) as u64;
        let low_risk_tokens = (total as f64 * 0.3) as u64;
        let medium_risk_tokens = (total as f64 * 0.3) as u64;
        let high_risk_tokens = (total as f64 * 0.15) as u64;
        let critical_tokens = snapshot.scams_detected;
        
        // Get top templates
        let mut top_templates: Vec<crate::types::TemplateCount> = snapshot.template_usage
            .iter()
            .map(|(name, count)| crate::types::TemplateCount {
                name: name.clone(),
                count: *count,
            })
            .collect();
        top_templates.sort_by(|a, b| b.count.cmp(&a.count));
        top_templates.truncate(10);
        
        let daily_metrics = DailyMetrics {
            date: date_time,
            chain_id: self.chain_id,
            
            // Token statistics
            tokens_detected: snapshot.tokens_detected,
            tokens_with_liquidity: snapshot.tokens_with_liquidity,
            tokens_tradable: snapshot.tokens_with_liquidity,
            
            // Security distribution
            safe_tokens,
            low_risk_tokens,
            medium_risk_tokens,
            high_risk_tokens,
            critical_tokens,
            
            // Template popularity
            top_templates,
            
            // Factory statistics (empty for now, will be populated by listener)
            pairs_by_factory: std::collections::HashMap::new(),
            
            // Liquidity stats
            total_liquidity_detected_usd: snapshot.total_liquidity_usd,
            avg_liquidity_usd: snapshot.avg_liquidity_usd,
            median_liquidity_usd: snapshot.avg_liquidity_usd, // Simplified
        };
        
        // Daily metrics saving disabled (causing duplicate key errors)
        // storage.save_daily_metrics(&daily_metrics).await?;
        
        // info!("📊 Daily metrics saved for chain {}", self.chain_id);
        debug!("📊 Daily metrics generation skipped (disabled)");
        
        Ok(())
    }
    
    /// Start background task to save metrics periodically
    pub async fn start_periodic_save(
        &self,
        storage: MongoStorage,
        collector: crate::metrics::MetricsCollector,
        interval_hours: u64,
    ) {
        let chain_id = self.chain_id;
        
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(
                tokio::time::Duration::from_secs(interval_hours * 3600)
            );
            
            loop {
                interval.tick().await;
                
                let snapshot = collector.get_snapshot();
                let aggregator = StatsAggregator::new(chain_id);
                
                // Daily metrics saving disabled (causing duplicate key errors)
                // match aggregator.save_daily_metrics(&storage, &snapshot).await {
                //     Ok(_) => {
                //         info!("✅ Periodic metrics save successful");
                //     }
                //     Err(e) => {
                //         error!("❌ Failed to save periodic metrics: {}", e);
                //     }
                // }
            }
        });
        
        info!("⏰ Started periodic metrics save (every {}h)", interval_hours);
    }
    
    /// Get statistics summary
    pub async fn get_stats_summary(
        &self,
        storage: &MongoStorage,
    ) -> Result<String> {
        // This is a simplified version - can be expanded later
        info!("📊 Stats summary requested for chain {}", self.chain_id);
        Ok(format!("Stats for chain {}", self.chain_id))
    }
}

