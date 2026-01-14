// 💾 MongoDB Storage Layer
// =========================
// Handles all database operations for tokens, templates, and creators

use anyhow::{Context, Result};
use ethers::prelude::Address;
use futures::TryStreamExt;
use mongodb::{
    bson::{doc, Document},
    options::{ClientOptions, IndexOptions, UpdateOptions},
    Client, Collection, Database, IndexModel,
};
use tracing::{info, warn, error};
use serde_json;

use crate::types::{Token, BytecodeTemplate, TokenCreator, DailyMetrics};

#[derive(Clone)]
pub struct MongoStorage {
    db: Database,
    tokens: Collection<Document>,
    bytecode_templates: Collection<Document>,
    token_creators: Collection<Document>,
    daily_metrics: Collection<Document>,
    liquidity_snapshots: Collection<Document>,
}

impl MongoStorage {
    /// Initialize MongoDB connection and collections.
    ///
    /// Creates a new MongoDB storage instance, connects to the database,
    /// and sets up all required collections and indexes.
    ///
    /// # Arguments
    ///
    /// * `uri` - MongoDB connection URI (e.g., "mongodb://localhost:27017")
    /// * `database` - Database name to use
    ///
    /// # Returns
    ///
    /// Returns a new `MongoStorage` instance ready to use.
    ///
    /// # Errors
    ///
    /// Returns an error if connection fails or indexes cannot be created.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use dex_listener::storage::MongoStorage;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let storage = MongoStorage::new("mongodb://localhost:27017", "dex_listener").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn new(uri: &str, database: &str) -> Result<Self> {
        info!("🔌 Connecting to MongoDB at {}", uri);
        
        let client_options = ClientOptions::parse(uri)
            .await
            .context("Failed to parse MongoDB URI")?;
        
        let client = Client::with_options(client_options)
            .context("Failed to create MongoDB client")?;
        
        // Test connection
        client
            .database("admin")
            .run_command(doc! { "ping": 1 }, None)
            .await
            .context("Failed to ping MongoDB")?;
        
        info!("✅ MongoDB connection established");
        
        let db = client.database(database);
        
        let storage = Self {
            tokens: db.collection("tokens"),
            bytecode_templates: db.collection("bytecode_templates"),
            token_creators: db.collection("token_creators"),
            daily_metrics: db.collection("daily_metrics"),
            liquidity_snapshots: db.collection("liquidity_snapshots"),
            db,
        };
        
        // Create indexes
        storage.create_indexes().await?;
        
        Ok(storage)
    }
    
    /// Create all required indexes for optimal query performance.
    ///
    /// Creates indexes on:
    /// - Tokens: chain_id + contract_address (unique), creator, bytecode_hash, security_score
    /// - Bytecode templates: bytecode_hash (unique), template_name, times_seen
    /// - Token creators: address (unique), reputation_score, scam_count
    /// - Daily metrics: date + chain_id (unique)
    ///
    /// # Errors
    ///
    /// Returns an error if index creation fails.
    pub async fn create_indexes(&self) -> Result<()> {
        info!("📊 Creating MongoDB indexes...");
        
        // Tokens indexes
        let tokens_indexes = vec![
            IndexModel::builder()
                .keys(doc! { "chain_id": 1, "contract_address": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
            IndexModel::builder()
                .keys(doc! { "creation.creator": 1 })
                .build(),
            IndexModel::builder()
                .keys(doc! { "creation.bytecode_hash": 1 })
                .build(),
            IndexModel::builder()
                .keys(doc! { "security_hints.security_risk_score": 1 })
                .build(),
            IndexModel::builder()
                .keys(doc! { "detection_timestamp": -1 })
                .build(),
            IndexModel::builder()
                .keys(doc! { "dex_hints.is_tradable": 1, "dex_hints.has_liquidity": 1 })
                .build(),
        ];
        
        self.tokens
            .create_indexes(tokens_indexes, None)
            .await
            .context("Failed to create tokens indexes")?;
        
        // Bytecode templates indexes
        let template_indexes = vec![
            IndexModel::builder()
                .keys(doc! { "bytecode_hash": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
            IndexModel::builder()
                .keys(doc! { "times_seen": -1 })
                .build(),
            IndexModel::builder()
                .keys(doc! { "security_risk_score": 1 })
                .build(),
        ];
        
        self.bytecode_templates
            .create_indexes(template_indexes, None)
            .await
            .context("Failed to create bytecode_templates indexes")?;
        
        // Token creators indexes
        let creator_indexes = vec![
            IndexModel::builder()
                .keys(doc! { "address": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
            IndexModel::builder()
                .keys(doc! { "reputation_score": -1 })
                .build(),
            IndexModel::builder()
                .keys(doc! { "total_tokens_created": -1 })
                .build(),
        ];
        
        self.token_creators
            .create_indexes(creator_indexes, None)
            .await
            .context("Failed to create token_creators indexes")?;
        
        // Daily metrics indexes
        let metrics_indexes = vec![
            IndexModel::builder()
                .keys(doc! { "date": 1, "chain_id": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        ];
        
        self.daily_metrics
            .create_indexes(metrics_indexes, None)
            .await
            .context("Failed to create daily_metrics indexes")?;
        
        info!("✅ All indexes created successfully");
        
        Ok(())
    }
    
    /// Save token with intelligent retry logic (insert new or update existing)
    pub async fn save_token(&self, token: &Token) -> Result<()> {
        const MAX_RETRIES: u32 = 3;
        const RETRY_DELAY_SECS: u64 = 10;
        
        for attempt in 1..=MAX_RETRIES {
            match self.save_token_attempt(token).await {
                Ok(_) => {
                    if attempt > 1 {
                        info!("✅ Token saved successfully on attempt {}", attempt);
                    }
                    return Ok(());
                }
                Err(e) => {
                    warn!("❌ Attempt {} failed to save token: {}", attempt, e);
                    
                    // Check if token already exists in database
                    if let Ok(Some(existing_token)) = self.get_token(token.chain_id, &token.contract_address.to_string()).await {
                        info!("🔍 Token already exists in database, attempting update...");
                        
                        // Check if liquidity has changed
                        let liquidity_changed = self.has_liquidity_changed(&existing_token, token);
                        
                        if liquidity_changed {
                            info!("💧 Liquidity changed, saving snapshot...");
                            if let Err(snapshot_err) = self.save_liquidity_snapshot(&existing_token, token).await {
                                warn!("⚠️ Failed to save liquidity snapshot: {}", snapshot_err);
                            }
                        }
                        
                        // Update existing token
                        match self.update_existing_token(&existing_token, token).await {
                            Ok(_) => {
                                info!("✅ Successfully updated existing token: {} on chain {}", token.contract_address, token.chain_id);
                                return Ok(());
                            }
                            Err(update_err) => {
                                warn!("❌ Failed to update existing token: {}", update_err);
                                if attempt == MAX_RETRIES {
                                    return Err(anyhow::anyhow!("Failed to update existing token after {} attempts: {}", MAX_RETRIES, update_err));
                                }
                            }
                        }
                    } else {
                        // Token doesn't exist, continue with retry
                        if attempt == MAX_RETRIES {
                            // Final attempt failed - log complete token for manual recovery
                            error!("🚨 CRITICAL: Failed to save token after {} attempts", MAX_RETRIES);
                            error!("🚨 TOKEN DATA FOR MANUAL RECOVERY:");
                            error!("🚨 Chain ID: {}", token.chain_id);
                            error!("🚨 Contract Address: {}", token.contract_address);
                            error!("🚨 Token Name: {}", token.token_name);
                            error!("🚨 Token Symbol: {}", token.token_symbol);
                            error!("🚨 Mint: {}", token.mint);
                            error!("🚨 Creator: {}", token.creation.creator);
                            error!("🚨 TX Hash: {}", token.creation.tx_hash);
                            error!("🚨 Liquidity USD: {}", token.dex_hints.total_liquidity_usd);
                            error!("🚨 Security Score: {}", token.security_hints.security_risk_score);
                            error!("🚨 COMPLETE TOKEN JSON:");
                            
                            // Serialize complete token as JSON for manual recovery
                            match serde_json::to_string_pretty(token) {
                                Ok(json) => {
                                    error!("🚨 {}", json);
                                }
                                Err(serialize_err) => {
                                    error!("🚨 Failed to serialize token to JSON: {}", serialize_err);
                                    error!("🚨 Raw token debug: {:?}", token);
                                }
                            }
                            
                            return Err(anyhow::anyhow!("Failed to save token after {} attempts: {}", MAX_RETRIES, e));
                        }
                    }
                    
                    // Wait before retry
                    info!("⏳ Waiting {} seconds before retry {}...", RETRY_DELAY_SECS, attempt + 1);
                    tokio::time::sleep(tokio::time::Duration::from_secs(RETRY_DELAY_SECS)).await;
                }
            }
        }
        
        unreachable!()
    }
    
    /// Single attempt to save token (internal method)
    async fn save_token_attempt(&self, token: &Token) -> Result<()> {
        // 1. Verificar se token já existe
        let existing = self.get_token(token.chain_id, &token.contract_address.to_string()).await?;
        
        if let Some(existing_token) = existing {
            // 2. Token existe: atualizar mantendo mint original
            let mut updated_token = token.clone();
            updated_token.mint = existing_token.mint; // Manter mint original
            
            let filter = doc! {
                "chain_id": token.chain_id as i64,
                "contract_address": token.contract_address.to_string().to_lowercase()
            };
            
            let update = doc! { "$set": mongodb::bson::to_document(&updated_token)? };
            self.tokens.update_one(filter, update, None).await
                .context("Failed to update existing token")?;
            
            info!("📝 Updated existing token: {} on chain {}", token.contract_address, token.chain_id);
        } else {
            // 3. Token não existe: inserir com novo mint
            let doc = mongodb::bson::to_document(token)
                .context("Failed to serialize token for insert")?;
            self.tokens.insert_one(doc, None).await
                .context("Failed to insert new token")?;
            
            info!("✨ Inserted new token: {} on chain {}", token.contract_address, token.chain_id);
        }
        
        Ok(())
    }
    
    /// Check if liquidity has changed between existing and new token
    fn has_liquidity_changed(&self, existing: &Token, new: &Token) -> bool {
        // Compare total liquidity USD with tolerance for floating point precision
        let tolerance = 0.01; // 1 cent tolerance
        let liquidity_diff = (existing.dex_hints.total_liquidity_usd - new.dex_hints.total_liquidity_usd).abs();
        
        liquidity_diff > tolerance
    }
    
    /// Save liquidity snapshot to liquidity_snapshots collection
    async fn save_liquidity_snapshot(&self, existing: &Token, new: &Token) -> Result<()> {
        let snapshot = doc! {
            "token_address": existing.contract_address.to_string().to_lowercase(),
            "chain_id": existing.chain_id as i64,
            "timestamp": chrono::Utc::now(),
            "previous_liquidity_usd": existing.dex_hints.total_liquidity_usd,
            "new_liquidity_usd": new.dex_hints.total_liquidity_usd,
            "liquidity_change_usd": new.dex_hints.total_liquidity_usd - existing.dex_hints.total_liquidity_usd,
            "liquidity_change_percent": if existing.dex_hints.total_liquidity_usd > 0.0 {
                ((new.dex_hints.total_liquidity_usd - existing.dex_hints.total_liquidity_usd) / existing.dex_hints.total_liquidity_usd) * 100.0
            } else {
                0.0
            },
            "token_symbol": existing.token_symbol.clone(),
            "token_name": existing.token_name.clone(),
            "snapshot_type": "liquidity_update"
        };
        
        self.liquidity_snapshots.insert_one(snapshot, None).await
            .context("Failed to save liquidity snapshot")?;
        
        info!("📸 Liquidity snapshot saved for token {}: ${:.2} → ${:.2}", 
            existing.contract_address, 
            existing.dex_hints.total_liquidity_usd,
            new.dex_hints.total_liquidity_usd
        );
        
        Ok(())
    }
    
    /// Update existing token with new data
    async fn update_existing_token(&self, existing: &Token, new: &Token) -> Result<()> {
        // Create updated token preserving original mint
        let mut updated_token = new.clone();
        updated_token.mint = existing.mint.clone(); // Preserve original mint
        
        let filter = doc! {
            "chain_id": existing.chain_id as i64,
            "contract_address": existing.contract_address.to_string().to_lowercase()
        };
        
        let update = doc! { "$set": mongodb::bson::to_document(&updated_token)? };
        
        self.tokens.update_one(filter, update, None).await
            .context("Failed to update existing token")?;
        
        info!("📝 Updated existing token: {} on chain {} (preserved mint: {})", 
            existing.contract_address, 
            existing.chain_id,
            existing.mint
        );
        
        Ok(())
    }
    
    /// Insert or update a token (DEPRECATED - use save_token instead)
    pub async fn upsert_token(&self, token: &Token) -> Result<()> {
        let filter = doc! {
            "chain_id": token.chain_id as i64,
            "contract_address": token.contract_address.to_string().to_lowercase()
        };
        
        // Try field-by-field serialization to find the problematic field
        use mongodb::bson;
        use serde::Serialize;
        
        // Test each major field separately
        match bson::to_bson(&token.chain_id) {
            Err(e) => { error!("❌ Failed to serialize chain_id: {}", e); }
            Ok(_) => {}
        }
        match bson::to_bson(&token.contract_address) {
            Err(e) => { error!("❌ Failed to serialize contract_address: {}", e); }
            Ok(_) => {}
        }
        match bson::to_bson(&token.total_supply) {
            Err(e) => { error!("❌ Failed to serialize total_supply: {}", e); }
            Ok(_) => {}
        }
        match bson::to_bson(&token.creation) {
            Err(e) => { error!("❌ Failed to serialize creation: {}", e); return Err(anyhow::anyhow!("creation field error: {}", e)); }
            Ok(_) => {}
        }
        match bson::to_bson(&token.security_hints) {
            Err(e) => { error!("❌ Failed to serialize security_hints: {}", e); return Err(anyhow::anyhow!("security_hints field error: {}", e)); }
            Ok(_) => {}
        }
        match bson::to_bson(&token.dex_hints) {
            Err(e) => { error!("❌ Failed to serialize dex_hints: {}", e); return Err(anyhow::anyhow!("dex_hints field error: {}", e)); }
            Ok(_) => {}
        }
        
        let token_doc = match mongodb::bson::to_document(token) {
            Ok(doc) => doc,
            Err(e) => {
                error!("❌ Failed to serialize full token to BSON: {}", e);
                return Err(anyhow::anyhow!("Failed to serialize token: {}", e));
            }
        };
        
        let update = doc! { "$set": token_doc };
        
        let options = mongodb::options::UpdateOptions::builder()
            .upsert(true)
            .build();
        
        let result = self.tokens
            .update_one(filter, update, options)
            .await
            .context("Failed to upsert token")?;
        
        if result.matched_count > 0 {
            info!("📝 Updated token: {} on chain {}", token.contract_address, token.chain_id);
        } else {
            info!("✨ Inserted new token: {} on chain {}", token.contract_address, token.chain_id);
        }
        
        Ok(())
    }
    
    /// Get token by address and chain
    pub async fn get_token(&self, chain_id: u64, address: &str) -> Result<Option<Token>> {
        let filter = doc! {
            "chain_id": chain_id as i64,
            "contract_address": address.to_lowercase()
        };
        
        let result = self.tokens
            .find_one(filter, None)
            .await
            .context("Failed to query token")?;
        
        match result {
            Some(doc) => {
                let token: Token = mongodb::bson::from_document(doc)
                    .context("Failed to deserialize token")?;
                Ok(Some(token))
            }
            None => Ok(None),
        }
    }
    
    /// Check if token exists
    pub async fn token_exists(&self, chain_id: u64, address: &str) -> Result<bool> {
        let filter = doc! {
            "chain_id": chain_id as i64,
            "contract_address": address.to_lowercase()
        };
        
        let count = self.tokens
            .count_documents(filter, None)
            .await
            .context("Failed to count tokens")?;
        
        Ok(count > 0)
    }
    
    /// Get token creator by address
    pub async fn get_token_creator(&self, address: Address) -> Result<Option<TokenCreator>> {
        let filter = doc! {
            "address": format!("{:#x}", address).to_lowercase()
        };
        
        let result = self.token_creators
            .find_one(filter, None)
            .await
            .context("Failed to query token creator")?;
        
        match result {
            Some(doc) => {
                let creator: TokenCreator = mongodb::bson::from_document(doc)
                    .context("Failed to deserialize token creator")?;
                Ok(Some(creator))
            }
            None => Ok(None),
        }
    }
    
    /// Upsert token creator
    pub async fn upsert_token_creator(&self, creator: &TokenCreator) -> Result<()> {
        let filter = doc! {
            "address": format!("{:#x}", creator.address).to_lowercase()
        };
        
        let doc = mongodb::bson::to_document(&creator)
            .context("Failed to serialize token creator")?;
        
        let update = doc! {
            "$set": doc
        };
        
        let options = UpdateOptions::builder().upsert(true).build();
        
        self.token_creators
            .update_one(filter, update, options)
            .await
            .context("Failed to upsert token creator")?;
        
        Ok(())
    }
    
    /// Get or create bytecode template
    pub async fn get_template(&self, bytecode_hash: &str) -> Result<Option<BytecodeTemplate>> {
        let filter = doc! { "bytecode_hash": bytecode_hash };
        
        let result = self.bytecode_templates
            .find_one(filter, None)
            .await
            .context("Failed to query template")?;
        
        match result {
            Some(doc) => {
                let template: BytecodeTemplate = mongodb::bson::from_document(doc)
                    .context("Failed to deserialize template")?;
                Ok(Some(template))
            }
            None => Ok(None),
        }
    }
    
    /// Insert or update bytecode template
    pub async fn upsert_template(&self, template: &BytecodeTemplate) -> Result<()> {
        let filter = doc! { "bytecode_hash": &template.bytecode_hash };
        
        let template_doc = mongodb::bson::to_document(template)
            .context("Failed to serialize template")?;
        
        let update = doc! { 
            "$set": template_doc,
            "$inc": { "times_seen": 1 },
            "$currentDate": { "last_seen_at": true }
        };
        
        let options = mongodb::options::UpdateOptions::builder()
            .upsert(true)
            .build();
        
        self.bytecode_templates
            .update_one(filter, update, options)
            .await
            .context("Failed to upsert template")?;
        
        Ok(())
    }
    
    /// Increment template seen count
    pub async fn increment_template_count(&self, bytecode_hash: &str, example_token: &str) -> Result<()> {
        let filter = doc! { "bytecode_hash": bytecode_hash };
        
        let update = doc! {
            "$inc": { "times_seen": 1 },
            "$currentDate": { "last_seen_at": true },
            "$addToSet": { "example_tokens": example_token }
        };
        
        let options = mongodb::options::UpdateOptions::builder()
            .upsert(true)
            .build();
        
        self.bytecode_templates
            .update_one(filter, update, options)
            .await
            .context("Failed to increment template count")?;
        
        Ok(())
    }
    
    /// Get or create token creator
    pub async fn get_creator(&self, address: &str) -> Result<Option<TokenCreator>> {
        let filter = doc! { "address": address.to_lowercase() };
        
        let result = self.token_creators
            .find_one(filter, None)
            .await
            .context("Failed to query creator")?;
        
        match result {
            Some(doc) => {
                let creator: TokenCreator = mongodb::bson::from_document(doc)
                    .context("Failed to deserialize creator")?;
                Ok(Some(creator))
            }
            None => Ok(None),
        }
    }
    
    /// Update token creator stats
    pub async fn update_creator(&self, creator: &TokenCreator) -> Result<()> {
        let filter = doc! { "address": format!("{:#x}", creator.address).to_lowercase() };
        
        let creator_doc = mongodb::bson::to_document(creator)
            .context("Failed to serialize creator")?;
        
        let update = doc! { "$set": creator_doc };
        
        let options = mongodb::options::UpdateOptions::builder()
            .upsert(true)
            .build();
        
        self.token_creators
            .update_one(filter, update, options)
            .await
            .context("Failed to update creator")?;
        
        Ok(())
    }
    
    /// Get tokens collection (for advanced queries)
    pub fn get_tokens_collection(&self) -> &Collection<Document> {
        &self.tokens
    }
    
    /// Get creators collection (for advanced queries)
    pub fn get_creators_collection(&self) -> Result<&Collection<Document>> {
        Ok(&self.token_creators)
    }
    
    /// Get database statistics
    pub async fn get_stats(&self) -> Result<DatabaseStats> {
        let tokens_count = self.tokens.estimated_document_count(None).await?;
        let templates_count = self.bytecode_templates.estimated_document_count(None).await?;
        let creators_count = self.token_creators.estimated_document_count(None).await?;
        
        Ok(DatabaseStats {
            total_tokens: tokens_count,
            total_templates: templates_count,
            total_creators: creators_count,
        })
    }
    
    /// Save daily metrics with retry logic
    pub async fn save_daily_metrics(&self, metrics: &DailyMetrics) -> Result<()> {
        const MAX_RETRIES: u32 = 3;
        const RETRY_DELAY_SECS: u64 = 5;
        
        for attempt in 1..=MAX_RETRIES {
            match self.save_daily_metrics_attempt(metrics).await {
                Ok(_) => {
                    if attempt > 1 {
                        info!("✅ Daily metrics saved successfully on attempt {}", attempt);
                    }
                    return Ok(());
                }
                Err(e) => {
                    warn!("❌ Attempt {} failed to save daily metrics: {}", attempt, e);
                    
                    if attempt == MAX_RETRIES {
                        error!("🚨 CRITICAL: Failed to save daily metrics after {} attempts", MAX_RETRIES);
                        error!("🚨 METRICS DATA FOR MANUAL RECOVERY:");
                        error!("🚨 Chain ID: {}", metrics.chain_id);
                        error!("🚨 Date: {}", metrics.date);
                        error!("🚨 Tokens Detected: {}", metrics.tokens_detected);
                        error!("🚨 Tokens With Liquidity: {}", metrics.tokens_with_liquidity);
                        error!("🚨 Total Liquidity USD: {}", metrics.total_liquidity_detected_usd);
                        
                        return Err(anyhow::anyhow!("Failed to save daily metrics after {} attempts: {}", MAX_RETRIES, e));
                    }
                    
                    // Wait before retry
                    info!("⏳ Waiting {} seconds before retry {}...", RETRY_DELAY_SECS, attempt + 1);
                    tokio::time::sleep(tokio::time::Duration::from_secs(RETRY_DELAY_SECS)).await;
                }
            }
        }
        
        unreachable!()
    }
    
    /// Single attempt to save daily metrics (internal method)
    async fn save_daily_metrics_attempt(&self, metrics: &DailyMetrics) -> Result<()> {
        use tracing::{debug, error};
        
        debug!("📊 Attempting to save daily metrics for chain {}", metrics.chain_id);
        
        let filter = doc! {
            "chain_id": metrics.chain_id as i64,
            "date": metrics.date.to_rfc3339()
        };
        
        debug!("Filter: chain_id={}, date={}", metrics.chain_id, metrics.date.to_rfc3339());
        
        // Try to serialize with detailed error
        let doc = match mongodb::bson::to_document(&metrics) {
            Ok(d) => {
                debug!("✅ Metrics serialized successfully, {} fields", d.len());
                d
            }
            Err(e) => {
                error!("❌ SERIALIZATION FAILED: {}", e);
                error!("Metrics data: chain_id={}, date={}, tokens_detected={}", 
                    metrics.chain_id, 
                    metrics.date,
                    metrics.tokens_detected
                );
                error!("Top templates count: {}", metrics.top_templates.len());
                error!("Pairs by factory count: {}", metrics.pairs_by_factory.len());
                return Err(anyhow::anyhow!("Failed to serialize daily metrics: {}", e));
            }
        };
        
        let update = doc! { "$set": doc };
        let options = UpdateOptions::builder().upsert(true).build();
        
        debug!("🔄 Attempting MongoDB update_one...");
        
        match self.daily_metrics.update_one(filter.clone(), update, options).await {
            Ok(result) => {
                debug!("✅ Daily metrics saved: matched={}, modified={}, upserted={:?}", 
                    result.matched_count, 
                    result.modified_count, 
                    result.upserted_id
                );
                Ok(())
            }
            Err(e) => {
                error!("❌ MongoDB update_one FAILED: {}", e);
                error!("Error type: {:?}", e);
                error!("Filter used: {:?}", filter);
                Err(anyhow::anyhow!("Failed to update daily metrics in MongoDB: {}", e))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct DatabaseStats {
    pub total_tokens: u64,
    pub total_templates: u64,
    pub total_creators: u64,
}
