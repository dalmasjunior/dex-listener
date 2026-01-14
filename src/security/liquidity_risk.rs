// 💧 Liquidity Risk Analyzer
// ============================
// Analyzes LP token concentration and lock status to assess rugpull risk

use anyhow::{Context, Result};
use ethers::prelude::*;
use ethers::utils::keccak256;
use std::sync::Arc;
use std::collections::HashMap;
use std::str::FromStr;
use tracing::{info, debug, warn};

use crate::types::{LiquidityRiskAnalysis, LiquidityStatus};
use ethers::types::{Address, U256, Bytes};

// Signatures to try for unlock time detection
const UNLOCK_SIGS: &[&str] = &[
    "unlockTime()",
    "unlock_time()",
    "lockedUntil()",
    "releaseTime()",
    "getUnlockTime()",
    "getUnlockTimestamp()",
    "unlockTimestamp()",
    "unlockAt()",
    "unlockAtTimestamp()",
    "lockExpiry()",
    "end()",
];

// Signatures to detect multisig/owners
const OWNERS_SIGS: &[&str] = &[
    "getOwners()",
    "owners()",
    "getOwnersAddresses()",
];

#[derive(serde::Deserialize, Debug)]
struct LockerConfig {
    lockers: Vec<LockerInfo>,
}

#[derive(serde::Deserialize, Debug, Clone)]
struct LockerInfo {
    name: String,
    chain: String,
    contract: String,
    source: String,
}

pub struct LiquidityRiskAnalyzer {
    provider: Arc<Provider<Http>>,
    known_lockers: HashMap<String, Vec<Address>>, // chain -> list of locker addresses
    chain_id: u64,
}

impl LiquidityRiskAnalyzer {
    pub fn new(provider: Arc<Provider<Http>>) -> Self {
        // Load known lockers from JSON file
        let known_lockers = Self::load_known_lockers().unwrap_or_default();
        let chain_id = 0; // Will be set when needed
        
        Self {
            provider,
            known_lockers,
            chain_id,
        }
    }
    
    /// Load known lockers from lockers.json file
    fn load_known_lockers() -> Result<HashMap<String, Vec<Address>>> {
        // lockers.json is in src/ directory (same level as security/)
        let json_str = include_str!("../lockers.json");
        let config: LockerConfig = serde_json::from_str(json_str)
            .context("Failed to parse lockers.json")?;
        
        let mut lockers_by_chain: HashMap<String, Vec<Address>> = HashMap::new();
        
        for locker in config.lockers {
            if let Ok(addr) = Address::from_str(&locker.contract) {
                lockers_by_chain
                    .entry(locker.chain.clone())
                    .or_insert_with(Vec::new)
                    .push(addr);
            }
        }
        
        Ok(lockers_by_chain)
    }
    
    /// Set chain ID for filtering lockers
    pub fn with_chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = chain_id;
        self
    }
    
    /// Get chain name from chain ID
    fn get_chain_name(chain_id: u64) -> &'static str {
        match chain_id {
            1 => "ethereum",
            56 => "bsc",
            137 => "polygon",
            42161 => "arbitrum",
            10 => "optimism",
            _ => "multichain",
        }
    }

    /// Analyze liquidity risk for a pair
    /// 
    /// Parameters:
    /// - pair_address: The LP pair contract address
    /// - largest_holder: Address of the largest LP token holder
    /// - largest_holder_percentage: Percentage of LP tokens held by largest holder
    /// - holder_count: Total number of LP token holders
    /// - contract_owner: Address of the token contract owner (if any)
    /// - creator: Address of the token creator
    pub async fn analyze_liquidity_risk(
        &self,
        pair_address: Address,
        largest_holder: Option<Address>,
        largest_holder_percentage: f64,
        holder_count: u32,
        contract_owner: Option<Address>,
        creator: Address,
    ) -> Result<LiquidityRiskAnalysis> {
        debug!("💧 Analyzing liquidity risk for pair {:#x}", pair_address);

        // Check LP status (locked/burned/unlocked)
        let lp_status = self.check_lp_status(pair_address, largest_holder).await?;

        // Determine if owner/creator is the largest holder
        // CRITICAL: If ownership is renounced, there is no owner, only creator
        // Skip if creator is zero address (detection failed)
        let has_active_owner = contract_owner.is_some();
        let owner_address = if has_active_owner {
            // Use contract owner if available (ownership not renounced)
            contract_owner.unwrap()
        } else if creator != Address::zero() {
            // No owner, but we have creator - use creator for LP analysis
            creator
        } else {
            // Both owner and creator are unknown
            Address::zero()
        };
        
        // If both creator and owner are zero, we can't determine owner LP
        let owner_is_valid = owner_address != Address::zero();
        
        // owner_is_largest_holder should only be true if there's an ACTIVE owner
        // If ownership was renounced, it's the creator who has LP, not the owner
        let owner_is_largest_holder = if owner_is_valid && has_active_owner {
            // Only check if there's an active owner (ownership not renounced)
            largest_holder
                .map(|lh| lh == owner_address)
                .unwrap_or(false)
        } else {
            // No active owner (ownership renounced or no owner detected)
            false
        };

        // Calculate owner's LP percentage - ALWAYS calculate, even if not largest holder
        // BUT skip if owner address is zero (creator detection failed)
        let owner_lp_percentage = if !owner_is_valid {
            // Creator/owner detection failed, can't calculate
            0.0
        } else if owner_is_largest_holder {
            largest_holder_percentage
        } else {
            // Owner is not the largest holder, but we still need to check their balance
            // This is critical because even a small % can be dangerous
            match self.calculate_owner_lp_percentage(pair_address, owner_address).await {
                Ok(percentage) => percentage,
                Err(e) => {
                    warn!("Failed to calculate owner LP percentage: {}, assuming 0%", e);
                    0.0
                }
            }
        };

        // Calculate liquidity risk score based on concentration and status
        let liquidity_risk_score = Self::calculate_liquidity_risk_score(
            owner_lp_percentage,
            largest_holder_percentage,
            &lp_status,
            owner_is_largest_holder,
            owner_is_valid && contract_owner.is_some() && !owner_is_largest_holder, // owner exists but not renounced
        );

        Ok(LiquidityRiskAnalysis {
            largest_holder,
            largest_holder_percentage,
            owner_is_largest_holder,
            owner_lp_percentage,
            lp_status,
            liquidity_risk_score,
            holder_count,
        })
    }

    /// Check if LP tokens are locked, burned, or unlocked
    async fn check_lp_status(
        &self,
        pair_address: Address,
        largest_holder: Option<Address>,
    ) -> Result<LiquidityStatus> {
        // Get LP token total supply
        let pair = UniswapV2Pair::new(pair_address, self.provider.clone());
        
        let total_supply = match pair.total_supply().await {
            Ok(supply) => supply,
            Err(e) => {
                warn!("Failed to get LP total supply: {}", e);
                return Ok(LiquidityStatus::Unknown);
            }
        };

        // Check if LP tokens are burned (sent to zero address or dead address)
        let zero_address = Address::zero();
        let dead_address: Address = "0x000000000000000000000000000000000000dead".parse()
            .unwrap_or(Address::zero());
        
        // Check zero address balance
        let zero_balance = self.get_lp_balance(pair_address, zero_address).await?;
        // Check dead address balance
        let dead_balance = if dead_address != Address::zero() {
            self.get_lp_balance(pair_address, dead_address).await?
        } else {
            U256::zero()
        };
        
        // Total burned = zero + dead
        let total_burned = zero_balance + dead_balance;
        
        if total_burned > U256::from(0) {
            let burned_percentage = if total_supply > U256::zero() {
                (total_burned.as_u128() as f64 / total_supply.as_u128() as f64) * 100.0
            } else {
                0.0
            };
            if burned_percentage > 90.0 {
                debug!("🔥 LP tokens are burned ({:.2}%) - zero: {:.2}%, dead: {:.2}%", 
                    burned_percentage,
                    if total_supply > U256::zero() { (zero_balance.as_u128() as f64 / total_supply.as_u128() as f64) * 100.0 } else { 0.0 },
                    if total_supply > U256::zero() { (dead_balance.as_u128() as f64 / total_supply.as_u128() as f64) * 100.0 } else { 0.0 }
                );
                return Ok(LiquidityStatus::Burned);
            }
        }
        
        // Also check if largest holder is a burn address
        if let Some(holder) = largest_holder {
            if holder == zero_address || holder == dead_address {
                // Largest holder is a burn address - LP is burned
                debug!("🔥 Largest LP holder is burn address ({:#x}) - LP is burned", holder);
                return Ok(LiquidityStatus::Burned);
            }
        }

        // Check if largest holder is a known locker
        if let Some(holder) = largest_holder {
            // Check if holder is in known lockers list
            let chain_name = Self::get_chain_name(self.chain_id);
            let is_known = self.known_lockers
                .get(chain_name)
                .map(|lockers| lockers.contains(&holder))
                .unwrap_or(false)
                || self.known_lockers
                    .get("multichain")
                    .map(|lockers| lockers.contains(&holder))
                    .unwrap_or(false);
            
            if is_known {
                debug!("🔒 Largest holder is a known locker: {:#x}", holder);
                // Try to get unlock time
                if let Some(unlock_ts) = self.get_unlock_time(holder).await? {
                    return Ok(LiquidityStatus::Locked {
                        locker_address: format!("{:#x}", holder),
                        unlock_timestamp: Some(unlock_ts.as_u64()),
                    });
                } else {
                    // Known locker but no unlock time (might be multisig or indefinite lock)
                    return Ok(LiquidityStatus::Locked {
                        locker_address: format!("{:#x}", holder),
                        unlock_timestamp: None,
                    });
                }
            }
            
            // Check if holder is a locker contract (heuristic detection)
            if self.is_known_locker(holder).await? {
                debug!("🔒 Largest holder detected as locker contract: {:#x}", holder);
                if let Some(unlock_ts) = self.get_unlock_time(holder).await? {
                    return Ok(LiquidityStatus::Locked {
                        locker_address: format!("{:#x}", holder),
                        unlock_timestamp: Some(unlock_ts.as_u64()),
                    });
                } else {
                    return Ok(LiquidityStatus::Locked {
                        locker_address: format!("{:#x}", holder),
                        unlock_timestamp: None,
                    });
                }
            }
        }

        // If we can't determine locked status, assume unlocked
        Ok(LiquidityStatus::Unlocked)
    }
    
    /// Check if an address is a contract
    async fn is_contract(&self, target: Address) -> Result<bool> {
        let code = self.provider.get_code(target, None).await?;
        Ok(!code.as_ref().is_empty())
    }
    
    /// Try to call a function that returns uint256
    async fn try_call_uint(&self, target: Address, signature: &str) -> Result<Option<U256>> {
        let selector = &keccak256(signature.as_bytes())[0..4];
        let data = Bytes::from(selector.to_vec());
        
        let tx = ethers::types::transaction::eip2718::TypedTransaction::Legacy(
            ethers::types::TransactionRequest {
                to: Some(target.into()),
                data: Some(data),
                ..Default::default()
            }
        );
        
        match self.provider.call(&tx, None).await {
            Ok(raw) => {
                let raw_bytes = raw.to_vec();
                if raw_bytes.len() >= 32 {
                    let mut buf = [0u8; 32];
                    buf.copy_from_slice(&raw_bytes[0..32]);
                    let value = U256::from_big_endian(&buf);
                    if value != U256::zero() {
                        return Ok(Some(value));
                    }
                }
                Ok(None)
            }
            Err(_) => Ok(None),
        }
    }
    
    /// Try to detect if contract has owners (multisig)
    async fn try_has_owners(&self, target: Address) -> Result<bool> {
        for sig in OWNERS_SIGS {
            let selector = &keccak256(sig.as_bytes())[0..4];
            let data = Bytes::from(selector.to_vec());
            
            let tx = ethers::types::transaction::eip2718::TypedTransaction::Legacy(
                ethers::types::TransactionRequest {
                    to: Some(target.into()),
                    data: Some(data),
                    ..Default::default()
                }
            );
            
            if let Ok(raw) = self.provider.call(&tx, None).await {
                if !raw.to_vec().is_empty() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    
    /// Get unlock time from a locker contract (tries multiple signatures)
    async fn get_unlock_time(&self, target: Address) -> Result<Option<U256>> {
        if !self.is_contract(target).await? {
            return Ok(None);
        }
        
        for sig in UNLOCK_SIGS {
            if let Some(v) = self.try_call_uint(target, sig).await? {
                if v != U256::zero() {
                    debug!("✅ Found unlock time via {}: {}", sig, v);
                    return Ok(Some(v));
                }
            }
        }
        
        Ok(None)
    }
    
    /// Check if address is a known locker (contract + unlockTime detected OR owners detected)
    async fn is_known_locker(&self, target: Address) -> Result<bool> {
        if !self.is_contract(target).await? {
            return Ok(false);
        }
        
        // Check if has unlock time
        if self.get_unlock_time(target).await?.is_some() {
            return Ok(true);
        }
        
        // Check if has owners (multisig/locker)
        if self.try_has_owners(target).await? {
            return Ok(true);
        }
        
        Ok(false)
    }

    /// Calculate owner's LP percentage even when not the largest holder
    async fn calculate_owner_lp_percentage(
        &self,
        pair_address: Address,
        owner_address: Address,
    ) -> Result<f64> {
        // Get owner's LP balance
        let owner_balance = self.get_lp_balance(pair_address, owner_address).await?;
        
        // Get total supply
        let pair = UniswapV2Pair::new(pair_address, self.provider.clone());
        let total_supply = match pair.total_supply().await {
            Ok(supply) => supply,
            Err(e) => {
                return Err(anyhow::anyhow!("Failed to get LP total supply: {}", e));
            }
        };
        
        if total_supply == U256::zero() {
            return Ok(0.0);
        }
        
        // Calculate percentage: (owner_balance * 10000) / total_supply
        let percentage = if owner_balance > U256::zero() {
            let numerator = owner_balance * U256::from(10000);
            let result = numerator / total_supply;
            result.as_u64() as f64 / 100.0 // Convert to percentage
        } else {
            0.0
        };
        
        debug!("💧 Owner {:#x} holds {:.2}% of LP tokens", owner_address, percentage);
        Ok(percentage)
    }
    
    /// Get LP token balance for an address
    async fn get_lp_balance(&self, pair_address: Address, holder: Address) -> Result<U256> {
        // LP token is the pair contract itself (ERC20)
        // We need to call balanceOf(holder) on the pair contract
        use ethers::abi::{Function, Param, ParamType, StateMutability, Token as AbiToken};
        
        let balance_of_function = Function {
            name: "balanceOf".to_string(),
            inputs: vec![Param {
                name: "account".to_string(),
                kind: ParamType::Address,
                internal_type: None,
            }],
            outputs: vec![Param {
                name: String::new(),
                kind: ParamType::Uint(256),
                internal_type: None,
            }],
            constant: None,
            state_mutability: StateMutability::View,
        };

        match self.provider.call(
            &ethers::types::transaction::eip2718::TypedTransaction::Legacy(
                ethers::types::TransactionRequest {
                    to: Some(pair_address.into()),
                    data: Some(balance_of_function.encode_input(&[AbiToken::Address(holder)]).unwrap().into()),
                    ..Default::default()
                }
            ),
            None,
        ).await {
            Ok(result) => {
                let result_vec: Vec<u8> = result.to_vec();
                if let Ok(tokens) = balance_of_function.decode_output(&result_vec) {
                    if let Some(AbiToken::Uint(balance)) = tokens.first() {
                        return Ok(*balance);
                    }
                }
                Ok(U256::zero())
            }
            Err(_) => Ok(U256::zero()),
        }
    }

    /// Calculate liquidity risk score (0-100)
    /// Higher score = higher risk
    fn calculate_liquidity_risk_score(
        owner_lp_percentage: f64,
        largest_holder_percentage: f64,
        lp_status: &LiquidityStatus,
        owner_is_largest_holder: bool,
        owner_not_renounced: bool,
    ) -> u8 {
        let mut risk_score = 0u32;

        // Risk based on owner/creator's LP percentage
        // If owner is largest holder AND ownership not renounced = maximum risk
        if owner_is_largest_holder && owner_not_renounced {
            // Maximum risk scenario: Active owner controls 100% of LP
            risk_score = 100;
            info!("🚨 CRITICAL: Owner is largest LP holder and ownership not renounced!");
        } else if !owner_not_renounced && owner_lp_percentage >= 100.0 {
            // Ownership renounced BUT creator still has 100% LP = still maximum risk
            // Creator can't control contract but can still rug by removing LP
            risk_score = 100;
            warn!("🚨 CRITICAL: Ownership renounced but creator has 100% LP - can still rug!");
        } else if owner_lp_percentage > 50.0 {
            // Owner controls >50% of LP
            risk_score = 90;
            info!("🚨 EXTREME RISK: Owner controls {:.2}% of LP", owner_lp_percentage);
        } else if owner_lp_percentage > 25.0 {
            // Owner controls >25% of LP
            risk_score = 70;
            info!("⚠️ HIGH RISK: Owner controls {:.2}% of LP", owner_lp_percentage);
        } else if owner_lp_percentage > 10.0 {
            // Owner controls >10% of LP
            risk_score = 50;
            info!("⚠️ MODERATE RISK: Owner controls {:.2}% of LP", owner_lp_percentage);
        } else if owner_lp_percentage > 5.0 {
            // Owner controls >5% of LP
            risk_score = 35;
            debug!("⚠️ MODERATE RISK: Owner controls {:.2}% of LP", owner_lp_percentage);
        } else if owner_lp_percentage > 0.0 {
            // Owner has some LP but <5%
            risk_score = 20;
        }

        // Additional risk if largest holder (even if not owner) has high concentration
        // This is CRITICAL - even if owner doesn't control LP, someone else does!
        if largest_holder_percentage >= 100.0 {
            // 100% concentration = EXTREME RISK (can rug at any moment)
            risk_score = 100;
            warn!("🚨 CRITICAL: 100% of LP held by single address - MAXIMUM RISK!");
        } else if largest_holder_percentage > 80.0 {
            // >80% concentration = VERY HIGH RISK
            risk_score = risk_score.max(90);
            warn!("🚨 EXTREME RISK: {:.2}% of LP held by single address", largest_holder_percentage);
        } else if largest_holder_percentage > 50.0 {
            // >50% concentration = HIGH RISK
            risk_score = risk_score.max(70);
            warn!("⚠️ HIGH RISK: {:.2}% of LP held by single address", largest_holder_percentage);
        } else if largest_holder_percentage > 25.0 {
            // >25% concentration = MODERATE-HIGH RISK
            risk_score = risk_score.max(50);
            debug!("⚠️ MODERATE RISK: {:.2}% of LP held by single address", largest_holder_percentage);
        }

        // Adjust risk based on LP status
        match lp_status {
            LiquidityStatus::Burned => {
                // LP burned = very safe, reduce risk significantly
                // BUT: if largest holder has 100% and it's burned, that's actually safe
                // However, if owner has LP and it's not burned, still risky
                if largest_holder_percentage >= 100.0 {
                    // 100% burned = very safe (can't rug)
                    risk_score = 0;
                    info!("✅ LP is 100% burned - ZERO RISK (cannot rug)");
                } else {
                    // Partially burned, reduce risk
                    risk_score = risk_score.saturating_sub(30).max(0);
                    debug!("✅ LP partially burned - reducing risk");
                }
            }
            LiquidityStatus::Locked { unlock_timestamp: Some(ts), .. } => {
                // LP locked with known unlock time
                // Check if lock expires soon (within 30 days)
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let days_until_unlock = (ts.saturating_sub(now)) / 86400;
                
                if days_until_unlock > 30 {
                    // Locked for >30 days, reduce risk
                    risk_score = risk_score.saturating_sub(20).max(0);
                    debug!("🔒 LP locked for {} days - reducing risk", days_until_unlock);
                } else if days_until_unlock > 0 {
                    // Lock expires soon, moderate reduction
                    risk_score = risk_score.saturating_sub(10).max(0);
                    warn!("⚠️ LP lock expires in {} days", days_until_unlock);
                }
            }
            LiquidityStatus::Locked { unlock_timestamp: None, .. } => {
                // Locked indefinitely, reduce risk
                risk_score = risk_score.saturating_sub(25).max(0);
                debug!("🔒 LP locked indefinitely - reducing risk");
            }
            LiquidityStatus::Unlocked => {
                // Unlocked = full risk (no reduction)
                // BUT if largest holder has high concentration AND unlocked = EXTREME RISK
                if largest_holder_percentage >= 100.0 {
                    risk_score = 100; // Maximum risk - can rug immediately
                    warn!("🚨 CRITICAL: 100% LP unlocked and held by single address - IMMEDIATE RUG RISK!");
                } else if largest_holder_percentage > 50.0 {
                    // High concentration + unlocked = increase risk
                    risk_score = risk_score.max(85);
                    warn!("🚨 EXTREME RISK: {:.2}% LP unlocked and held by single address", largest_holder_percentage);
                }
            }
            LiquidityStatus::Unknown => {
                // Unknown status = assume worst case (no reduction)
            }
        }

        risk_score.min(100) as u8
    }
}

// Minimal pair ABI for totalSupply
abigen!(
    UniswapV2Pair,
    r#"[
        function totalSupply() external view returns (uint256)
    ]"#
);

