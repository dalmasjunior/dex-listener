// 🔐 Security Analyzer
// ====================
// Main security analysis orchestrator

use anyhow::{Context, Result};
use ethers::prelude::*;
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, debug, warn};

use crate::types::{SecurityHints, AdminFunction, PhishingAnalysis};
use super::{BytecodeAnalyzer, SecurityScorer, PhishingDetector, EtherscanClient};
use super::bytecode::selectors;

/// Main security analysis orchestrator.
///
/// Performs comprehensive security analysis on tokens including:
/// - Bytecode analysis for dangerous functions
/// - Contract verification via Etherscan
/// - Phishing detection
/// - Security risk scoring
///
/// # Example
///
/// ```no_run
/// use dex_listener::security::SecurityAnalyzer;
/// use ethers::providers::Provider;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let provider = Provider::try_from("https://...")?;
/// let analyzer = SecurityAnalyzer::new(provider, Some("api_key".to_string()), "ethereum");
/// let hints = analyzer.analyze_token(address, "Token", "TKN", creator).await?;
/// # Ok(())
/// # }
/// ```
pub struct SecurityAnalyzer {
    bytecode_analyzer: BytecodeAnalyzer,
    phishing_detector: PhishingDetector,
    etherscan_client: Option<EtherscanClient>,
    http_provider: Arc<Provider<Http>>,
}

impl SecurityAnalyzer {
    pub fn new(provider: Provider<Http>, etherscan_key: Option<String>, chain: &str) -> Self {
        let etherscan_client = etherscan_key.map(|key| EtherscanClient::new(key, chain));
        let provider_arc = Arc::new(provider.clone());
        
        Self {
            bytecode_analyzer: BytecodeAnalyzer::new(provider),
            phishing_detector: PhishingDetector::new(),
            etherscan_client,
            http_provider: provider_arc,
        }
    }
    
    /// Perform complete security analysis on a token.
    ///
    /// This method performs a comprehensive security analysis including:
    /// - Bytecode fetching and hashing
    /// - Detection of dangerous functions (mint, pause, blacklist)
    /// - Proxy contract detection
    /// - Admin function extraction
    /// - Contract verification (if Etherscan API key provided)
    /// - Phishing analysis
    /// - Security risk scoring
    ///
    /// # Arguments
    ///
    /// * `address` - The token contract address
    /// * `name` - Token name
    /// * `symbol` - Token symbol
    /// * `creator` - Address that created the token
    ///
    /// # Returns
    ///
    /// Returns [`SecurityHints`] containing all security analysis results.
    ///
    /// # Errors
    ///
    /// Returns an error if bytecode cannot be fetched or analysis fails.
    pub async fn analyze_token(
        &self,
        address: Address,
        name: &str,
        symbol: &str,
        creator: Address,
    ) -> Result<SecurityHints> {
        let start = Instant::now();
        
        info!("🔒 Starting security analysis for {} ({})", name, symbol);
        
        // 1. Fetch and analyze bytecode
        let (bytecode, bytecode_hash) = self.bytecode_analyzer
            .fetch_and_hash(address)
            .await
            .context("Failed to fetch bytecode")?;
        
        debug!("📊 Bytecode hash: {}", bytecode_hash);
        let bytecode_time = start.elapsed().as_millis() as u64;
        
        // 2. Analyze bytecode for dangerous functions
        let (has_mint, has_pause, has_blacklist) = Self::detect_dangerous_functions(&bytecode);
        
        // 3. Check if proxy
        let is_proxy = BytecodeAnalyzer::is_proxy_like(&bytecode);
        
        // 4. Extract admin functions
        let admin_functions = Self::extract_admin_functions(&bytecode);
        
        // 5. Check contract verification (optional if Etherscan key provided)
        let mut verified_contract = false;
        let mut etherscan_time = None;
        
        if let Some(ref client) = self.etherscan_client {
            let etherscan_start = Instant::now();
            verified_contract = client.is_contract_verified(address).await.unwrap_or(false);
            etherscan_time = Some(etherscan_start.elapsed().as_millis() as u64);
            
            if verified_contract {
                info!("✅ Contract is verified on blockchain explorer");
            }
        }
        
        // 6. Phishing analysis
        let phishing_analysis = self.phishing_detector.analyze_token(
            address,
            name,
            symbol,
            creator,
            verified_contract,
            0, // age_days, can be calculated from block timestamp
        );
        
        // Check if ownership is renounced and get owner address
        let (ownership_renounced, contract_owner) = Self::check_ownership(&self.http_provider, address).await;
        
        // 7. Build security hints
        let mut hints = SecurityHints {
            contract_template: Some(Self::classify_template(
                has_mint,
                has_pause,
                has_blacklist,
                is_proxy,
            )),
            security_risk_score: 0, // Will be calculated
            ownership_renounced,
            contract_owner,
            verified_contract,
            has_pause_function: has_pause,
            has_blacklist_function: has_blacklist,
            has_mint_function: has_mint,
            is_proxy,
            admin_functions,
            transfer_restrictions: vec![],
            emergency_functions: vec![],
            phishing_analysis,
            liquidity_analysis: None, // Will be set later when LP analysis is done
            tax_analysis: None, // Will be set later when tax analysis is done
            bytecode_analysis_time_ms: bytecode_time,
            etherscan_api_time_ms: etherscan_time,
            total_analysis_time_ms: start.elapsed().as_millis() as u64,
        };
        
        // 8. Calculate security risk score
        hints.security_risk_score = SecurityScorer::calculate_score(&hints);
        
        info!(
            "🔒 Security analysis complete: score={}/100, level={}",
            hints.security_risk_score,
            SecurityScorer::get_risk_level(hints.security_risk_score)
        );
        
        Ok(hints)
    }
    
    /// Detect dangerous functions in bytecode
    fn detect_dangerous_functions(bytecode: &[u8]) -> (bool, bool, bool) {
        let has_mint = BytecodeAnalyzer::contains_selector(bytecode, &selectors::MINT);
        let has_pause = BytecodeAnalyzer::contains_selector(bytecode, &selectors::PAUSE);
        let has_blacklist = BytecodeAnalyzer::contains_selector(bytecode, &selectors::BLACKLIST);
        
        (has_mint, has_pause, has_blacklist)
    }
    
    /// Extract admin functions from bytecode
    fn extract_admin_functions(bytecode: &[u8]) -> Vec<AdminFunction> {
        let mut functions = Vec::new();
        
        // Check for common admin functions
        if BytecodeAnalyzer::contains_selector(bytecode, &selectors::TRANSFER_OWNERSHIP) {
            functions.push(AdminFunction {
                name: "transferOwnership".to_string(),
                selector: hex::encode(selectors::TRANSFER_OWNERSHIP),
                access_control: "owner".to_string(),
                risk_level: 80,
                description: "Can transfer contract ownership".to_string(),
            });
        }
        
        if BytecodeAnalyzer::contains_selector(bytecode, &selectors::RENOUNCE_OWNERSHIP) {
            functions.push(AdminFunction {
                name: "renounceOwnership".to_string(),
                selector: hex::encode(selectors::RENOUNCE_OWNERSHIP),
                access_control: "owner".to_string(),
                risk_level: 50,
                description: "Can renounce ownership (makes safe)".to_string(),
            });
        }
        
        if BytecodeAnalyzer::contains_selector(bytecode, &selectors::OWNER) {
            functions.push(AdminFunction {
                name: "owner".to_string(),
                selector: hex::encode(selectors::OWNER),
                access_control: "view".to_string(),
                risk_level: 20,
                description: "View function to get owner".to_string(),
            });
        }
        
        functions
    }
    
    /// Classify contract template based on detected functions
    /// Check if contract ownership is renounced and get owner address
    /// Returns: (is_renounced, owner_address)
    async fn check_ownership(
        provider: &Arc<Provider<Http>>,
        address: Address,
    ) -> (bool, Option<Address>) {
        use ethers::abi::{Abi, Function, Param, ParamType, StateMutability, Token as AbiToken};
        
        // Try to call owner() function
        let owner_function = Function {
            name: "owner".to_string(),
            inputs: vec![],
            outputs: vec![Param {
                name: String::new(),
                kind: ParamType::Address,
                internal_type: None,
            }],
            constant: None,
            state_mutability: StateMutability::View,
        };
        
        match provider.call(
            &ethers::types::transaction::eip2718::TypedTransaction::Legacy(
                ethers::types::TransactionRequest {
                    to: Some(address.into()),
                    data: Some(owner_function.encode_input(&[]).unwrap().into()),
                    ..Default::default()
                }
            ),
            None,
        ).await {
            Ok(result) => {
                // Decode the result - convert Bytes to Vec<u8>
                let result_vec: Vec<u8> = result.to_vec();
                if let Ok(tokens) = owner_function.decode_output(&result_vec) {
                    if let Some(AbiToken::Address(owner)) = tokens.first() {
                        // Check if owner is zero address (renounced)
                        if *owner == Address::zero() {
                            return (true, None);
                        } else {
                            return (false, Some(*owner));
                        }
                    }
                }
                (false, None)
            }
            Err(_) => {
                // If call fails, contract might not have owner() function
                // Conservative approach: assume not renounced, but owner unknown
                (false, None)
            }
        }
    }
    
    fn classify_template(
        has_mint: bool,
        has_pause: bool,
        has_blacklist: bool,
        is_proxy: bool,
    ) -> String {
        if is_proxy {
            return "ProxyContract".to_string();
        }
        
        if has_blacklist && has_pause {
            return "SafeMoonClone".to_string();
        }
        
        if has_mint || has_pause || has_blacklist {
            return "CustomERC20".to_string();
        }
        
        "StandardERC20".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_detect_dangerous_functions() {
        // Bytecode containing mint selector
        let mut bytecode = vec![0x60, 0x80, 0x60, 0x40];
        bytecode.extend_from_slice(&selectors::MINT);
        
        let (has_mint, has_pause, has_blacklist) = SecurityAnalyzer::detect_dangerous_functions(&bytecode);
        
        assert!(has_mint);
        assert!(!has_pause);
        assert!(!has_blacklist);
    }
    
    #[test]
    fn test_classify_template() {
        assert_eq!(
            SecurityAnalyzer::classify_template(false, false, false, false),
            "StandardERC20"
        );
        
        assert_eq!(
            SecurityAnalyzer::classify_template(false, true, true, false),
            "SafeMoonClone"
        );
        
        assert_eq!(
            SecurityAnalyzer::classify_template(false, false, false, true),
            "ProxyContract"
        );
    }
}
