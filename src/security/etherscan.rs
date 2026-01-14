// 🔍 Etherscan API Client
// ========================
// Unified API v2 for Etherscan - ONE KEY FOR ALL CHAINS!
// Documentation: https://docs.etherscan.io/

use anyhow::{Context, Result};
use ethers::types::Address;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

pub struct EtherscanClient {
    client: Client,
    api_key: String,
    chain_id: u64,
}

impl EtherscanClient {
    /// Create new Etherscan client (API v2 - one key for all chains!)
    pub fn new(api_key: String, chain: &str) -> Self {
        let chain_id = Self::get_chain_id(chain);
        
        Self {
            client: Client::new(),
            api_key,
            chain_id,
        }
    }
    
    /// Get chain ID for Etherscan API v2
    fn get_chain_id(chain: &str) -> u64 {
        match chain {
            "eth" | "ethereum" => 1,
            "bsc" => 56,
            "polygon" => 137,
            "optimism" => 10,
            "base" => 8453,
            "arbitrum" => 42161,
            _ => {
                warn!("Unknown chain '{}', defaulting to Ethereum (1)", chain);
                1
            }
        }
    }
    
    /// Get base URL for Etherscan API v2
    fn get_base_url(&self) -> String {
        format!("https://api.etherscan.io/v2/api?chainid={}", self.chain_id)
    }
    
    /// Check if contract is verified
    pub async fn is_contract_verified(&self, address: Address) -> Result<bool> {
        let response = self.get_contract_source(address).await?;
        
        Ok(response.status == "1" && !response.result.is_empty())
    }
    
    /// Get contract source code
    pub async fn get_contract_source(&self, address: Address) -> Result<EtherscanResponse<Vec<ContractSource>>> {
        let url = format!(
            "{}&module=contract&action=getsourcecode&address={:#x}&apikey={}",
            self.get_base_url(),
            address,
            self.api_key
        );
        
        debug!("📡 Fetching contract source for {:#x}", address);
        
        let response = self.client
            .get(&url)
            .send()
            .await
            .context("Failed to send request to Etherscan")?;
        
        if !response.status().is_success() {
            anyhow::bail!("Etherscan API returned status: {}", response.status());
        }
        
        let etherscan_response: EtherscanResponse<Vec<ContractSource>> = response
            .json()
            .await
            .context("Failed to parse Etherscan response")?;
        
        if etherscan_response.status != "1" {
            debug!("⚠️ Contract {:#x} not verified", address);
        }
        
        Ok(etherscan_response)
    }
    
    /// Get contract ABI
    pub async fn get_contract_abi(&self, address: Address) -> Result<Option<String>> {
        let response = self.get_contract_source(address).await?;
        
        if response.status == "1" && !response.result.is_empty() {
            let abi = response.result[0].abi.clone();
            if abi != "Contract source code not verified" {
                return Ok(Some(abi));
            }
        }
        
        Ok(None)
    }
    
    /// Get contract creation info
    pub async fn get_contract_creation(&self, address: Address) -> Result<Option<ContractCreation>> {
        let url = format!(
            "{}&module=contract&action=getcontractcreation&contractaddresses={:#x}&apikey={}",
            self.get_base_url(),
            address,
            self.api_key
        );
        
        debug!("📡 Fetching contract creation for {:#x}", address);
        
        let response = self.client
            .get(&url)
            .send()
            .await
            .context("Failed to send request to Etherscan")?;
        
        let etherscan_response: EtherscanResponse<Vec<ContractCreation>> = response
            .json()
            .await
            .context("Failed to parse Etherscan response")?;
        
        if etherscan_response.status == "1" && !etherscan_response.result.is_empty() {
            Ok(Some(etherscan_response.result[0].clone()))
        } else {
            Ok(None)
        }
    }
    
    /// Get transaction receipt
    pub async fn get_transaction_receipt(&self, tx_hash: &str) -> Result<Option<TransactionReceipt>> {
        let url = format!(
            "{}&module=proxy&action=eth_getTransactionReceipt&txhash={}&apikey={}",
            self.get_base_url(),
            tx_hash,
            self.api_key
        );
        
        let response = self.client
            .get(&url)
            .send()
            .await
            .context("Failed to send request to Etherscan")?;
        
        let etherscan_response: EtherscanResponse<Option<TransactionReceipt>> = response
            .json()
            .await
            .context("Failed to parse Etherscan response")?;
        
        Ok(etherscan_response.result)
    }
    
    /// Check if address is a contract
    pub async fn is_contract(&self, address: Address) -> Result<bool> {
        let url = format!(
            "{}&module=proxy&action=eth_getCode&address={:#x}&tag=latest&apikey={}",
            self.get_base_url(),
            address,
            self.api_key
        );
        
        let response = self.client
            .get(&url)
            .send()
            .await
            .context("Failed to send request to Etherscan")?;
        
        #[derive(Deserialize)]
        struct CodeResponse {
            result: String,
        }
        
        let code_response: CodeResponse = response
            .json()
            .await
            .context("Failed to parse Etherscan response")?;
        
        // Contract code is more than "0x"
        Ok(code_response.result.len() > 2)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtherscanResponse<T> {
    pub status: String,
    pub message: String,
    pub result: T,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContractSource {
    pub source_code: String,
    #[serde(rename = "ABI")]
    pub abi: String,
    pub contract_name: String,
    pub compiler_version: String,
    pub optimization_used: String,
    pub runs: String,
    pub constructor_arguments: String,
    #[serde(rename = "EVMVersion")]
    pub evm_version: String,
    pub library: String,
    pub license_type: String,
    pub proxy: String,
    pub implementation: String,
    pub swarm_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractCreation {
    pub contract_address: String,
    pub contract_creator: String,
    pub tx_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionReceipt {
    pub block_hash: String,
    pub block_number: String,
    pub contract_address: Option<String>,
    pub cumulative_gas_used: String,
    pub from: String,
    pub gas_used: String,
    pub logs: Vec<serde_json::Value>,
    pub status: String,
    pub to: Option<String>,
    pub transaction_hash: String,
    pub transaction_index: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_get_chain_id() {
        assert_eq!(EtherscanClient::get_chain_id("ethereum"), 1);
        assert_eq!(EtherscanClient::get_chain_id("eth"), 1);
        assert_eq!(EtherscanClient::get_chain_id("bsc"), 56);
        assert_eq!(EtherscanClient::get_chain_id("polygon"), 137);
        assert_eq!(EtherscanClient::get_chain_id("optimism"), 10);
        assert_eq!(EtherscanClient::get_chain_id("base"), 8453);
        assert_eq!(EtherscanClient::get_chain_id("arbitrum"), 42161);
    }
    
    #[test]
    fn test_api_v2_url() {
        let client = EtherscanClient::new("test_key".to_string(), "ethereum");
        assert_eq!(client.get_base_url(), "https://api.etherscan.io/v2/api?chainid=1");
        
        let client_bsc = EtherscanClient::new("test_key".to_string(), "bsc");
        assert_eq!(client_bsc.get_base_url(), "https://api.etherscan.io/v2/api?chainid=56");
    }
    
    #[tokio::test]
    #[ignore] // Requires API key and network
    async fn test_is_contract_verified() {
        let client = EtherscanClient::new(
            "YOUR_API_KEY".to_string(),
            "ethereum"
        );
        
        // USDT contract (verified)
        let usdt: Address = "0xdac17f958d2ee523a2206206994597c13d831ec7".parse().unwrap();
        let result = client.is_contract_verified(usdt).await;
        
        assert!(result.is_ok());
    }
}
