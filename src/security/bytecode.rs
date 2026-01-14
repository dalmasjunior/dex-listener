// 🔍 Bytecode Analyzer
// =====================
// Fetches and analyzes smart contract bytecode

use anyhow::{Context, Result};
use ethers::prelude::*;
use sha3::{Digest, Keccak256};
use tracing::{info, debug, warn};

pub struct BytecodeAnalyzer {
    provider: Provider<Http>,
}

impl BytecodeAnalyzer {
    pub fn new(provider: Provider<Http>) -> Self {
        Self { provider }
    }
    
    /// Fetch bytecode from blockchain
    pub async fn fetch_bytecode(&self, address: Address) -> Result<Bytes> {
        debug!("📥 Fetching bytecode for {:#x}", address);
        
        let bytecode = self.provider
            .get_code(address, None)
            .await
            .context("Failed to fetch bytecode")?;
        
        if bytecode.is_empty() {
            anyhow::bail!("Address {:#x} has no code (not a contract)", address);
        }
        
        debug!("✅ Fetched {} bytes of code", bytecode.len());
        Ok(bytecode)
    }
    
    /// Hash bytecode using keccak256
    pub fn hash_bytecode(bytecode: &[u8]) -> String {
        let mut hasher = Keccak256::new();
        hasher.update(bytecode);
        let result = hasher.finalize();
        format!("0x{}", hex::encode(result))
    }
    
    /// Fetch and hash bytecode in one call
    pub async fn fetch_and_hash(&self, address: Address) -> Result<(Bytes, String)> {
        let bytecode = self.fetch_bytecode(address).await?;
        let hash = Self::hash_bytecode(&bytecode);
        
        debug!("🔐 Bytecode hash: {}", hash);
        
        Ok((bytecode, hash))
    }
    
    /// Check if bytecode contains a function selector
    pub fn contains_selector(bytecode: &[u8], selector: &[u8; 4]) -> bool {
        bytecode.windows(4).any(|window| window == selector)
    }
    
    /// Extract function selectors from bytecode
    /// Returns unique 4-byte sequences that look like function selectors
    pub fn extract_selectors(bytecode: &[u8]) -> Vec<String> {
        let mut selectors = std::collections::HashSet::new();
        
        // Look for PUSH4 opcodes (0x63) followed by 4 bytes
        for window in bytecode.windows(5) {
            if window[0] == 0x63 {
                let selector = &window[1..5];
                selectors.insert(hex::encode(selector));
            }
        }
        
        selectors.into_iter().collect()
    }
    
    /// Check for proxy patterns in bytecode
    pub fn is_proxy_like(bytecode: &[u8]) -> bool {
        // Check for delegatecall opcode (0xf4)
        if !bytecode.contains(&0xf4) {
            return false;
        }
        
        // Check for typical proxy patterns
        // EIP-1967: keccak256("eip1967.proxy.implementation") - 1
        let eip1967_slot = hex::decode("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
            .unwrap();
        
        // Check if bytecode contains the storage slot
        bytecode.windows(32).any(|window| window == eip1967_slot.as_slice())
    }
    
    /// Analyze bytecode complexity
    pub fn analyze_complexity(bytecode: &[u8]) -> BytecodeComplexity {
        let length = bytecode.len();
        
        // Count different opcode types
        let mut jumps = 0;
        let mut storage_ops = 0;
        let mut calls = 0;
        
        for &byte in bytecode {
            match byte {
                0x56 | 0x57 => jumps += 1,        // JUMP, JUMPI
                0x54 | 0x55 => storage_ops += 1,  // SLOAD, SSTORE
                0xf1 | 0xf2 | 0xf4 => calls += 1, // CALL, CALLCODE, DELEGATECALL
                _ => {}
            }
        }
        
        BytecodeComplexity {
            length,
            jumps,
            storage_ops,
            calls,
            complexity_score: Self::calculate_complexity_score(length, jumps, storage_ops, calls),
        }
    }
    
    fn calculate_complexity_score(length: usize, jumps: u32, storage_ops: u32, calls: u32) -> u8 {
        // Simple heuristic: more complex = higher risk potential
        let mut score = 0u32;
        
        // Length score (0-30 points)
        score += match length {
            0..=1000 => 5,
            1001..=5000 => 10,
            5001..=15000 => 20,
            _ => 30,
        };
        
        // Jump complexity (0-30 points)
        score += match jumps {
            0..=10 => 5,
            11..=50 => 15,
            51..=100 => 25,
            _ => 30,
        };
        
        // Storage operations (0-20 points)
        score += match storage_ops {
            0..=5 => 0,
            6..=20 => 10,
            _ => 20,
        };
        
        // External calls (0-20 points)
        score += match calls {
            0..=2 => 0,
            3..=10 => 10,
            _ => 20,
        };
        
        (score.min(100)) as u8
    }
}

#[derive(Debug, Clone)]
pub struct BytecodeComplexity {
    pub length: usize,
    pub jumps: u32,
    pub storage_ops: u32,
    pub calls: u32,
    pub complexity_score: u8, // 0-100
}

// Known dangerous function selectors
pub mod selectors {
    pub const MINT: [u8; 4] = [0x40, 0xc1, 0x0f, 0x19]; // mint(address,uint256)
    pub const PAUSE: [u8; 4] = [0x8d, 0xa5, 0xcb, 0x5b]; // pause()
    pub const UNPAUSE: [u8; 4] = [0x3f, 0x4b, 0xa8, 0x3a]; // unpause()
    pub const BLACKLIST: [u8; 4] = [0xf9, 0xf9, 0x2b, 0xe4]; // blacklist(address)
    pub const TRANSFER_OWNERSHIP: [u8; 4] = [0xf2, 0xfd, 0xe3, 0x8b]; // transferOwnership(address)
    pub const RENOUNCE_OWNERSHIP: [u8; 4] = [0x71, 0x50, 0x18, 0xa6]; // renounceOwnership()
    pub const OWNER: [u8; 4] = [0x8d, 0xa5, 0xcb, 0x5b]; // owner()
    pub const SET_TRADING_ENABLED: [u8; 4] = [0x8a, 0x8c, 0x52, 0x3c]; // setTradingEnabled(bool)
    pub const WITHDRAW: [u8; 4] = [0x3c, 0xcf, 0xd6, 0x0b]; // withdraw()
    pub const RESCUE_ETH: [u8; 4] = [0x9f, 0x79, 0xf7, 0x7e]; // rescueETH()
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_hash_bytecode() {
        let bytecode = hex::decode("6080604052").unwrap();
        let hash = BytecodeAnalyzer::hash_bytecode(&bytecode);
        
        assert!(hash.starts_with("0x"));
        assert_eq!(hash.len(), 66); // 0x + 64 hex chars
    }
    
    #[test]
    fn test_contains_selector() {
        let bytecode = hex::decode("6080604052").unwrap();
        let selector = [0x60, 0x80, 0x60, 0x40];
        
        assert!(BytecodeAnalyzer::contains_selector(&bytecode, &selector));
    }
    
    #[test]
    fn test_is_proxy_like() {
        // Simple bytecode without delegatecall
        let simple = hex::decode("6080604052").unwrap();
        assert!(!BytecodeAnalyzer::is_proxy_like(&simple));
        
        // Bytecode with delegatecall
        let proxy = hex::decode("6080604052f4").unwrap();
        assert!(BytecodeAnalyzer::is_proxy_like(&proxy));
    }
    
    #[test]
    fn test_analyze_complexity() {
        let bytecode = hex::decode("608060405260566057").unwrap();
        let complexity = BytecodeAnalyzer::analyze_complexity(&bytecode);
        
        assert_eq!(complexity.length, 8);
        assert_eq!(complexity.jumps, 2); // JUMP opcodes
        assert!(complexity.complexity_score > 0);
    }
}
