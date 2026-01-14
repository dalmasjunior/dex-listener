// 💰 Tax & Honeypot Analyzer
// ===========================
// Simulates buy/sell transactions to detect fees and honeypots

use anyhow::{Context, Result};
use ethers::prelude::*;
use std::sync::Arc;
use tracing::{info, debug, warn};
use ethers::types::{Address, U256};

use crate::types::TaxAnalysis;

// Uniswap V2 Router ABI (minimal - only getAmountsOut)
abigen!(
    UniswapV2Router,
    r#"[
        function getAmountsOut(uint amountIn, address[] calldata path) external view returns (uint[] memory amounts)
    ]"#
);

// Re-export UniswapV2Pair for reserves calculation
use crate::detection::liquidity_calc::UniswapV2Pair;

pub struct TaxAnalyzer {
    provider: Arc<Provider<Http>>,
    router_addresses: Vec<Address>,
    chain_id: u64,
}

impl TaxAnalyzer {
    pub fn new(provider: Arc<Provider<Http>>, chain_id: u64) -> Self {
        let router_addresses = Self::get_router_addresses(chain_id);
        
        Self {
            provider,
            router_addresses,
            chain_id,
        }
    }
    
    /// Get router addresses for the chain
    fn get_router_addresses(chain_id: u64) -> Vec<Address> {
        match chain_id {
            1 => vec![
                "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D".parse().unwrap(), // Uniswap V2 Router
            ],
            56 => vec![
                "0x10ED43C718714eb63d5aA57B78B54704E256024E".parse().unwrap(), // PancakeSwap V2 Router
            ],
            137 => vec![
                "0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff".parse().unwrap(), // QuickSwap Router
            ],
            8453 => vec![
                "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24".parse().unwrap(), // Uniswap V2 Router (Base)
            ],
            42161 => vec![
                "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24".parse().unwrap(), // Uniswap V2 Router (Arbitrum)
            ],
            10 => vec![
                "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24".parse().unwrap(), // Uniswap V2 Router (Optimism)
            ],
            _ => vec![],
        }
    }
    
    /// Analyze token for buy/sell taxes and honeypot detection
    pub async fn analyze_taxes(
        &self,
        token_address: Address,
        base_token_address: Address, // WETH, WBNB, etc.
        pair_address: Address,
    ) -> Result<TaxAnalysis> {
        debug!("💰 Analyzing taxes for token {:#x}", token_address);
        
        // Try each router until one works
        let mut buy_tax = None;
        let mut sell_tax = None;
        let mut is_honeypot = false;
        let mut buy_simulation_success = false;
        let mut sell_simulation_success = false;
        
        for router_addr in &self.router_addresses {
            match self.simulate_trades(router_addr, token_address, base_token_address, pair_address).await {
                Ok(result) => {
                    buy_tax = result.buy_tax;
                    sell_tax = result.sell_tax;
                    is_honeypot = result.is_honeypot;
                    buy_simulation_success = result.buy_simulation_success;
                    sell_simulation_success = result.sell_simulation_success;
                    break; // Success, exit loop
                }
                Err(e) => {
                    debug!("Router {:#x} failed: {}, trying next...", router_addr, e);
                    continue;
                }
            }
        }
        
        // Determine risk level
        let risk_level = Self::classify_tax_risk(buy_tax, sell_tax, is_honeypot);
        
        Ok(TaxAnalysis {
            has_buy_tax: buy_tax.is_some() && buy_tax.unwrap() > 0.0,
            buy_tax_percentage: buy_tax.unwrap_or(0.0),
            has_sell_tax: sell_tax.is_some() && sell_tax.unwrap() > 0.0,
            sell_tax_percentage: sell_tax.unwrap_or(0.0),
            is_honeypot,
            buy_simulation_success,
            sell_simulation_success,
            risk_level,
        })
    }
    
    /// Simulate buy and sell trades
    async fn simulate_trades(
        &self,
        router_address: &Address,
        token_address: Address,
        base_token_address: Address,
        pair_address: Address,
    ) -> Result<TaxSimulationResult> {
        let router = UniswapV2Router::new(*router_address, self.provider.clone());
        
        // Import UniswapV2Pair from liquidity_calc module
        use crate::detection::liquidity_calc::UniswapV2Pair;
        let pair = UniswapV2Pair::new(pair_address, self.provider.clone());
        
        // Get current reserves to calculate expected output
        // get_reserves returns (u128, u128, u32) - abigen converts uint112 to u128
        let (reserve0_u128, reserve1_u128, _) = match pair.get_reserves().await {
            Ok(reserves) => reserves,
            Err(e) => {
                return Err(anyhow::anyhow!("Failed to get pair reserves: {}", e));
            }
        };
        
        // Convert to U256 for calculations
        let reserve0 = U256::from(reserve0_u128);
        let reserve1 = U256::from(reserve1_u128);
        
        // Get token addresses from pair
        let (token0_addr, token1_addr) = tokio::try_join!(
            pair.token_0(),
            pair.token_1()
        )?;
        
        // Determine which reserve is base token and which is token
        let (base_reserve, token_reserve) = if token_address == token0_addr {
            (reserve1, reserve0)
        } else if token_address == token1_addr {
            (reserve0, reserve1)
        } else {
            // Token not in pair (shouldn't happen, but handle gracefully)
            return Err(anyhow::anyhow!("Token address not found in pair"));
        };
        
        if base_reserve == U256::zero() || token_reserve == U256::zero() {
            return Err(anyhow::anyhow!("Pair has zero reserves"));
        }
        
        // Use a small test amount: 0.01 base token (or 1% of base reserve, whichever is smaller)
        let test_base_amount = U256::from(10_000_000_000_000_000u64); // 0.01 tokens (18 decimals)
        let max_test = base_reserve / U256::from(100u64); // 1% of reserve
        let test_amount_in = if test_base_amount < max_test {
            test_base_amount
        } else {
            max_test
        };
        
        // ============================================
        // SIMULATE BUY: Base Token -> Token
        // ============================================
        let buy_path = vec![base_token_address, token_address];
        let buy_amounts = match router.get_amounts_out(test_amount_in, buy_path.clone()).await {
            Ok(amounts) => amounts,
            Err(e) => {
                warn!("Failed to simulate buy: {}", e);
                return Err(anyhow::anyhow!("Buy simulation failed: {}", e));
            }
        };
        
        let buy_simulation_success = !buy_amounts.is_empty() && buy_amounts.len() >= 2;
        let buy_tax = if buy_simulation_success {
            let actual_output = buy_amounts[buy_amounts.len() - 1];
            
            // Calculate expected output using constant product formula: (x * y) / (x + dx) = dy
            // Expected output = (token_reserve * test_amount_in) / (base_reserve + test_amount_in)
            // This accounts for normal AMM slippage
            let expected_output = (token_reserve * test_amount_in) / (base_reserve + test_amount_in);
            
            if actual_output == U256::zero() {
                // Can't buy = unusual, but not necessarily a tax
                Some(0.0)
            } else if actual_output < expected_output {
                // Calculate tax: difference between expected and actual
                // Convert to f64 for calculation
                let expected_f64 = expected_output.as_u128() as f64;
                let actual_f64 = actual_output.as_u128() as f64;
                let tax = ((expected_f64 - actual_f64) / expected_f64) * 100.0;
                Some(tax.max(0.0))
            } else {
                // No tax detected (actual >= expected, which shouldn't happen but rounding might cause it)
                Some(0.0)
            }
        } else {
            None
        };
        
        // ============================================
        // SIMULATE SELL: Token -> Base Token
        // ============================================
        // Use the tokens we'd receive from buy, or a test amount
        let tokens_to_sell = if buy_simulation_success && buy_amounts.len() >= 2 {
            buy_amounts[buy_amounts.len() - 1]
        } else {
            // If buy failed, calculate expected tokens from test amount
            (token_reserve * test_amount_in) / (base_reserve + test_amount_in)
        };
        
        if tokens_to_sell == U256::zero() {
            // Can't determine sell tax if we have no tokens
            return Ok(TaxSimulationResult {
                buy_tax,
                sell_tax: None,
                is_honeypot: false,
                buy_simulation_success,
                sell_simulation_success: false,
            });
        }
        
        let sell_path = vec![token_address, base_token_address];
        let sell_amounts = match router.get_amounts_out(tokens_to_sell, sell_path.clone()).await {
            Ok(amounts) => amounts,
            Err(e) => {
                warn!("Failed to simulate sell: {}", e);
                // If sell fails, it's likely a honeypot
                return Ok(TaxSimulationResult {
                    buy_tax,
                    sell_tax: Some(100.0),
                    is_honeypot: true,
                    buy_simulation_success,
                    sell_simulation_success: false,
                });
            }
        };
        
        let sell_simulation_success = !sell_amounts.is_empty() && sell_amounts.len() >= 2;
        
        let (sell_tax, is_honeypot) = if sell_simulation_success {
            let actual_output = sell_amounts[sell_amounts.len() - 1];
            
            if actual_output == U256::zero() {
                // Zero output = honeypot (can't sell)
                (Some(100.0), true)
            } else {
                // Calculate expected output using constant product formula
                // IMPORTANT: After buy simulation, reserves changed:
                // - We added test_amount_in to base_reserve (base tokens entered the pool)
                // - We removed tokens_to_sell from token_reserve (tokens left the pool)
                // So the new reserves after buy are:
                let new_base_reserve = base_reserve + test_amount_in;
                let new_token_reserve = token_reserve - tokens_to_sell;
                
                // Now simulate selling tokens_to_sell back:
                // Expected output = (new_base_reserve * tokens_to_sell) / (new_token_reserve + tokens_to_sell)
                // This is the amount of base tokens we should receive when selling tokens_to_sell
                let expected_output = if new_token_reserve + tokens_to_sell > U256::zero() {
                    (new_base_reserve * tokens_to_sell) / (new_token_reserve + tokens_to_sell)
                } else {
                    U256::zero()
                };
                
                // Convert to f64 for comparison
                let expected_f64 = expected_output.as_u128() as f64;
                let actual_f64 = actual_output.as_u128() as f64;
                
                if expected_f64 == 0.0 {
                    // Can't calculate expected (edge case)
                    (Some(0.0), false)
                } else if actual_f64 < expected_f64 / 10.0 {
                    // Less than 10% of expected = honeypot
                    (Some(100.0), true)
                } else if actual_f64 < expected_f64 {
                    // Calculate sell tax
                    let tax = ((expected_f64 - actual_f64) / expected_f64) * 100.0;
                    
                    // If tax is >=90%, consider it honeypot
                    let is_honeypot = tax >= 90.0;
                    
                    (Some(tax.max(0.0)), is_honeypot)
                } else {
                    // No tax (actual >= expected, rounding might cause this)
                    (Some(0.0), false)
                }
            }
        } else {
            // Sell simulation failed = honeypot
            (Some(100.0), true)
        };
        
        Ok(TaxSimulationResult {
            buy_tax,
            sell_tax,
            is_honeypot,
            buy_simulation_success,
            sell_simulation_success,
        })
    }
    
    /// Classify tax risk level
    fn classify_tax_risk(
        buy_tax: Option<f64>,
        sell_tax: Option<f64>,
        is_honeypot: bool,
    ) -> String {
        if is_honeypot {
            return "honeypot".to_string();
        }
        
        let buy = buy_tax.unwrap_or(0.0);
        let sell = sell_tax.unwrap_or(0.0);
        
        // Use sell tax as primary indicator (more important)
        if sell >= 90.0 {
            "honeypot".to_string()
        } else if sell >= 50.0 {
            "scam_strong".to_string()
        } else if sell >= 30.0 {
            "scam_soft".to_string()
        } else if sell >= 20.0 || buy >= 20.0 {
            "scam".to_string()
        } else if sell >= 10.0 || buy >= 10.0 {
            "risky".to_string()
        } else if sell >= 5.0 || buy >= 5.0 {
            "suspicious".to_string()
        } else {
            "normal".to_string()
        }
    }
}

struct TaxSimulationResult {
    buy_tax: Option<f64>,
    sell_tax: Option<f64>,
    is_honeypot: bool,
    buy_simulation_success: bool,
    sell_simulation_success: bool,
}

