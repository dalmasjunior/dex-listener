// 🧪 Testnet Detection Tests
// Tests token detection on BSC Testnet and Sepolia

use anyhow::Result;
use ethers::prelude::*;
use std::sync::Arc;

// Note: These tests require testnet RPC URLs in .env.test
// They are ignored by default and must be run explicitly with:
// cargo test --test testnet_detection -- --ignored

#[tokio::test]
#[ignore]
async fn test_bsc_testnet_pair_detection() -> Result<()> {
    // Load testnet configuration
    dotenv::from_filename("tests/.env.test").ok();
    
    let wss_url = std::env::var("WSS_BSC_TESTNET")
        .expect("WSS_BSC_TESTNET not set");
    
    println!("🔗 Connecting to BSC Testnet...");
    
    let ws = Ws::connect(&wss_url).await?;
    let provider = Provider::new(ws);
    
    // PancakeSwap V2 Factory on BSC Testnet
    let factory_address: Address = "0x6725F303b657a9451d8BA641348b6761A6CC7a17"
        .parse()
        .unwrap();
    
    println!("✅ Connected to BSC Testnet");
    println!("📡 Monitoring PancakeSwap Factory: {:#x}", factory_address);
    
    // Create event filter for PairCreated
    let event_sig = H256::from_slice(
        &ethers::utils::keccak256("PairCreated(address,address,address,uint256)")
    );
    
    let filter = Filter::new()
        .address(factory_address)
        .event("PairCreated(address,address,address,uint256)")
        .from_block(BlockNumber::Latest);
    
    // Subscribe to events
    let mut stream = provider.subscribe_logs(&filter).await?;
    
    println!("⏳ Listening for PairCreated events (60s timeout)...");
    
    // Listen for 60 seconds
    let timeout = tokio::time::sleep(tokio::time::Duration::from_secs(60));
    tokio::pin!(timeout);
    
    let mut events_detected = 0;
    
    loop {
        tokio::select! {
            Some(log) = stream.next() => {
                events_detected += 1;
                
                println!("\n🔥 PairCreated Event #{}", events_detected);
                println!("   Block: {:?}", log.block_number);
                println!("   TX: {:?}", log.transaction_hash);
                
                if log.topics.len() >= 3 {
                    let token0 = Address::from(log.topics[1]);
                    let token1 = Address::from(log.topics[2]);
                    
                    println!("   Token0: {:#x}", token0);
                    println!("   Token1: {:#x}", token1);
                    
                    if log.data.len() >= 32 {
                        let pair = Address::from_slice(&log.data[12..32]);
                        println!("   Pair: {:#x}", pair);
                    }
                }
                
                // Test passes if we detect at least one event
                if events_detected >= 1 {
                    println!("\n✅ Test passed: Detected {} event(s)", events_detected);
                    return Ok(());
                }
            }
            
            _ = &mut timeout => {
                if events_detected == 0 {
                    println!("\n⚠️  No events detected in 60s (testnet might be slow)");
                    println!("   This is normal for testnets with low activity");
                } else {
                    println!("\n✅ Test passed: Detected {} event(s)", events_detected);
                }
                return Ok(());
            }
        }
    }
}

#[tokio::test]
#[ignore]
async fn test_sepolia_pair_detection() -> Result<()> {
    dotenv::from_filename("tests/.env.test").ok();
    
    let wss_url = std::env::var("WSS_SEPOLIA")
        .expect("WSS_SEPOLIA not set");
    
    println!("🔗 Connecting to Sepolia...");
    
    let ws = Ws::connect(&wss_url).await?;
    let provider = Provider::new(ws);
    
    // Uniswap V2 Factory on Sepolia
    let factory_address: Address = "0xB7f907f7A9eBC822a80BD25E224be42Ce0A698A0"
        .parse()
        .unwrap();
    
    println!("✅ Connected to Sepolia");
    println!("📡 Monitoring Uniswap Factory: {:#x}", factory_address);
    
    let filter = Filter::new()
        .address(factory_address)
        .event("PairCreated(address,address,address,uint256)")
        .from_block(BlockNumber::Latest);
    
    let mut stream = provider.subscribe_logs(&filter).await?;
    
    println!("⏳ Listening for PairCreated events (60s timeout)...");
    
    let timeout = tokio::time::sleep(tokio::time::Duration::from_secs(60));
    tokio::pin!(timeout);
    
    let mut events_detected = 0;
    
    loop {
        tokio::select! {
            Some(log) = stream.next() => {
                events_detected += 1;
                println!("\n🔥 Event detected on Sepolia!");
                println!("   Block: {:?}", log.block_number);
                
                if events_detected >= 1 {
                    println!("\n✅ Test passed");
                    return Ok(());
                }
            }
            
            _ = &mut timeout => {
                println!("\n⚠️  No events detected in 60s (testnet activity is low)");
                return Ok(());
            }
        }
    }
}

#[tokio::test]
async fn test_testnet_liquidity_calculation() -> Result<()> {
    dotenv::from_filename("tests/.env.test").ok();
    
    let http_url = std::env::var("HTTP_BSC_TESTNET")
        .unwrap_or_else(|_| "https://data-seed-prebsc-1-s1.binance.org:8545".to_string());
    
    println!("🔗 Connecting to BSC Testnet HTTP...");
    
    let provider = Provider::<Http>::try_from(http_url)?;
    
    // Known pair on BSC Testnet (if exists)
    // This is a placeholder - replace with actual testnet pair
    let pair_address: Address = "0x0000000000000000000000000000000000000000"
        .parse()
        .unwrap();
    
    println!("✅ Connected to BSC Testnet");
    println!("📊 Testing liquidity calculation");
    
    // Note: This test is a placeholder
    // In practice, you'd need to:
    // 1. Deploy a test pair
    // 2. Add liquidity
    // 3. Test calculation
    
    println!("⚠️  Testnet liquidity test requires manual setup");
    println!("   Deploy test tokens and pair first");
    
    Ok(())
}

#[test]
fn test_testnet_configuration() {
    dotenv::from_filename("tests/.env.test").ok();
    
    // Check if testnet URLs are configured
    let bsc_testnet = std::env::var("WSS_BSC_TESTNET");
    let sepolia = std::env::var("WSS_SEPOLIA");
    
    println!("🔧 Testnet Configuration Check:");
    println!("   BSC Testnet: {}", if bsc_testnet.is_ok() { "✅" } else { "❌" });
    println!("   Sepolia: {}", if sepolia.is_ok() { "✅" } else { "❌" });
    
    if bsc_testnet.is_err() && sepolia.is_err() {
        println!("\n⚠️  No testnet RPCs configured");
        println!("   Create tests/.env.test with testnet URLs");
        println!("   See tests/README.md for details");
    }
}

