// 🧪 Liquidity Calculation Tests
// Tests on-chain liquidity calculation with real Uniswap/PancakeSwap pairs

use anyhow::Result;
use ethers::prelude::*;
use std::sync::Arc;

// Real pairs for testing
const USDC_WETH_PAIR: &str = "0xB4e16d0168e52d35CaCD2c6185b44281Ec28C9Dc"; // Uniswap V2
const USDC_ADDRESS: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const WETH_ADDRESS: &str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";

// PancakeSwap pair on BSC
const CAKE_WBNB_PAIR: &str = "0x0eD7e52944161450477ee417DE9Cd3a859b14fD0"; // PancakeSwap V2
const CAKE_ADDRESS: &str = "0x0E09FaBB73Bd3Ade0a17ECC321fD13a19e81cE82";
const WBNB_ADDRESS: &str = "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c";

abigen!(
    UniswapV2Pair,
    r#"[
        function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast)
        function token0() external view returns (address)
        function token1() external view returns (address)
    ]"#
);

abigen!(
    ERC20,
    r#"[
        function decimals() external view returns (uint8)
        function symbol() external view returns (string)
        function name() external view returns (string)
    ]"#
);

#[tokio::test]
async fn test_uniswap_pair_reserves() -> Result<()> {
    dotenv::from_filename("tests/.env.test").ok();
    
    let http_url = std::env::var("HTTP_ETH")
        .expect("HTTP_ETH not set");
    
    println!("🔗 Connecting to Ethereum...");
    let provider = Arc::new(Provider::<Http>::try_from(http_url)?);
    
    let pair_address: Address = USDC_WETH_PAIR.parse()?;
    let pair = UniswapV2Pair::new(pair_address, provider.clone());
    
    println!("✅ Connected");
    println!("📊 Testing Uniswap V2 USDC/WETH Pair");
    println!("   Pair: {:#x}", pair_address);
    
    // Get reserves
    let (reserve0, reserve1, timestamp) = pair.get_reserves().await?;
    
    println!("\n💰 Reserves:");
    println!("   Reserve0: {}", reserve0);
    println!("   Reserve1: {}", reserve1);
    println!("   Timestamp: {}", timestamp);
    
    // Get token addresses
    let token0 = pair.token_0().await?;
    let token1 = pair.token_1().await?;
    
    println!("\n🪙 Tokens:");
    println!("   Token0: {:#x}", token0);
    println!("   Token1: {:#x}", token1);
    
    // Verify reserves are non-zero
    assert!(reserve0 > 0, "Reserve0 should be non-zero");
    assert!(reserve1 > 0, "Reserve1 should be non-zero");
    
    println!("\n✅ Test passed: Reserves fetched successfully");
    
    Ok(())
}

#[tokio::test]
async fn test_liquidity_calculation_usdc_weth() -> Result<()> {
    dotenv::from_filename("tests/.env.test").ok();
    
    let http_url = std::env::var("HTTP_ETH")
        .expect("HTTP_ETH not set");
    
    println!("🔗 Connecting to Ethereum...");
    let provider = Arc::new(Provider::<Http>::try_from(http_url)?);
    
    let pair_address: Address = USDC_WETH_PAIR.parse()?;
    let pair = UniswapV2Pair::new(pair_address, provider.clone());
    
    println!("✅ Connected");
    println!("💰 Calculating liquidity for USDC/WETH pair...");
    
    // Get reserves
    let (reserve0, reserve1, _) = pair.get_reserves().await?;
    
    // Get token addresses
    let token0_addr = pair.token_0().await?;
    let token1_addr = pair.token_1().await?;
    
    // Get token info
    let token0 = ERC20::new(token0_addr, provider.clone());
    let token1 = ERC20::new(token1_addr, provider.clone());
    
    let (decimals0, symbol0) = tokio::try_join!(
        token0.decimals(),
        token0.symbol()
    )?;
    
    let (decimals1, symbol1) = tokio::try_join!(
        token1.decimals(),
        token1.symbol()
    )?;
    
    println!("\n📊 Token Info:");
    println!("   Token0: {} (decimals: {})", symbol0, decimals0);
    println!("   Token1: {} (decimals: {})", symbol1, decimals1);
    
    // Normalize reserves
    fn normalize_reserve(reserve: u128, decimals: u8) -> f64 {
        let divisor = 10u128.pow(decimals as u32);
        (reserve as f64) / (divisor as f64)
    }
    
    let reserve0_norm = normalize_reserve(reserve0, decimals0);
    let reserve1_norm = normalize_reserve(reserve1, decimals1);
    
    println!("\n💵 Normalized Reserves:");
    println!("   {}: {:.2}", symbol0, reserve0_norm);
    println!("   {}: {:.2}", symbol1, reserve1_norm);
    
    // Calculate implied price
    // If USDC is token0 and WETH is token1:
    // price_WETH = reserve_USDC / reserve_WETH
    let (usdc_reserve, weth_reserve) = if symbol0.to_uppercase() == "USDC" {
        (reserve0_norm, reserve1_norm)
    } else {
        (reserve1_norm, reserve0_norm)
    };
    
    let weth_price = usdc_reserve / weth_reserve;
    
    println!("\n📈 Price Calculation:");
    println!("   WETH price: ${:.2}", weth_price);
    
    // Sanity check: WETH should be worth more than $1000
    assert!(weth_price > 1000.0, "WETH price should be > $1000 (got ${})", weth_price);
    assert!(weth_price < 10000.0, "WETH price should be < $10000 (got ${})", weth_price);
    
    // Calculate total liquidity in USD
    let total_liquidity_usd = (usdc_reserve * 2.0); // Double one side
    
    println!("   Total Liquidity: ${:.2}", total_liquidity_usd);
    
    // Major pairs should have at least $1M liquidity
    assert!(total_liquidity_usd > 1_000_000.0, "Major pair should have > $1M liquidity");
    
    println!("\n✅ Test passed: Liquidity calculated successfully");
    
    Ok(())
}

#[tokio::test]
#[ignore] // Requires BSC RPC
async fn test_pancakeswap_liquidity() -> Result<()> {
    dotenv::from_filename("tests/.env.test").ok();
    
    let http_url = std::env::var("HTTP_BSC")
        .expect("HTTP_BSC not set");
    
    println!("🔗 Connecting to BSC...");
    let provider = Arc::new(Provider::<Http>::try_from(http_url)?);
    
    let pair_address: Address = CAKE_WBNB_PAIR.parse()?;
    let pair = UniswapV2Pair::new(pair_address, provider.clone());
    
    println!("✅ Connected");
    println!("🥞 Testing PancakeSwap CAKE/WBNB Pair");
    
    // Get reserves
    let (reserve0, reserve1, _) = pair.get_reserves().await?;
    
    println!("\n💰 Reserves:");
    println!("   Reserve0: {}", reserve0);
    println!("   Reserve1: {}", reserve1);
    
    assert!(reserve0 > 0 && reserve1 > 0, "Reserves should be non-zero");
    
    println!("\n✅ Test passed: PancakeSwap pair working");
    
    Ok(())
}

#[test]
fn test_price_derivation_logic() {
    println!("📊 Testing price derivation logic...");
    
    // Simulate reserves
    struct PairReserves {
        token0: &'static str,
        token1: &'static str,
        reserve0: f64,
        reserve1: f64,
    }
    
    let pairs = vec![
        // USDC/WETH - we know USDC = $1
        PairReserves {
            token0: "USDC",
            token1: "WETH",
            reserve0: 3_500_000.0,  // $3.5M USDC
            reserve1: 1_000.0,       // 1000 WETH
        },
        // WETH/NewToken - derive NewToken price
        PairReserves {
            token0: "WETH",
            token1: "NEWTOKEN",
            reserve0: 10.0,          // 10 WETH
            reserve1: 35_000.0,      // 35000 NewToken
        },
    ];
    
    // Derive WETH price from USDC pair
    let weth_price = pairs[0].reserve0 / pairs[0].reserve1;
    println!("\n💵 WETH Price: ${:.2}", weth_price);
    
    assert!((weth_price - 3500.0).abs() < 1.0, "WETH should be ~$3500");
    
    // Derive NewToken price from WETH pair
    let newtoken_price = (pairs[1].reserve0 * weth_price) / pairs[1].reserve1;
    println!("💵 NewToken Price: ${:.2}", newtoken_price);
    
    let expected_newtoken_price = (10.0 * 3500.0) / 35_000.0; // = $1.0
    assert!((newtoken_price - expected_newtoken_price).abs() < 0.01, "NewToken price calculation mismatch");
    
    // Calculate liquidity
    let liquidity_usd = (pairs[1].reserve0 * weth_price) + (pairs[1].reserve1 * newtoken_price);
    println!("💰 Total Liquidity: ${:.2}", liquidity_usd);
    
    let expected_liquidity = (10.0 * 3500.0) + (35_000.0 * 1.0); // = $70,000
    assert!((liquidity_usd - expected_liquidity).abs() < 1.0, "Liquidity calculation mismatch");
    
    println!("\n✅ Test passed: Price derivation logic correct");
}

#[test]
fn test_normalization() {
    println!("🔢 Testing reserve normalization...");
    
    fn normalize(amount: u128, decimals: u8) -> f64 {
        let divisor = 10u128.pow(decimals as u32);
        (amount as f64) / (divisor as f64)
    }
    
    // Test cases
    let cases = vec![
        (1_000_000_000_000_000_000u128, 18, 1.0),      // 1 token with 18 decimals
        (1_000_000u128, 6, 1.0),                        // 1 USDC (6 decimals)
        (2_500_000u128, 6, 2.5),                        // 2.5 USDC
        (3_500_000_000_000_000_000_000u128, 18, 3500.0), // 3500 ETH
    ];
    
    println!("\n📊 Normalization Tests:");
    for (raw, decimals, expected) in cases {
        let normalized = normalize(raw, decimals);
        println!("   {} ({}d) → {:.4}", raw, decimals, normalized);
        assert!((normalized - expected).abs() < 0.0001, "Normalization mismatch");
    }
    
    println!("\n✅ Test passed: Normalization working correctly");
}

#[test]
fn test_liquidity_edge_cases() {
    println!("⚠️  Testing edge cases...");
    
    fn calculate_liquidity(reserve0: f64, reserve1: f64, price0: f64, price1: f64) -> Option<f64> {
        if reserve0 <= 0.0 || reserve1 <= 0.0 {
            return None;
        }
        if price0 <= 0.0 || price1 <= 0.0 {
            return None;
        }
        
        Some((reserve0 * price0) + (reserve1 * price1))
    }
    
    // Edge cases
    assert_eq!(calculate_liquidity(0.0, 1000.0, 1.0, 1.0), None, "Zero reserve should return None");
    assert_eq!(calculate_liquidity(1000.0, 1000.0, 0.0, 1.0), None, "Zero price should return None");
    assert_eq!(calculate_liquidity(-1000.0, 1000.0, 1.0, 1.0), None, "Negative reserve should return None");
    
    // Valid case
    let result = calculate_liquidity(1000.0, 2000.0, 1.0, 2.0);
    assert_eq!(result, Some(5000.0), "Valid liquidity calculation");
    
    println!("✅ Test passed: Edge cases handled correctly");
}

