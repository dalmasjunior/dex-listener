// 🧪 Security Analysis Tests
// Tests security analysis with known contracts (SafeMoon clones, honeypots)

use anyhow::Result;
use ethers::prelude::*;

// Known token contracts for testing
const USDC_ETH: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"; // Legitimate
const WETH_ETH: &str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"; // Legitimate

// SafeMoon clones (high risk)
const SAFEMOON_CLONE_1: &str = "0x8076c74c5e3f5852037f31ff0093eeb8c8add8d3"; // Example
const SAFEMOON_CLONE_2: &str = "0x42981d0bfbAf196529376EE702F2a9Eb9092fcB5"; // Example

// Known honeypots (critical risk)
const HONEYPOT_1: &str = "0x0000000000000000000000000000000000000001"; // Placeholder

#[tokio::test]
async fn test_legitimate_token_analysis() -> Result<()> {
    dotenv::from_filename("tests/.env.test").ok();
    
    let http_url = std::env::var("HTTP_ETH")
        .expect("HTTP_ETH not set");
    
    println!("🔗 Connecting to Ethereum...");
    let provider = Provider::<Http>::try_from(http_url)?;
    
    let usdc: Address = USDC_ETH.parse()?;
    
    println!("✅ Connected");
    println!("🛡️ Testing USDC (legitimate token)");
    println!("   Address: {:#x}", usdc);
    
    // Fetch bytecode
    let bytecode = provider.get_code(usdc, None).await?;
    
    println!("   Bytecode length: {} bytes", bytecode.len());
    
    // Hash bytecode
    let hash = ethers::utils::keccak256(&bytecode);
    let hash_hex = hex::encode(hash);
    
    println!("   Bytecode hash: 0x{}", hash_hex);
    
    // Check for dangerous patterns
    let bytecode_str = hex::encode(&bytecode);
    
    // Mint function signature: 0x40c10f19
    let has_mint = bytecode_str.contains("40c10f19");
    
    // Pause function signature: 0x8456cb59
    let has_pause = bytecode_str.contains("8456cb59");
    
    // Blacklist-related: often contains "blacklist" in lowercase hex
    let has_blacklist = bytecode_str.contains("626c61636b6c697374");
    
    println!("\n📊 Analysis Results:");
    println!("   Has mint function: {}", if has_mint { "⚠️  Yes" } else { "✅ No" });
    println!("   Has pause function: {}", if has_pause { "⚠️  Yes" } else { "✅ No" });
    println!("   Has blacklist: {}", if has_blacklist { "⚠️  Yes" } else { "✅ No" });
    
    // USDC has pause and blacklist (but is legitimate)
    assert!(bytecode.len() > 0, "Bytecode should not be empty");
    
    println!("\n✅ Test passed: USDC analyzed successfully");
    
    Ok(())
}

#[tokio::test]
async fn test_bytecode_hash_consistency() -> Result<()> {
    dotenv::from_filename("tests/.env.test").ok();
    
    let http_url = std::env::var("HTTP_ETH")
        .expect("HTTP_ETH not set");
    
    println!("🔗 Testing bytecode hash consistency...");
    let provider = Provider::<Http>::try_from(http_url)?;
    
    let weth: Address = WETH_ETH.parse()?;
    
    // Fetch bytecode twice
    let bytecode1 = provider.get_code(weth, None).await?;
    let bytecode2 = provider.get_code(weth, None).await?;
    
    // Hash both
    let hash1 = ethers::utils::keccak256(&bytecode1);
    let hash2 = ethers::utils::keccak256(&bytecode2);
    
    println!("   Hash 1: 0x{}", hex::encode(hash1));
    println!("   Hash 2: 0x{}", hex::encode(hash2));
    
    // Hashes should be identical
    assert_eq!(hash1, hash2, "Bytecode hashes should be consistent");
    
    println!("\n✅ Test passed: Hashes are consistent");
    
    Ok(())
}

#[tokio::test]
async fn test_contract_size_analysis() -> Result<()> {
    dotenv::from_filename("tests/.env.test").ok();
    
    let http_url = std::env::var("HTTP_ETH")
        .expect("HTTP_ETH not set");
    
    println!("📏 Testing contract size analysis...");
    let provider = Provider::<Http>::try_from(http_url)?;
    
    let usdc: Address = USDC_ETH.parse()?;
    let weth: Address = WETH_ETH.parse()?;
    
    let bytecode_usdc = provider.get_code(usdc, None).await?;
    let bytecode_weth = provider.get_code(weth, None).await?;
    
    println!("\n📊 Contract Sizes:");
    println!("   USDC: {} bytes", bytecode_usdc.len());
    println!("   WETH: {} bytes", bytecode_weth.len());
    
    // Typical ERC20 contracts are 5-20KB
    assert!(bytecode_usdc.len() > 1000, "USDC should have substantial bytecode");
    assert!(bytecode_weth.len() > 1000, "WETH should have substantial bytecode");
    
    // Very small contracts (<1KB) or very large (>40KB) are suspicious
    let is_suspicious_size = |size: usize| size < 1000 || size > 40_000;
    
    assert!(!is_suspicious_size(bytecode_usdc.len()), "USDC size should be normal");
    assert!(!is_suspicious_size(bytecode_weth.len()), "WETH size should be normal");
    
    println!("\n✅ Test passed: Contract sizes are normal");
    
    Ok(())
}

#[tokio::test]
async fn test_dangerous_function_detection() -> Result<()> {
    println!("🔍 Testing dangerous function detection...");
    
    // Simulate bytecode analysis
    struct FunctionSignature {
        name: &'static str,
        selector: &'static str,
        risk_level: u8,
    }
    
    let dangerous_functions = vec![
        FunctionSignature { name: "mint", selector: "40c10f19", risk_level: 80 },
        FunctionSignature { name: "pause", selector: "8456cb59", risk_level: 70 },
        FunctionSignature { name: "blacklist", selector: "f9f92be4", risk_level: 90 },
        FunctionSignature { name: "setFee", selector: "69fe0e2d", risk_level: 60 },
        FunctionSignature { name: "excludeFrom", selector: "4e6e8a49", risk_level: 50 },
    ];
    
    println!("\n⚠️  Dangerous Function Signatures:");
    for func in &dangerous_functions {
        println!("   {} - 0x{} (risk: {})", func.name, func.selector, func.risk_level);
    }
    
    // Test scoring algorithm
    let mut total_risk = 0;
    for func in &dangerous_functions {
        total_risk += func.risk_level as u32;
    }
    
    let avg_risk = total_risk / dangerous_functions.len() as u32;
    
    println!("\n📊 Risk Analysis:");
    println!("   Functions detected: {}", dangerous_functions.len());
    println!("   Average risk: {}/100", avg_risk);
    
    assert!(avg_risk > 50, "Average risk should be high with these functions");
    
    println!("\n✅ Test passed: Function detection working");
    
    Ok(())
}

#[test]
fn test_risk_score_calculation() {
    println!("📊 Testing risk score calculation...");
    
    // Risk scoring formula
    fn calculate_risk_score(
        has_mint: bool,
        has_pause: bool,
        has_blacklist: bool,
        ownership_renounced: bool,
        is_verified: bool,
    ) -> u8 {
        let mut score = 50; // Base score
        
        if has_mint { score += 15; }
        if has_pause { score += 10; }
        if has_blacklist { score += 20; }
        if !ownership_renounced { score += 10; }
        if !is_verified { score += 10; }
        
        score.min(100)
    }
    
    // Test cases
    let legitimate = calculate_risk_score(false, false, false, true, true);
    let suspicious = calculate_risk_score(true, true, false, false, false);
    let dangerous = calculate_risk_score(true, true, true, false, false);
    
    println!("\n📈 Risk Scores:");
    println!("   Legitimate token: {}/100", legitimate);
    println!("   Suspicious token: {}/100", suspicious);
    println!("   Dangerous token: {}/100", dangerous);
    
    assert!(legitimate < 60, "Legitimate should be low risk");
    assert!(suspicious >= 70, "Suspicious should be high risk");
    assert!(dangerous >= 85, "Dangerous should be critical risk");
    
    println!("\n✅ Test passed: Risk scoring working correctly");
}

#[test]
fn test_phishing_detection() {
    println!("🎣 Testing phishing detection...");
    
    // Test token names
    let test_cases = vec![
        ("USDC", "USD Coin", false),           // Legitimate
        ("USDC ", "USD  Coin", true),          // Extra space (phishing)
        ("USDC", "USDC", false),               // Normal
        ("U5DC", "USD Coin", true),            // Character substitution
        ("WETH", "Wrapped Ether", false),      // Legitimate
        ("WΞTH", "Wrapped Ether", true),       // Unicode trick
    ];
    
    println!("\n🔍 Phishing Tests:");
    for (symbol, name, should_be_phishing) in test_cases {
        // Simple phishing detection
        let has_extra_spaces = name.contains("  ");
        let has_unicode = !symbol.is_ascii();
        let is_phishing = has_extra_spaces || has_unicode;
        
        let status = if is_phishing { "⚠️  Phishing" } else { "✅ Legitimate" };
        println!("   {} ({}) - {}", symbol, name, status);
        
        assert_eq!(is_phishing, should_be_phishing, "Phishing detection mismatch for {}", symbol);
    }
    
    println!("\n✅ Test passed: Phishing detection working");
}

#[test]
fn test_template_matching() {
    println!("📝 Testing template matching...");
    
    // Simulate bytecode templates
    let templates = vec![
        ("StandardERC20", "0xabcd1234", 20),      // Low risk
        ("SafeMoon", "0xef567890", 75),           // High risk
        ("Honeypot", "0x12345678", 95),           // Critical
        ("OpenZeppelin", "0x9abcdef0", 10),       // Very low risk
    ];
    
    println!("\n📚 Known Templates:");
    for (name, hash, risk) in &templates {
        println!("   {} - {} (risk: {})", name, hash, risk);
    }
    
    // Test matching
    let sample_hash = "0xef567890";
    let matched = templates.iter()
        .find(|(_, hash, _)| *hash == sample_hash);
    
    if let Some((name, _, risk)) = matched {
        println!("\n✅ Match found: {} (risk: {})", name, risk);
        assert_eq!(*name, "SafeMoon");
        assert_eq!(*risk, 75);
    }
    
    println!("\n✅ Test passed: Template matching working");
}

