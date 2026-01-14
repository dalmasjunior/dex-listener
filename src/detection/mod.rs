//! # Detection Module
//!
//! Token detection and liquidity calculation functionality.
//!
//! This module provides:
//! - [`TokenDetector`]: Main orchestrator for token detection from pair events
//! - [`LiquidityCalculator`]: Calculates on-chain liquidity and token prices

pub mod detector;
pub mod liquidity_calc;

pub use detector::TokenDetector;
pub use liquidity_calc::LiquidityCalculator;

