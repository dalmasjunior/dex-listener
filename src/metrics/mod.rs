//! # Metrics Module
//!
//! Real-time metrics collection and aggregation.
//!
//! This module provides:
//! - [`MetricsCollector`]: Collects real-time metrics during token detection
//! - [`StatsAggregator`]: Aggregates and saves daily statistics

pub mod collector;
pub mod stats;

pub use collector::MetricsCollector;
pub use stats::StatsAggregator;

