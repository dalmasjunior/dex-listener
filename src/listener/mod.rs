//! # Listener Module
//!
//! Handles WebSocket connections and event listening for DEX factory contracts.
//!
//! This module provides:
//! - [`FactoryListener`]: Monitors DEX factories for PairCreated events
//! - [`EventParser`]: Parses blockchain events and logs
//! - [`PairObserver`]: Observes token pairs for delayed liquidity additions

pub mod factory_listener;
pub mod event_parser;
pub mod pair_observer;

pub use factory_listener::FactoryListener;
pub use event_parser::EventParser;
pub use pair_observer::PairObserver;

