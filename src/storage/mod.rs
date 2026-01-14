//! # Storage Module
//!
//! Database layer for MongoDB and Redis.
//!
//! This module provides:
//! - [`MongoStorage`]: MongoDB storage for tokens, templates, creators, and metrics
//! - [`RedisNotifier`]: Redis pub/sub for real-time token notifications

pub mod mongodb;
pub mod redis;

pub use mongodb::MongoStorage;
pub use redis::RedisNotifier;

