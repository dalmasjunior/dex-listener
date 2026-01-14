#!/bin/bash
# 🚀 DEX-LISTENER Deployment Script
# Manages deployment of all 6 chain instances

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ======================
# Helper Functions
# ======================

log_info() {
    echo -e "${BLUE}ℹ️  $1${NC}"
}

log_success() {
    echo -e "${GREEN}✅ $1${NC}"
}

log_warning() {
    echo -e "${YELLOW}⚠️  $1${NC}"
}

log_error() {
    echo -e "${RED}❌ $1${NC}"
}

check_requirements() {
    log_info "Checking requirements..."
    
    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed"
        exit 1
    fi
    
    if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
        log_error "Docker Compose is not installed"
        exit 1
    fi
    
    if [ ! -f ".env" ]; then
        log_warning ".env file not found"
        if [ -f ".env.example" ]; then
            log_info "Creating .env from .env.example..."
            cp .env.example .env
            log_warning "Please edit .env file with your configuration"
            exit 1
        else
            log_error "Neither .env nor .env.example found"
            exit 1
        fi
    fi
    
    log_success "Requirements check passed"
}

build_image() {
    log_info "Building Docker image..."
    docker build -t dex-listener:latest .
    log_success "Docker image built successfully"
}

start_infrastructure() {
    log_info "Starting infrastructure (MongoDB + Redis)..."
    docker-compose up -d mongodb redis
    
    log_info "Waiting for MongoDB to be ready..."
    for i in {1..30}; do
        if docker-compose exec -T mongodb mongosh --eval "db.adminCommand('ping')" &> /dev/null; then
            log_success "MongoDB is ready"
            break
        fi
        echo -n "."
        sleep 2
    done
    
    log_info "Waiting for Redis to be ready..."
    sleep 5
    log_success "Redis is ready"
}

start_listeners() {
    local CHAINS=("$@")
    
    if [ ${#CHAINS[@]} -eq 0 ]; then
        CHAINS=("ethereum" "bsc" "polygon" "optimism" "base" "arbitrum")
    fi
    
    log_info "Starting listeners for chains: ${CHAINS[*]}"
    
    for chain in "${CHAINS[@]}"; do
        log_info "Starting listener for $chain..."
        docker-compose up -d "listener-$chain"
    done
    
    log_success "All listeners started"
}

stop_listeners() {
    log_info "Stopping all listeners..."
    docker-compose stop listener-ethereum listener-bsc listener-polygon listener-optimism listener-base listener-arbitrum
    log_success "All listeners stopped"
}

restart_listener() {
    local CHAIN=$1
    log_info "Restarting listener for $CHAIN..."
    docker-compose restart "listener-$CHAIN"
    log_success "Listener restarted"
}

show_status() {
    log_info "Current status:"
    docker-compose ps
}

show_logs() {
    local SERVICE=$1
    local LINES=${2:-50}
    
    if [ -z "$SERVICE" ]; then
        log_error "Please specify a service (ethereum, bsc, polygon, optimism, base, arbitrum, mongodb, redis)"
        exit 1
    fi
    
    if [ "$SERVICE" != "mongodb" ] && [ "$SERVICE" != "redis" ]; then
        SERVICE="listener-$SERVICE"
    fi
    
    docker-compose logs --tail="$LINES" -f "$SERVICE"
}

stop_all() {
    log_info "Stopping all services..."
    docker-compose down
    log_success "All services stopped"
}

cleanup() {
    log_warning "This will remove all containers and volumes!"
    read -p "Are you sure? (yes/no): " -r
    if [[ $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
        log_info "Cleaning up..."
        docker-compose down -v
        log_success "Cleanup complete"
    else
        log_info "Cleanup cancelled"
    fi
}

show_help() {
    cat << EOF
🚀 DEX-LISTENER Deployment Script

Usage: $0 <command> [options]

Commands:
    build               Build Docker image
    start              Start all services (infrastructure + listeners)
    start-infra        Start only infrastructure (MongoDB + Redis)
    start-listeners    Start listener services
    stop               Stop all listener services
    stop-all           Stop all services
    restart <chain>    Restart a specific chain listener
    status             Show status of all services
    logs <service>     Show logs for a service
    cleanup            Remove all containers and volumes
    help               Show this help message

Examples:
    $0 build                    # Build the Docker image
    $0 start                    # Start everything
    $0 start-listeners ethereum bsc  # Start only ETH and BSC
    $0 logs ethereum            # Show logs for Ethereum listener
    $0 restart bsc              # Restart BSC listener
    $0 stop-all                 # Stop everything

Supported chains:
    ethereum, bsc, polygon, optimism, base, arbitrum

EOF
}

# ======================
# Main Script
# ======================

case "${1:-help}" in
    build)
        check_requirements
        build_image
        ;;
    
    start)
        check_requirements
        build_image
        start_infrastructure
        start_listeners
        log_success "🎉 All services started successfully!"
        log_info "Run '$0 logs <chain>' to view logs"
        log_info "Run '$0 status' to check status"
        ;;
    
    start-infra)
        check_requirements
        start_infrastructure
        ;;
    
    start-listeners)
        shift
        start_listeners "$@"
        ;;
    
    stop)
        stop_listeners
        ;;
    
    stop-all)
        stop_all
        ;;
    
    restart)
        if [ -z "$2" ]; then
            log_error "Please specify a chain to restart"
            exit 1
        fi
        restart_listener "$2"
        ;;
    
    status)
        show_status
        ;;
    
    logs)
        show_logs "$2" "$3"
        ;;
    
    cleanup)
        cleanup
        ;;
    
    help|--help|-h)
        show_help
        ;;
    
    *)
        log_error "Unknown command: $1"
        show_help
        exit 1
        ;;
esac

