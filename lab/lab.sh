#!/bin/bash
# MQTTfuzz Lab Manager
# Usage: ./lab.sh [start|stop|restart|status|logs|reset]

set -e

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$LAB_DIR/docker-compose.yml"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

banner() {
    echo -e "${BLUE}"
    echo "  __  __  ___ _____ _____  __            "
    echo " |  \/  |/ _ \_   _|_   _|/ _|_   _ ____"
    echo " | |\/| | | | || |   | | | |_| | | |_  /"
    echo " | |  | | |_| || |   | | |  _| |_| |/ / "
    echo " |_|  |_|\__\_\|_|   |_| |_|  \__,_/___|"
    echo -e "${NC}"
    echo -e "${YELLOW}  MQTT IoT Protocol Fuzzer — Lab Manager${NC}"
    echo ""
}

check_deps() {
    if ! command -v docker &> /dev/null; then
        echo -e "${RED}[!] Docker not found. Please install Docker.${NC}"
        exit 1
    fi
    if ! command -v docker compose &> /dev/null; then
        echo -e "${RED}[!] Docker Compose not found.${NC}"
        exit 1
    fi
}

start_lab() {
    echo -e "${GREEN}[+] Starting MQTT fuzzing lab...${NC}"
    mkdir -p "$LAB_DIR/mosquitto/data" "$LAB_DIR/mosquitto/log"
    docker compose -f "$COMPOSE_FILE" up -d
    echo -e "${GREEN}[+] Lab started.${NC}"
    echo -e "    Broker:    mqtt://localhost:1883"
    echo -e "    WebSocket: ws://localhost:9001"
    echo -e "    Logs:      ./mosquitto/log/mosquitto.log"
}

stop_lab() {
    echo -e "${YELLOW}[*] Stopping lab...${NC}"
    docker compose -f "$COMPOSE_FILE" down
    echo -e "${GREEN}[+] Lab stopped.${NC}"
}

status_lab() {
    echo -e "${BLUE}[*] Lab status:${NC}"
    docker compose -f "$COMPOSE_FILE" ps
}

logs_lab() {
    echo -e "${BLUE}[*] Broker logs (Ctrl+C to exit):${NC}"
    docker compose -f "$COMPOSE_FILE" logs -f mosquitto
}

reset_lab() {
    echo -e "${RED}[!] Resetting lab (clearing data and logs)...${NC}"
    docker compose -f "$COMPOSE_FILE" down -v
    rm -rf "$LAB_DIR/mosquitto/data/"* "$LAB_DIR/mosquitto/log/"*
    echo -e "${GREEN}[+] Lab reset. Run './lab.sh start' to restart.${NC}"
}

banner
check_deps

case "$1" in
    start)   start_lab ;;
    stop)    stop_lab ;;
    restart) stop_lab && start_lab ;;
    status)  status_lab ;;
    logs)    logs_lab ;;
    reset)   reset_lab ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|logs|reset}"
        exit 1
        ;;
esac
