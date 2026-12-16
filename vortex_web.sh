#!/bin/bash
# =============================================================================
#  VORTEX FRAMEWORK — Web Dashboard Lifecycle Manager
#  Usage:
#    sudo ./vortex_web.sh start    # Start Web Dashboard in background (port 1337)
#    sudo ./vortex_web.sh stop     # Gracefully stop dashboard & restore network
#    sudo ./vortex_web.sh restart  # Restart Web Dashboard
#    ./vortex_web.sh status        # Check PID and HTTP health status
#    ./vortex_web.sh logs          # Tail web server logs
# =============================================================================

set -u

export PATH="/usr/local/sbin:/usr/sbin:/sbin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_DIR="${SCRIPT_DIR}/web"
LOG_DIR="${SCRIPT_DIR}/workspace/logs"
PID_FILE="${LOG_DIR}/vortex_web.pid"
LOG_FILE="${LOG_DIR}/vortex_web.log"
PORT=1337

# One-time root elevation for start/restart/stop when run interactively
case "${1:-}" in
    start|restart|stop)
        if [ "$EUID" -ne 0 ] && [ "${VORTEX_NO_ELEVATE:-0}" != "1" ]; then
            if [ -t 0 ] && command -v sudo &>/dev/null; then
                echo -e "\e[33m[*] Requesting one-time root access for Vortex Web Dashboard...\e[0m"
                exec sudo -E "$0" "$@"
            elif { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } && command -v pkexec &>/dev/null; then
                exec pkexec env PATH="$PATH" "$0" "$@"
            fi
        fi
        ;;
esac

mkdir -p "$LOG_DIR"

_pick_python() {
    if [ -x "${WEB_DIR}/venv/bin/python3" ]; then
        echo "${WEB_DIR}/venv/bin/python3"
    else
        command -v python3
    fi
}

_is_running() {
    if [ -f "$PID_FILE" ]; then
        local pid
        pid=$(cat "$PID_FILE" 2>/dev/null || true)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            echo "$pid"
            return 0
        fi
    fi
    return 1
}

cmd_start() {
    local existing_pid
    if existing_pid=$(_is_running); then
        echo -e "\e[33m[!] Vortex Web Dashboard is already running (PID: $existing_pid).\e[0m"
        echo -e "    Main UI      : \e[36mhttp://localhost:${PORT}\e[0m"
        echo -e "    Bettercap UI : \e[36mhttp://localhost:${PORT}/bettercap\e[0m"
        return 0
    fi

    local py_bin
    py_bin=$(_pick_python)
    if [ -z "$py_bin" ]; then
        echo -e "\e[31m[-] python3 not found.\e[0m"
        return 1
    fi

    if [ "$EUID" -ne 0 ]; then
        echo -e "\e[33m[!] Starting without root privileges (inspection/PCAP mode). For active RF/MITM run with sudo.\e[0m"
    fi

    echo -e "\e[34m[*] Starting Vortex Web Dashboard on port ${PORT}...\e[0m"
    (
        cd "$WEB_DIR" || exit 1
        nohup "$py_bin" server.py > "$LOG_FILE" 2>&1 &
        echo $! > "$PID_FILE"
    )

    local pid
    pid=$(cat "$PID_FILE" 2>/dev/null || true)

    local tries=0
    while [ "$tries" -lt 15 ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo -e "\e[31m[-] Web Dashboard exited unexpectedly. Check logs: $LOG_FILE\e[0m"
            rm -f "$PID_FILE"
            return 1
        fi
        if command -v curl &>/dev/null && curl -fsS "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
            echo -e "\e[32m[+] Vortex Web Dashboard started (PID: $pid).\e[0m"
            echo -e "    Main Dashboard : \e[36mhttp://localhost:${PORT}\e[0m"
            echo -e "    Bettercap Hub  : \e[36mhttp://localhost:${PORT}/bettercap\e[0m"
            echo -e "    Logs           : \e[36m${LOG_FILE}\e[0m"
            return 0
        fi
        sleep 0.4
        tries=$((tries + 1))
    done

    echo -e "\e[32m[+] Process started (PID: $pid); verify at http://localhost:${PORT}\e[0m"
    return 0
}

cmd_stop() {
    local pid
    if ! pid=$(_is_running); then
        echo -e "\e[33m[*] Vortex Web Dashboard is not running.\e[0m"
        rm -f "$PID_FILE"
        return 0
    fi

    echo -e "\e[34m[*] Stopping Vortex Web Dashboard (PID: $pid)...\e[0m"
    kill -INT "$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true

    local wait_i=0
    while [ "$wait_i" -lt 10 ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.5
        wait_i=$((wait_i + 1))
    done

    if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"

    if [ "$EUID" -eq 0 ]; then
        for proc in bettercap tshark airodump-ng aireplay-ng; do
            pkill -INT -x "$proc" 2>/dev/null || true
        done
    fi

    echo -e "\e[32m[+] Vortex Web Dashboard stopped cleanly.\e[0m"
    return 0
}

cmd_status() {
    local pid
    if pid=$(_is_running); then
        echo -e "\e[32m[+] Status: RUNNING (PID: $pid)\e[0m"
        if command -v curl &>/dev/null; then
            local health
            health=$(curl -fsS "http://127.0.0.1:${PORT}/api/health" 2>/dev/null || true)
            [ -n "$health" ] && echo -e "    Health : \e[36m$health\e[0m"
        fi
        echo -e "    Main   : \e[36mhttp://localhost:${PORT}\e[0m"
        echo -e "    Hub    : \e[36mhttp://localhost:${PORT}/bettercap\e[0m"
        return 0
    else
        echo -e "\e[33m[-] Status: STOPPED\e[0m"
        return 1
    fi
}

cmd_logs() {
    if [ ! -f "$LOG_FILE" ]; then
        echo -e "\e[33m[!] No log file at $LOG_FILE\e[0m"
        return 0
    fi
    tail -n 60 "$LOG_FILE"
}

case "${1:-}" in
    start)   cmd_start ;;
    stop)    cmd_stop ;;
    restart) cmd_stop && cmd_start ;;
    status)  cmd_status ;;
    logs)    cmd_logs ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|logs}"
        exit 1
        ;;
esac
