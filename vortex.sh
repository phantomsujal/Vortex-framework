#!/bin/bash
# =============================================================================
#  VORTEX FRAMEWORK — Unified Project Launcher
#  Usage:
#    ./vortex.sh           # Interactive mode selector (CLI or Web Dashboard)
#    ./vortex.sh cli ...   # Launch CLI Orchestrator (forwards flags)
#    ./vortex.sh web       # Start Web Dashboard & keep running / show URLs
#    ./vortex.sh stop      # Stop Web Dashboard & recover network state
# =============================================================================

set -u
export PATH="/usr/local/sbin:/usr/sbin:/sbin:${PATH}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$EUID" -ne 0 ] && [ "${VORTEX_NO_ELEVATE:-0}" != "1" ]; then
    if [ -t 0 ] && command -v sudo &>/dev/null; then
        echo -e "\e[33m[*] Granting one-time root privileges for Vortex Framework...\e[0m"
        exec sudo -E "$0" "$@"
    elif { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } && command -v pkexec &>/dev/null; then
        exec pkexec env PATH="$PATH" "$0" "$@"
    fi
fi

case "${1:-}" in
    cli)
        shift
        exec bash "${SCRIPT_DIR}/vortex_orchestrator.sh" "$@"
        ;;
    web)
        shift
        exec bash "${SCRIPT_DIR}/vortex_web.sh" "${1:-start}"
        ;;
    stop)
        bash "${SCRIPT_DIR}/vortex_web.sh" stop
        if [ "$EUID" -eq 0 ]; then
            exec bash "${SCRIPT_DIR}/vortex_orchestrator.sh" --cleanup
        fi
        ;;
    "")
        echo -e "\e[35m  ╔══════════════════════════════════════════════════════════════════════╗\e[0m"
        echo -e "\e[35m  ║         🌪️   V O R T E X   F R A M E W O R K   L A U N C H E R       ║\e[0m"
        echo -e "\e[35m  ╚══════════════════════════════════════════════════════════════════════╝\e[0m"
        echo -e "  \e[36m[1]\e[0m Launch CLI Orchestrator (Workflows 1–5)"
        echo -e "  \e[36m[2]\e[0m Start Web Operations Dashboard (http://localhost:1337)"
        echo -e "  \e[36m[3]\e[0m Start Both (Web Dashboard in background + CLI Orchestrator)"
        echo -e "  \e[36m[4]\e[0m Stop Web Dashboard & Restore Network State"
        echo ""
        read -rp "  [?] Choose launch mode [1-4, default: 1]: " mode
        case "${mode:-1}" in
            1) exec bash "${SCRIPT_DIR}/vortex_orchestrator.sh" ;;
            2) exec bash "${SCRIPT_DIR}/vortex_web.sh" start ;;
            3)
                bash "${SCRIPT_DIR}/vortex_web.sh" start
                exec bash "${SCRIPT_DIR}/vortex_orchestrator.sh"
                ;;
            4)
                bash "${SCRIPT_DIR}/vortex_web.sh" stop
                [ "$EUID" -eq 0 ] && exec bash "${SCRIPT_DIR}/vortex_orchestrator.sh" --cleanup
                ;;
            *) echo "Invalid selection."; exit 1 ;;
        esac
        ;;
    *)
        exec bash "${SCRIPT_DIR}/vortex_orchestrator.sh" "$@"
        ;;
esac
