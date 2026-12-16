#!/bin/bash
# =============================================================================
#  VORTEX FRAMEWORK — Module 5: Dynamic Plugin & Hook Manager
#  Discovers, validates, lists, and executes extension modules in plugins/.
# =============================================================================

PLUGIN_IDS=()
PLUGIN_NAMES=()
PLUGIN_DESCS=()
PLUGIN_STAGES=()
PLUGIN_VERSIONS=()
PLUGIN_PATHS=()

# -----------------------------------------------------------------------------
# _extract_plugin_meta <file> <key>
# Extracts '# VORTEX_PLUGIN_<KEY>: value' from a plugin file header.
# -----------------------------------------------------------------------------
_extract_plugin_meta() {
    local file="$1"
    local key="$2"
    grep -m 1 -E "^# *VORTEX_PLUGIN_${key}:" "$file" 2>/dev/null \
        | sed -E "s/^# *VORTEX_PLUGIN_${key}:[[:space:]]*//" \
        | tr -d '\r'
}

# -----------------------------------------------------------------------------
# discover_plugins [plugins_dir]
# Populates parallel arrays with metadata for all valid plugins in plugins/.
# -----------------------------------------------------------------------------
discover_plugins() {
    local plugins_dir="${1:-${PLUGINS_DIR:-./plugins}}"

    PLUGIN_IDS=()
    PLUGIN_NAMES=()
    PLUGIN_DESCS=()
    PLUGIN_STAGES=()
    PLUGIN_VERSIONS=()
    PLUGIN_PATHS=()

    if [ ! -d "$plugins_dir" ]; then
        return 0
    fi

    local file
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        local pid pname pdesc pstage pver
        pid=$(_extract_plugin_meta "$file" "ID")
        pname=$(_extract_plugin_meta "$file" "NAME")
        pdesc=$(_extract_plugin_meta "$file" "DESC")
        pstage=$(_extract_plugin_meta "$file" "STAGE")
        pver=$(_extract_plugin_meta "$file" "VERSION")

        [ -z "$pid" ] && pid="$(basename "$file" | sed -E 's/\.(sh|py)$//')"
        [ -z "$pname" ] && pname="$pid"
        [ -z "$pdesc" ] && pdesc="Extension module"
        [ -z "$pstage" ] && pstage="standalone"
        [ -z "$pver" ] && pver="1.0.0"

        PLUGIN_IDS+=("$pid")
        PLUGIN_NAMES+=("$pname")
        PLUGIN_DESCS+=("$pdesc")
        PLUGIN_STAGES+=("$pstage")
        PLUGIN_VERSIONS+=("$pver")
        PLUGIN_PATHS+=("$file")
    done < <(find "$plugins_dir" -maxdepth 1 -type f \( -name "*.sh" -o -name "*.py" \) | sort)

    return 0
}

# -----------------------------------------------------------------------------
# execute_plugin_file <plugin_path> [iface] [workspace] [log_dir]
# Runs a single plugin (.sh or .py) with standardized environment & arguments.
# -----------------------------------------------------------------------------
execute_plugin_file() {
    local plugin_path="$1"
    local iface="${2:-${SELECTED_IFACE:-}}"
    local workspace="${3:-${WORKSPACE_DIR:-./workspace}}"
    local log_dir="${4:-${LOG_DIR:-./workspace/logs}}"

    if [ ! -f "$plugin_path" ]; then
        echo -e "\e[31m[-] Plugin not found: $plugin_path\e[0m"
        return 1
    fi

    export VORTEX_IFACE="$iface"
    export VORTEX_WORKSPACE="$workspace"
    export VORTEX_LOG_DIR="$log_dir"

    local args=(--workspace "$workspace" --log-dir "$log_dir")
    [ -n "$iface" ] && args+=(--iface "$iface")

    local pname
    pname=$(_extract_plugin_meta "$plugin_path" "NAME")
    echo -e "\n\e[35m[*] Executing Plugin:\e[0m \e[36m${pname:-$(basename "$plugin_path")}\e[0m"

    if [[ "$plugin_path" == *.py ]]; then
        python3 "$plugin_path" "${args[@]}"
    else
        bash "$plugin_path" "${args[@]}"
    fi
}

# -----------------------------------------------------------------------------
# run_plugin_hooks <stage> [iface] [workspace] [log_dir]
# Runs all enabled plugins registered for <stage>.
# -----------------------------------------------------------------------------
run_plugin_hooks() {
    local target_stage="$1"
    local iface="${2:-}"
    local workspace="${3:-${WORKSPACE_DIR:-./workspace}}"
    local log_dir="${4:-${LOG_DIR:-./workspace/logs}}"

    [ "${ENABLE_PLUGINS:-true}" != "true" ] && return 0

    discover_plugins "${PLUGINS_DIR:-./plugins}"
    local i
    for ((i = 0; i < ${#PLUGIN_PATHS[@]}; i++)); do
        if [ "${PLUGIN_STAGES[$i]}" = "$target_stage" ]; then
            execute_plugin_file "${PLUGIN_PATHS[$i]}" "$iface" "$workspace" "$log_dir"
        fi
    done
    return 0
}

# -----------------------------------------------------------------------------
# display_plugin_menu [iface] [workspace] [log_dir]
# Interactive CLI menu to browse and invoke registered extension plugins.
# -----------------------------------------------------------------------------
display_plugin_menu() {
    local iface="${1:-}"
    local workspace="${2:-${WORKSPACE_DIR:-./workspace}}"
    local log_dir="${3:-${LOG_DIR:-./workspace/logs}}"

    discover_plugins "${PLUGINS_DIR:-./plugins}"

    echo -e "\n\e[35m  ╔══════════════════════════════════════════════════════════════════════╗\e[0m"
    echo -e "\e[35m  ║               REGISTERED VORTEX EXTENSION PLUGINS                  ║\e[0m"
    echo -e "\e[35m  ╚══════════════════════════════════════════════════════════════════════╝\e[0m"

    if [ "${#PLUGIN_PATHS[@]}" -eq 0 ]; then
        echo -e "  \e[33m[!] No plugins found in ${PLUGINS_DIR:-./plugins}.\e[0m"
        return 0
    fi

    local i
    for ((i = 0; i < ${#PLUGIN_PATHS[@]}; i++)); do
        local num=$((i + 1))
        printf "  \e[36m[%d]\e[0m \e[1m%-38s\e[0m \e[33m[%s]\e[0m\n" \
            "$num" "${PLUGIN_NAMES[$i]}" "${PLUGIN_STAGES[$i]}"
        printf "      \e[2m%s (v%s)\e[0m\n" "${PLUGIN_DESCS[$i]}" "${PLUGIN_VERSIONS[$i]}"
    done
    echo -e "  \e[36m[A]\e[0m \e[1mRun All Plugins Sequentially\e[0m"
    echo -e "  \e[36m[0]\e[0m Return / Exit\n"

    read -rp "  [?] Select plugin to execute [0-${#PLUGIN_PATHS[@]}, or A]: " choice
    case "$choice" in
        0|"")
            return 0
            ;;
        [aA])
            for ((i = 0; i < ${#PLUGIN_PATHS[@]}; i++)); do
                execute_plugin_file "${PLUGIN_PATHS[$i]}" "$iface" "$workspace" "$log_dir"
            done
            ;;
        *)
            if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "${#PLUGIN_PATHS[@]}" ]; then
                local idx=$((choice - 1))
                execute_plugin_file "${PLUGIN_PATHS[$idx]}" "$iface" "$workspace" "$log_dir"
            else
                echo -e "\e[31m[-] Invalid plugin selection.\e[0m"
                return 1
            fi
            ;;
    esac
    return 0
}
