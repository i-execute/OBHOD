#!/usr/bin/env bash
set -euo pipefail
set +x

INSTALL_OVERRIDE_TOKEN="${OBHOD_INSTALL_TOKEN-}"
INSTALL_OVERRIDE_API_ID="${OBHOD_INSTALL_API_ID-}"
INSTALL_OVERRIDE_API_HASH="${OBHOD_INSTALL_API_HASH-}"
INSTALL_OVERRIDE_ADMIN_ID="${OBHOD_INSTALL_ADMIN_ID-}"
INSTALL_OVERRIDE_TOKEN_SET="${OBHOD_INSTALL_TOKEN+x}"
INSTALL_OVERRIDE_API_ID_SET="${OBHOD_INSTALL_API_ID+x}"
INSTALL_OVERRIDE_API_HASH_SET="${OBHOD_INSTALL_API_HASH+x}"
INSTALL_OVERRIDE_ADMIN_ID_SET="${OBHOD_INSTALL_ADMIN_ID+x}"
unset OBHOD_INSTALL_TOKEN OBHOD_INSTALL_API_ID OBHOD_INSTALL_API_HASH OBHOD_INSTALL_ADMIN_ID

APP_NAME="obhod"
PREFIX="${OBHOD_PREFIX:-/opt/obhod}"
CONF_DIR="${OBHOD_CONF_DIR:-/etc/obhod}"
ENV_FILE="$CONF_DIR/obhod.env"
STATE_DIR="${OBHOD_STATE_DIR:-/var/lib/obhod}"
SERVICE="/etc/systemd/system/obhod.service"
UNIT_SRC="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/obhod.service"
PAYLOAD_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${OBHOD_PYTHON:-python3}"
DEV=0
CMD=""
ASSUME_YES=0
SKIP_DEPS=0
PURGE_ALL=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    install|uninstall|nuke|status|restart|stop|start|logs|update|reinstall|help) CMD="$1" ;;
    --dev) DEV=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --prefix=*) PREFIX="${1#*=}" ;;
    --env-file=*) ENV_FILE="${1#*=}"; CONF_DIR="$(dirname -- "$ENV_FILE")" ;;
    --python=*) PYTHON_BIN="${1#*=}" ;;
    --skip-deps) SKIP_DEPS=1 ;;
    --purge-all) PURGE_ALL=1 ;;
    --help|-h) CMD="help" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

[ -n "$CMD" ] || CMD="install"

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

trap '[ -n "${_SPINNER_PID:-}" ] && kill "$_SPINNER_PID" 2>/dev/null; loud_tty' EXIT

ui_init() {
  COLOR=0
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${OBHOD_NO_UI:-0}" != "1" ] && [ "${TERM:-dumb}" != "dumb" ]; then
    COLOR=1
  fi
  if [ "$COLOR" = "1" ]; then
    C_RESET=$'\033[0m'
    C_DIM=$'\033[38;2;150;152;170m'
    C_BOLD=$'\033[1m'
    C_SURFACE=$'\033[48;2;12;18;48m'
    C_FRAME=$'\033[38;2;124;146;224m'
    C_ACC=$'\033[38;2;96;176;255m'
    C_OK=$'\033[38;2;160;198;238m'
    C_WARN=$'\033[38;2;214;224;250m'
    C_BAD=$'\033[38;2;88;98;196m'
    C_HEAD=$'\033[1;38;2;242;246;255m'
  else
    C_RESET=""
    C_DIM=""
    C_BOLD=""
    C_SURFACE=""
    C_FRAME=""
    C_ACC=""
    C_OK=""
    C_WARN=""
    C_BAD=""
    C_HEAD=""
  fi
STEP_TOTAL=0
  STEP_NOW=0
  _SPINNER_PID=""
  _SPN_I=0
  _SPN_FRAMES=('/' '-' '\' '|' '/' '-' '\' '|' '/' '-')
  if ! locale charmap 2>/dev/null | grep -qi utf-8; then _SPN_FRAMES=('/' '-' '\\' '|'); fi
  spinner_start() {
    local msg="$1"
    if [ -t 2 ] && [ "$COLOR" = "1" ]; then
      ( idx=0; while true; do printf '\r  %s %s%s   ' "${_SPN_FRAMES[idx % ${#_SPN_FRAMES[@]}]}" "$C_DIM" "$msg" >&2; idx=$((idx+1)); sleep 0.08; done ) & _SPINNER_PID=$!; disown 2>/dev/null || true
    else
      printf '      .. %s\n' "$msg" >&2
    fi
  }
  spinner_ok() {
    local msg="$1" extra="${2:-}"
    if [ -n "$_SPINNER_PID" ]; then kill "$_SPINNER_PID" 2>/dev/null || true; wait "$_SPINNER_PID" 2>/dev/null || true; _SPINNER_PID=""; printf '\r  %sv%s %s' "$C_OK" "$C_RESET" "$msg" >&2; [ -n "$extra" ] && printf ' %s%s%s' "$C_DIM" "$extra" "$C_RESET" >&2; printf '          \n' >&2; else printf '      %sok%s %s\n' "$C_OK" "$C_RESET" "$msg" >&2; fi
  }
  spinner_fail() {
    local msg="$1"; if [ -n "$_SPINNER_PID" ]; then kill "$_SPINNER_PID" 2>/dev/null || true; wait "$_SPINNER_PID" 2>/dev/null || true; _SPINNER_PID=""; printf '\r  %sx%s %s          \n' "$C_BAD" "$C_RESET" "$msg" >&2; else printf '      %sxx%s %s\n' "$C_BAD" "$C_RESET" "$msg" >&2; fi
  }
}

hr() {
  printf '\n'
}

banner() {
  local mode="system install"
  if [ "$DEV" = "1" ]; then
    mode="dev install, no root, no systemd"
  fi
  printf '\n'
  if [ "$COLOR" = "1" ]; then
    printf '  %s+===============================================+%s\n' "$C_FRAME" "$C_RESET"
    printf '  %s|%s  %sOBHOD%s                                        %s|%s\n' "$C_FRAME" "$C_SURFACE" "$C_HEAD" "$C_SURFACE" "$C_FRAME" "$C_RESET"
    printf '  %s|%s  %stelegram control bot: xray-core & freeturn%s   %s|%s\n' "$C_FRAME" "$C_SURFACE" "$C_DIM" "$C_SURFACE" "$C_FRAME" "$C_RESET"
    printf '  %s+===============================================+%s\n' "$C_FRAME" "$C_RESET"
  else
    printf '  %s%sOBHOD%s\n' "$C_HEAD" "$C_BOLD" "$C_RESET"
    printf '  %stelegram control bot: xray-core & freeturn%s\n' "$C_DIM" "$C_RESET"
  fi
  printf '  %s/ %s%s\n\n' "$C_ACC" "$mode" "$C_RESET"
}

kv() {
  printf '    %s%-9s%s %s\n' "$C_DIM" "$1" "$C_RESET" "$2"
}

step() {
  STEP_NOW=$((STEP_NOW + 1))
  local total=""
  local bar=""
  if [ "$STEP_TOTAL" -gt 0 ]; then
    total="$STEP_NOW/$STEP_TOTAL"
    local filled=$((STEP_NOW * 20 / STEP_TOTAL))
    local empty=$((20 - filled))
    bar=" ["
    for i in $(seq 1 $filled); do bar="${bar}#"; done
    for i in $(seq 1 $empty); do bar="${bar}."; done
    bar="${bar}]"
  else
    total="*"
  fi
  printf '\n%s[%s]%s %s%s%s%s\n' "$C_ACC" "$total" "$C_RESET" "$C_BOLD" "$*" "$C_DIM" "$bar" "$C_RESET"
}

note_line() {
  printf '      %s..%s %s\n' "$C_DIM" "$C_RESET" "$*"
}

ok_line() {
  printf '      %sok%s %s\n' "$C_OK" "$C_RESET" "$*"
}

warn_line() {
  printf '      %s!!%s %s\n' "$C_WARN" "$C_RESET" "$*"
}

fail_line() {
  printf '      %sxx%s %s\n' "$C_BAD" "$C_RESET" "$*" >&2
}

owned_runtime_file() {
  local path="$1" owner links mode
  [ -f "$path" ] && [ ! -L "$path" ] || return 1
  [ "$(realpath -m -- "$path" 2>/dev/null)" = "$path" ] || return 1
  read -r owner links mode < <(stat -c '%u %h %a' -- "$path" 2>/dev/null) || return 1
  [ "$links" = "1" ] && { [ "$owner" = "0" ] || [ "$owner" = "$(id -u)" ]; } && [[ "$mode" =~ ^[0-7]{3,4}$ ]] && [ $((8#$mode & 022)) -eq 0 ]
}

owned_runtime_directory() {
  local path="$1" owner mode
  [ "$(realpath -m -- "$path" 2>/dev/null)" = "$path" ] || return 1
  [ -e "$path" ] || return 0
  [ -d "$path" ] && [ ! -L "$path" ] || return 1
  read -r owner mode < <(stat -c '%u %a' -- "$path" 2>/dev/null) || return 1
  { [ "$owner" = "0" ] || [ "$owner" = "$(id -u)" ]; } && [[ "$mode" =~ ^[0-7]{3,4}$ ]] && [ $((8#$mode & 022)) -eq 0 ]
}

unit_exec_matches() {
  local path="$1" start="$2" pre="${3:-}" actual size
  size="$(stat -c '%s' -- "$path" 2>/dev/null)" || return 1
  [ "$size" -le 65536 ] || return 1
  actual="$(sed -nE 's/^[[:space:]]*(Exec[A-Za-z]*[[:space:]]*=.*)$/\1/p' "$path")" || return 1
  if [ -n "$pre" ]; then
    [ "$actual" = "$pre"$'\n'"$start" ]
  else
    [ "$actual" = "$start" ]
  fi
}

managed_xray_unit() {
  local path="$1" name="${1##*/}" ident
  owned_runtime_file "$path" || return 1
  if [ "$name" = "xray.service" ]; then
    grep -Fxq 'Description=Xray Service' "$path" &&
      grep -Fxq 'Documentation=https://github.com/XTLS/Xray-core' "$path" &&
      grep -Fxq 'Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray' "$path" &&
      grep -Fxq 'Environment=GODEBUG=multipathtcp=0' "$path" &&
      grep -Fxq 'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE' "$path" &&
      unit_exec_matches "$path" 'ExecStart=/usr/local/bin/xray run -c /usr/local/etc/xray/config.json'
    return
  fi
  [[ "$name" =~ ^obhod-xray-([1-9][0-9]*)\.service$ ]] || return 1
  ident="${BASH_REMATCH[1]}"
  grep -Eq "^Description=OBHOD Xray Inbound #${ident}( \([A-Za-z0-9._ -]+\))?$" "$path" &&
    grep -Fxq "WorkingDirectory=/etc/obhod/xray/inbounds/inbound-$ident" "$path" &&
    unit_exec_matches "$path" "ExecStart=/usr/local/bin/xray run -c /etc/obhod/xray/inbounds/inbound-$ident/config.json" "ExecStartPre=/bin/mkdir -p /var/log/obhod/xray/inbound-$ident"
}

managed_xray_unit_paths() {
  local directory="${1:-/etc/systemd/system}" path
  for path in "$directory/xray.service" "$directory"/obhod-xray-*.service; do
    if managed_xray_unit "$path"; then printf '%s\n' "$path"; fi
  done
}

core_xray_summary() {
  if [ "$DEV" = "1" ]; then
    printf 'managed in bot'
    return 0
  fi
  local st="" path active=0 total=0
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    total=$((total + 1))
    if command -v systemctl >/dev/null 2>&1; then
      st="$(systemctl is-active "${path##*/}" 2>/dev/null || true)"
      if [ "$st" = "active" ]; then active=$((active + 1)); fi
    fi
  done < <(managed_xray_unit_paths "${1:-/etc/systemd/system}")
  if [ "$total" -gt 0 ]; then
    printf '%s/%s daemons active' "$active" "$total"
  elif [ -x /usr/local/bin/xray ]; then
    printf 'installed (no managed daemons found)'
  else
    printf 'not installed yet (manage in bot)'
  fi
}

core_freeturn_summary() {
  if [ "$DEV" = "1" ]; then
    printf 'managed in bot'
    return 0
  fi
  local st="" wg=""
  if command -v systemctl >/dev/null 2>&1; then
    st="$(systemctl is-active free-turn-proxy.service 2>/dev/null || true)"
  fi
  if command -v ip >/dev/null 2>&1 && ip link show ft-wg0 >/dev/null 2>&1; then
    wg=", ft-wg0 up"
  fi
  if [ "$st" = "active" ]; then
    printf 'active (systemd%s)' "$wg"
    return 0
  fi
  if command -v docker >/dev/null 2>&1; then
    if [ "$(docker inspect -f '{{.State.Status}}' free-turn-proxy 2>/dev/null || true)" = "running" ]; then
      printf 'active (docker%s)' "$wg"
      return 0
    fi
  fi
  if [ -d /opt/free-turn-proxy ] || [ -f /etc/systemd/system/free-turn-proxy.service ]; then
    printf 'installed (%s%s)' "${st:-stopped}" "$wg"
  else
    printf 'not installed yet (manage in bot)'
  fi
}

summary_box() {
  local service_state="no unit in dev mode"
  if [ -n "$SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
    service_state="$(systemctl is-active obhod.service 2>/dev/null || true)"
    [ -n "$service_state" ] || service_state="unknown"
  fi
  if [ "$COLOR" = "1" ]; then
    printf '\n  %s+= %sdone%s =====================================+%s\n' "$C_OK" "$C_BOLD" "$C_OK" "$C_RESET"
  else
    printf '\n  %s%sdone%s\n\n' "$C_OK" "$C_BOLD" "$C_RESET"
  fi
  kv "payload" "$PREFIX"
  kv "config" "$ENV_FILE"
  kv "state" "$STATE_DIR"
  kv "service" "$service_state"
  kv "xray" "$(core_xray_summary)"
  kv "freeturn" "$(core_freeturn_summary)"
  kv "command" "$CLI_BIN"
  printf '\n'
  if [ "$DEV" = "1" ]; then
    kv "run it" "OBHOD_ENV=$ENV_FILE $PREFIX/venv/bin/python -m BOT"
  else
    kv "manage" "obhod"
    kv "logs" "journalctl -u obhod -f"
    kv "open" "/start or /help in the bot from the admin account"
  fi
  if [ "$COLOR" = "1" ]; then
    printf '  %s+===============================================+%s\n\n' "$C_OK" "$C_RESET"
  else
    printf '\n'
  fi
}

count_files() {
  find "$1" -type f 2>/dev/null | wc -l | tr -d ' '
}

plural_files() {
  if [ "$1" = "1" ]; then
    printf '%s file' "$1"
  else
    printf '%s files' "$1"
  fi
}

CLI_BIN="/usr/local/bin/obhod"
if [ "$DEV" = "1" ]; then
  PREFIX="${HOME}/.obhod/app"
  CONF_DIR="${HOME}/.obhod/etc"
  ENV_FILE="$CONF_DIR/obhod.env"
  STATE_DIR="${HOME}/.obhod/state"
  CLI_BIN="${HOME}/.obhod/bin/obhod"
  SERVICE=""
fi

require_root() {
  if [ "$(id -u)" != "0" ]; then
    cat >&2 <<EOF
error: the installer must run as root.

run it again with root privileges, for example:

  sudo bash $0 ${CMD}

nothing was changed. the bot service is installed system wide and needs root to
write $PREFIX, $CONF_DIR, $STATE_DIR and the systemd unit.
EOF
    exit 1
  fi
}

gen_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

tty_present() {
  if [ -t 0 ]; then
    return 0
  fi
  if [ -r /dev/tty ] && ( exec 3</dev/tty ) 2>/dev/null; then
    return 0
  fi
  return 1
}

TTY_ECHO_OFF=0

quiet_tty() {
  if [ "$TTY_ECHO_OFF" = "1" ]; then
    return 0
  fi
  if tty_present && stty -echo </dev/tty 2>/dev/null; then
    TTY_ECHO_OFF=1
  fi
  return 0
}

loud_tty() {
  if [ "$TTY_ECHO_OFF" = "1" ]; then
    stty echo </dev/tty 2>/dev/null || true
    TTY_ECHO_OFF=0
  fi
  return 0
}

mask_token() {
  local v="$1"
  if [ -z "$v" ]; then
    printf ''
    return
  fi
  if [[ "$v" =~ ^[0-9]{1,20}:[A-Za-z0-9_-]+$ ]]; then printf '%s:****' "${v%%:*}"; else printf '****'; fi
}

mask_hash() {
  if [ -n "$1" ]; then printf '****'; fi
}

read_value() {
  local prompt="$1" current="$2" value="" silent="${3:-0}"
  if [ "$ASSUME_YES" = "1" ] && [ -n "$current" ]; then
    printf '%s' "$current"
    return 0
  fi
  if ! tty_present; then
    die "there is no terminal to read the credentials, pipe the script into bash is not enough, run bash $0 ${CMD} from a terminal or pass --env-file with the keys"
  fi
  local hint=""
  if [ -n "$current" ] && [ "$silent" = "1" ]; then
    case "$prompt" in
      *token*) hint=" [$(mask_token "$current")] " ;;
      *hash*) hint=" [$(mask_hash "$current")] " ;;
      *) hint=" [****] " ;;
    esac
    if [ "$ASSUME_YES" != "1" ]; then
      printf '      current: %s\n' "$hint" >&2
    fi
  elif [ -n "$current" ]; then
    if [[ "$current" =~ ^[0-9]+$ ]]; then hint=" [$current] "; else hint=" [****] "; fi
    if [ "$ASSUME_YES" != "1" ]; then
      printf '      current: %s\n' "$hint" >&2
    fi
  fi
  if [ "$silent" = "1" ]; then
    prompt="${prompt%: }"
    prompt="$prompt${hint}(hidden, enter to keep): "
  else
    prompt="${prompt%: }"
    prompt="$prompt${hint}(enter to keep): "
  fi
  printf '%s' "$prompt" >&2
  if [ "$silent" = "1" ]; then
    value=""
    if [ -t 0 ]; then
      exec 3<&0
    elif [ -r /dev/tty ]; then
      exec 3</dev/tty
    else
      if [ -t 0 ]; then read -rs value || true; else read -rs value </dev/tty || true; fi
      printf '\n' >&2
      [ -z "$value" ] && value="$current"
      printf '%s' "$value"
      return 0
    fi
    old_stty=""
    if command -v stty >/dev/null 2>&1; then
      old_stty=$(stty -g <&3 2>/dev/null || true)
      stty -echo <&3 2>/dev/null || true
      if command -v timeout >/dev/null 2>&1; then
        trap 'timeout 1 stty "$old_stty" <&3 2>/dev/null || true; printf "\n" >&2' EXIT INT TERM
      else
        trap 'stty "$old_stty" <&3 2>/dev/null || true; printf "\n" >&2' EXIT INT TERM
      fi
    fi
    while IFS= read -rs -n1 char <&3 2>/dev/null; do
      if [ -z "$char" ]; then
        break
      elif [ "$char" = "$(printf '\177')" ] || [ "$char" = "$(printf '\b')" ]; then
        if [ -n "$value" ]; then
          value="${value%?}"
          printf '\b \b' >&2
        fi
      elif [ "$char" = "$(printf '\003')" ]; then
        printf '\n' >&2
        [ -n "$old_stty" ] && stty "$old_stty" <&3 2>/dev/null || true
        trap - EXIT INT TERM
        exec 3<&-
        kill -INT $$
      else
        value="$value$char"
        printf '*' >&2
      fi
    done
    [ -n "$old_stty" ] && stty "$old_stty" <&3 2>/dev/null || true
    trap - EXIT INT TERM
    exec 3<&-
    printf '\n' >&2
  else
    if [ -t 0 ]; then
      read -r value || true
    else
      read -r value </dev/tty || true
    fi
  fi
  if [ -z "$value" ]; then
    value="$current"
  fi
  printf '%s' "$value"
}

trim_env_value() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "$value"
}

env_get() {
  local key="$1" raw line name value result=""
  if [ -L "$ENV_FILE" ]; then die "the existing environment could not be read safely"; fi
  [ -f "$ENV_FILE" ] || return 0
  while IFS= read -r raw || [ -n "$raw" ]; do
    line="$(trim_env_value "$raw")"
    case "$line" in export\ *) line="$(trim_env_value "${line#export }")" ;; esac
    case "$line" in *=*) ;; *) continue ;; esac
    name="$(trim_env_value "${line%%=*}")"
    [ "$name" = "$key" ] || continue
    value="$(trim_env_value "${line#*=}")"
    if [ "${#value}" -ge 2 ]; then
      case "$value" in \"*\"|\'*\') value="${value:1:${#value}-2}" ;; esac
    fi
    result="$value"
  done < "$ENV_FILE"
  printf '%s' "$result"
}

check_credential() {
  local name="$1" value="$2"
  case "$value" in
    *[![:print:]]*) die "$name must not contain control characters or newlines" ;;
  esac
  case "$value" in
    *=*) die "$name must not contain an equals sign" ;;
  esac
  [ "${#value}" -le 200 ] || die "$name is too long"
}

managed_path() {
  local label="$1" path="$2" part cursor="" owner mode
  local -a parts
  case "$path" in
    /*) ;;
    *) die "$label must be an absolute path" ;;
  esac
  if [[ "$path" == *$'\n'* || "$path" == *$'\r'* || "$path" == *$'\t'* || "$path" == *'//' ]]; then
    die "$label contains an unsafe path component"
  fi
  case "$path" in
    */./*|*/../*|*/.|*/..) die "$label must not contain dot path components" ;;
  esac
  if [ "$DEV" = "0" ] && [[ ! "$path" =~ ^(/[A-Za-z0-9_.-]+)+$ ]]; then
    die "$label contains unsupported characters"
  fi
  case "$path" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/var/lib|/var/log|/var/cache|/var/tmp|/etc/systemd|/usr/local|/usr/local/bin|/usr/local/etc)
      die "$label is a shared system directory"
      ;;
  esac
  IFS='/' read -r -a parts <<< "${path#/}"
  for part in "${parts[@]}"; do
    cursor="$cursor/$part"
    if [ -L "$cursor" ]; then
      die "$label must not traverse symbolic links"
    fi
    if [ -e "$cursor" ] && [ "$DEV" = "0" ]; then
      owner="$(stat -c '%u' "$cursor" 2>/dev/null || echo unknown)"
      mode="$(stat -c '%a' "$cursor" 2>/dev/null || echo unknown)"
      if [ "$owner" != "0" ] || [[ ! "$mode" =~ ^[0-7]{3,4}$ ]] || [ $((8#$mode & 022)) -ne 0 ]; then
        die "$label must stay under root-controlled directories"
      fi
    fi
  done
}

managed_dir() {
  local label="$1" path="$2"
  managed_path "$label" "$path"
  if [ -e "$path" ] && [ ! -d "$path" ]; then
    die "$label must be a directory"
  fi
}

managed_file() {
  local label="$1" path="$2" identity
  managed_path "$label" "$path"
  if [ -e "$path" ]; then
    [ -f "$path" ] && [ ! -L "$path" ] || die "$label must be a regular file"
    identity="$(stat -c '%h:%u' -- "$path" 2>/dev/null)" || die "$label could not be inspected"
    [ "$identity" = "1:$(id -u)" ] || die "$label must not be hard-linked or owned by another user"
  fi
}

verify_lock_identity() {
  local path="$1" descriptor="$2" actual expected
  managed_file "operation lock" "$path"
  expected="$(stat -c '%d:%i:%h:%u' -- "$path" 2>/dev/null)" || die "the operation lock could not be inspected"
  actual="$(stat -Lc '%d:%i:%h:%u' -- "/proc/self/fd/$descriptor" 2>/dev/null)" || die "the open operation lock could not be inspected"
  [ "$actual" = "$expected" ] || die "the operation lock changed during activation"
}

validate_install_paths() {
  managed_dir "install prefix" "$PREFIX"
  managed_dir "config directory" "$CONF_DIR"
  managed_file "config file" "$ENV_FILE"
  if [ "$DEV" = "0" ] && [ -z "${OBHOD_STATE_DIR:-}" ]; then
    local configured_state
    configured_state="$(env_get OBHOD_STATE_DIR)"
    if [ -n "$configured_state" ]; then STATE_DIR="$configured_state"; fi
  fi
  managed_dir "state directory" "$STATE_DIR"
  local protected name
  for protected in "$STATE_DIR" "$CONF_DIR" "${LOG_DIR:-/var/log/obhod}"; do
    [ "$protected" != "$PREFIX" ] || die "state and config must not be the install prefix"
    case "$PREFIX" in "$protected"/*) die "state and config must not contain the install prefix" ;; esac
    for name in BOT Storage venv .venv .git .obhod-src tests tools; do
      case "$protected" in "$PREFIX/$name"|"$PREFIX/$name"/*) die "state and config must not overlap managed payload directories" ;; esac
    done
  done
  if [ "$DEV" = "0" ]; then
    managed_dir "log directory" "${LOG_DIR:-/var/log/obhod}"
  fi
  if [ "$(dirname -- "$ENV_FILE")" != "$CONF_DIR" ]; then
    die "the config file must live directly in the configured directory"
  fi
}

require_data_outside_prefix() {
  local protected
  for protected in "$STATE_DIR" "$CONF_DIR" "${LOG_DIR:-/var/log/obhod}"; do
    case "$protected" in
      "$PREFIX"|"$PREFIX"/*) die "refusing to remove the install prefix while persisted data is inside it; move the data first: $protected" ;;
    esac
  done
}

ensure_private_dir() {
  local path="$1"
  case "$path" in
    /*) ;;
    *) die "$path must be an absolute directory" ;;
  esac
  managed_dir "private directory" "$path"
  case "$path" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var)
      die "$path is a shared system directory, point the config, the state and the logs at their own directory"
      ;;
  esac
  if [ ! -d "$path" ]; then
    mkdir -p "$path"
    chmod 700 "$path" || die "cannot tighten the permissions of $path"
    return 0
  fi
  local mode=""
  mode="$(stat -c '%a' "$path" 2>/dev/null || echo unknown)"
  case "$mode" in
    700|710|750|770) return 0 ;;
  esac
  warn_line "$path holds other files, its mode stays $mode, the config file itself is 0600"
}

custom_directory_owned() {
  local role="$1" path="$2" action="$3"
  [ "$DEV" = "0" ] || return 0
  case "$role:$path" in
    state:/var/lib/obhod|log:/var/log/obhod) return 0 ;;
  esac
  managed_dir "custom $role directory" "$path"
  if [ ! -e "$path" ]; then
    [ "$action" = "check" ]
    return
  fi
  "$PYTHON_BIN" -B -c '
import os,stat,sys
path,action=sys.argv[1:3]
name=".obhod-owned-directory"
expected=b"OBHOD dedicated directory v1\n"+os.fsencode(path)+b"\n"
try:
    directory=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(directory)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o022:
            raise OSError()
        try:
            descriptor=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        except FileNotFoundError:
            if action!="claim" or os.listdir(directory):
                raise OSError()
            descriptor=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
            with os.fdopen(descriptor,"wb") as stream:
                os.fchmod(stream.fileno(),0o600)
                stream.write(expected)
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(directory)
        else:
            with os.fdopen(descriptor,"rb") as stream:
                info=os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1 or info.st_mode&0o077:
                    raise OSError()
                if stream.read(len(expected)+1)!=expected:
                    raise OSError()
    finally:
        os.close(directory)
except (OSError,ValueError):
    raise SystemExit(1)
' "$path" "$action" >/dev/null 2>&1
}

claim_custom_directory() {
  local role="$1" path="$2"
  if ! custom_directory_owned "$role" "$path" claim; then
    warn_line "custom $role directory was not claimed; recursive wipe will refuse it: $path"
  fi
}

require_custom_directory() {
  local role="$1" path="$2"
  custom_directory_owned "$role" "$path" check || die "refusing to recursively remove unverified custom $role directory; retained its files: $path"
}

validate_telegram_credentials() {
  local token="$1" api_id="$2" api_hash="$3" admin_id="$4"
  check_credential BOT_TOKEN "$token"
  check_credential API_ID "$api_id"
  check_credential API_HASH "$api_hash"
  check_credential ADMIN_ID "$admin_id"
  local bot_id="${token%%:*}"
  if [[ ! "$token" =~ ^[0-9]{1,16}:[A-Za-z0-9_-]+$ ]] || [ $((10#$bot_id)) -lt 1 ] || [ $((10#$bot_id)) -gt 4503599627370495 ]; then die "bot token must look like 123456:ABC-DEF"; fi
  if [[ ! "$api_id" =~ ^[0-9]{1,10}$ ]] || [ $((10#$api_id)) -lt 1 ] || [ $((10#$api_id)) -gt 2147483647 ]; then die "api_id must be a positive number"; fi
  if [[ ! "$admin_id" =~ ^[0-9]{1,16}$ ]] || [ $((10#$admin_id)) -gt 4503599627370495 ]; then die "admin id must be a number"; fi
  if [[ ! "$api_hash" =~ ^[0-9A-Fa-f]{32}$ ]]; then die "api_hash must be 32 hex characters"; fi
}

write_env() {
  local token="$1" api_id="$2" api_hash="$3" admin_id="$4"
  validate_telegram_credentials "$token" "$api_id" "$api_hash" "$admin_id"
  ensure_private_dir "$CONF_DIR"
  printf '%s\0%s\0%s\0%s\0' "$token" "$api_id" "$api_hash" "$admin_id" | "$PYTHON_BIN" -B -c '
import os, sys, tempfile
from pathlib import Path
path = Path(sys.argv[1])
state, sub_port, api_port = sys.argv[2:5]
try:
    token, api_id, api_hash, admin_id, end = sys.stdin.buffer.read().decode("utf-8").split("\0")
    if end or path.is_symlink():
        raise ValueError()
    values = dict(BOT_TOKEN=token, API_ID=api_id, API_HASH=api_hash, ADMIN_ID=admin_id,
                  OBHOD_STATE_DIR=state, OBHOD_SUB_PORT=sub_port, OBHOD_API_PORT=api_port)
    defaults = {"OBHOD_LOG_LEVEL": "INFO", "OBHOD_EMOJI": "0"}
    seen = set()
    output = []
    old = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
    for raw in old:
        line = raw.strip()
        if line.startswith("export "):
            line = line[7:].strip()
        name, sep, _ = line.partition("=")
        key = name.strip() if sep else ""
        if key in values:
            if key not in seen:
                output.append(f"{key}={values[key]}")
                seen.add(key)
        else:
            output.append(raw)
            if key in defaults:
                seen.add(key)
    for key, value in {**values, **defaults}.items():
        if key not in seen:
            output.append(f"{key}={value}")
    fd, temporary = tempfile.mkstemp(prefix=".obhod-env-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write("\n".join(output) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        folder = os.open(path.parent, os.O_RDONLY)
        try: os.fsync(folder)
        finally: os.close(folder)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)
except (OSError, ValueError, UnicodeError):
    sys.stderr.write("error: the Telegram environment could not be saved safely\n")
    raise SystemExit(1)
' "$ENV_FILE" "$STATE_DIR" "${SUB_PORT:-2096}" "${API_PORT:-62789}"
}

port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -lntu 2>/dev/null | awk -v want="$port" 'NR > 1 { n = split($5, parts, ":"); if (parts[n] == want) { found = 1 } } END { exit(found ? 0 : 1) }'
    return $?
  fi
  if [ -r /proc/net/tcp ] || [ -r /proc/net/tcp6 ] || [ -r /proc/net/udp ] || [ -r /proc/net/udp6 ]; then
    local hex
    hex="$(printf '%04X' "$port")"
    awk -v want="$hex" 'FNR > 1 { split($2, parts, ":"); if (parts[2] == want) { found = 1 } } END { exit(found ? 0 : 1) }' \
      /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null
    return $?
  fi
  return 1
}

pick_port() {
  local preferred="$1" candidate="$1" limit
  limit=$((preferred + 400))
  while [ "$candidate" -le "$limit" ] && [ "$candidate" -le 65535 ]; do
    if [ "$candidate" -gt 1023 ] && ! port_listening "$candidate"; then
      printf '%s' "$candidate"
      return 0
    fi
    candidate=$((candidate + 1))
  done
  return 1
}

port_owned_by_us() {
  local port="$1"
  if ! command -v ss >/dev/null 2>&1; then
    return 1
  fi
  local info
  info="$(ss -lntup 2>/dev/null | awk -v want="$port" 'NR > 1 { n = split($5, parts, ":"); if (parts[n] == want) { print $0 } }' || true)"
  case "$info" in
    *'"xray"'*|*'"obhod"'*|*"$PREFIX"*) return 0 ;;
  esac
  return 1
}

persisted_sub_port() {
  "${PYTHON_BIN:-python3}" - "$STATE_DIR/state.json" <<'PY_SUBPORT'
import json, os, stat, sys
try:
    descriptor = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 64 * 1024 * 1024:
            raise OSError()
        body = json.load(handle)
    xray = body.get("xray", {})
    top = body.get("sub_port", 0)
    nested = xray.get("sub_port", 0)
    if any(type(value) is not int or not 0 <= value <= 65535 for value in (top, nested)):
        raise ValueError()
    candidate = nested if nested not in {0, 2096} else top or nested
    if 1 <= candidate <= 65535 and candidate not in {80, 443}:
        print(candidate)
except (OSError, ValueError, TypeError, AttributeError):
    pass
PY_SUBPORT
}

pick_random_sub_port() {
  local candidate
  while read -r candidate; do
    if [ "$candidate" -ne "$API_PORT" ] && ! port_listening "$candidate"; then
      printf '%s' "$candidate"
      return 0
    fi
  done < <("${PYTHON_BIN:-python3}" -c 'import secrets; print(*secrets.SystemRandom().sample(range(20000,60000),256),sep="\n")')
  return 1
}

resolve_ports() {
  local saved_sub saved_api state_sub existing_sub
  saved_sub="$(env_get OBHOD_SUB_PORT)"
  saved_api="$(env_get OBHOD_API_PORT)"
  state_sub="$(persisted_sub_port)"
  existing_sub="${state_sub:-$saved_sub}"
  API_PORT="${OBHOD_API_PORT:-${saved_api:-62789}}"
  PORT_NOTES=""
  if [[ ! "$API_PORT" =~ ^[0-9]{1,5}$ ]] || [ $((10#$API_PORT)) -lt 1 ] || [ $((10#$API_PORT)) -gt 65535 ]; then die "API port must be between 1 and 65535"; fi
  API_PORT=$((10#$API_PORT))
  SUB_PORT="${state_sub:-${OBHOD_SUB_PORT:-$saved_sub}}"
  if [ -z "$SUB_PORT" ]; then
    SUB_PORT="$(pick_random_sub_port)" || die "no free subscription backend port was found"
  fi
  if [[ ! "$SUB_PORT" =~ ^[0-9]{1,5}$ ]] || [ $((10#$SUB_PORT)) -lt 1 ] || [ $((10#$SUB_PORT)) -gt 65535 ]; then die "subscription port must be between 1 and 65535"; fi
  SUB_PORT=$((10#$SUB_PORT))
  if [ "$SUB_PORT" = 80 ] || [ "$SUB_PORT" = 443 ]; then die "the subscription backend cannot use port 80 or 443"; fi
  if [ "$API_PORT" = "$SUB_PORT" ]; then
    local next_api
    next_api="$(pick_port "$((API_PORT + 1))")" || die "the subscription and API require separate free ports"
    PORT_NOTES="$PORT_NOTES api:$API_PORT->$next_api"
    API_PORT="$next_api"
  fi
  if port_listening "$SUB_PORT"; then
    if port_owned_by_us "$SUB_PORT"; then
      ok_line "port $SUB_PORT already belongs to xray/obhod, keeping it"
    elif [ -n "$existing_sub" ]; then
      PORT_NOTES="$PORT_NOTES subscription:$SUB_PORT-busy"
      warn_line "saved subscription port $SUB_PORT is busy; the other service is left alone, resolve the conflict in the bot"
    else
      local free
      free="$(pick_random_sub_port)" || die "no free subscription backend port was found"
      PORT_NOTES="$PORT_NOTES subscription:$SUB_PORT->$free"
      warn_line "subscription port $SUB_PORT is busy; using $free, the other service is left alone"
      SUB_PORT="$free"
    fi
  fi
  if port_listening "$API_PORT"; then
    if port_owned_by_us "$API_PORT"; then
      ok_line "port $API_PORT already belongs to xray/obhod, keeping it"
    else
      local free
      free="$(pick_port "$((API_PORT + 1))" || true)"
      if [ -n "$free" ]; then
        PORT_NOTES="$PORT_NOTES api:$API_PORT->$free"
        warn_line "port $API_PORT is already listening, the xray api takes $free, nothing is stopped or killed"
        API_PORT="$free"
      else
        PORT_NOTES="$PORT_NOTES api:$API_PORT-busy"
        warn_line "port $API_PORT is already listening and no free neighbour was found, set it later in the bot"
      fi
    fi
  fi
  [ -n "$PORT_NOTES" ] || ok_line "$SUB_PORT and $API_PORT are free"
}

check_python() {
  command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "$PYTHON_BIN is not installed"
  local version
  version="$("$PYTHON_BIN" -c 'import sys; print("%d%02d" % (sys.version_info[0], sys.version_info[1]))')"
  if [ "$version" -lt 313 ]; then
    die "$PYTHON_BIN is too old, python 3.13 or newer is required"
  fi
  if ! "$PYTHON_BIN" -c 'import venv' >/dev/null 2>&1; then
    die "the venv module is missing, install python3-venv"
  fi
}

TX_STAGE=""
TX_RUNTIME=""
TX_SWITCH=0
TX_ACTIVE=0
TX_ENABLED=0
TX_OLD_GENERATION=""
declare -a TX_TOUCHED=() TX_EXTERNAL=()
declare -A TX_OLD=() TX_EXT_OLD=()

transaction_cleanup() {
  [ -n "$TX_STAGE" ] || return 0
  local name target saved failed=0
  if [ "$TX_SWITCH" = "1" ]; then
    if [ -n "$SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
      local active
      active="$(systemctl show --property=ActiveState --value obhod.service 2>/dev/null)" || active=""
      case "$active" in
        inactive|failed) ;;
        *)
          systemctl stop obhod.service >/dev/null 2>&1 || true
          active="$(systemctl show --property=ActiveState --value obhod.service 2>/dev/null)" || active=""
          case "$active" in
            inactive|failed) ;;
            *)
              printf 'error: automatic rollback blocked because the service stop could not be confirmed; recovery snapshot retained in %s\n' "$TX_STAGE" >&2
              return 1
              ;;
          esac
          ;;
      esac
    fi
    for name in "${TX_TOUCHED[@]}"; do
      target="$PREFIX/$name"
      saved="$TX_STAGE/backup/$name"
      if [ -e "$saved" ] || [ -L "$saved" ]; then
        rm -rf -- "$target" && mv -- "$saved" "$target" || failed=1
      elif [ "${TX_OLD[$name]:-0}" = "0" ]; then
        rm -rf -- "$target" || failed=1
      fi
    done
    for target in "${TX_EXTERNAL[@]}"; do
      saved="$TX_STAGE/external/${TX_EXT_OLD[$target]}"
      if [ -e "$saved" ] || [ -L "$saved" ]; then
        rm -rf -- "$target" && cp -a -- "$saved" "$target" || failed=1
      else
        rm -f -- "$target" || failed=1
      fi
    done
    if [ -n "$SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || failed=1
      if [ "$TX_ENABLED" = "1" ]; then systemctl enable obhod.service >/dev/null 2>&1 || failed=1; else systemctl disable obhod.service >/dev/null 2>&1 || true; fi
      if [ "$TX_ACTIVE" = "1" ]; then
        systemctl restart obhod.service >/dev/null 2>&1 && wait_service_ready || failed=1
      fi
    fi
    if [ "$failed" = "0" ]; then
      warn_line "previous OBHOD payload and runtime restored"
    else
      printf 'error: automatic rollback incomplete; recovery snapshot retained in %s\n' "$TX_STAGE" >&2
      return 1
    fi
  fi
  if [ -n "$TX_RUNTIME" ]; then rm -rf -- "$TX_RUNTIME" || return 1; fi
  rm -rf -- "$TX_STAGE" || return 1
  TX_STAGE=""
  return 0
}

transaction_exit() {
  local status="$1"
  trap - EXIT INT TERM
  set +e
  if [ -n "${_SPINNER_PID:-}" ]; then kill "$_SPINNER_PID" 2>/dev/null || true; fi
  if [ -n "$TX_STAGE" ]; then
    transaction_cleanup || status=1
  fi
  loud_tty
  exit "$status"
}

check_pending_update() {
  local marker="$STATE_DIR/update.json"
  [ -e "$marker" ] || [ -L "$marker" ] || return 0
  managed_file "pending update marker" "$marker"
  "$PYTHON_BIN" -B -c '
import json,os,stat,sys
def unique(pairs):
    data={}
    for key,value in pairs:
        if key in data: raise ValueError("duplicate key")
        data[key]=value
    return data
def invalid(_value): raise ValueError("invalid constant")
with os.fdopen(os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
    info=os.fstat(stream.fileno())
    assert stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1 and not info.st_mode&0o022 and info.st_size<=1048576
    raw=stream.read(1048577)
    assert len(raw)<=1048576
data=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
assert isinstance(data,dict) and type(data.get("pending")) is bool and type(data.get("supervisor_pending",False)) is bool
assert not data["pending"] and not data.get("supervisor_pending",False)
' "$marker" >/dev/null 2>&1 || die "an interrupted bot update awaits recovery or its marker is unsafe; recover it before installing"
}

acquire_install_lock() {
  mkdir -p "$PREFIX"
  managed_file "installer lock" "$PREFIX/.obhod-install.lock"
  command -v flock >/dev/null 2>&1 || die "flock is required for safe installer updates"
  umask 077
  exec 9>>"$PREFIX/.obhod-install.lock"
  verify_lock_identity "$PREFIX/.obhod-install.lock" 9
  flock -n 9 || die "another OBHOD installation or update is already active"
  check_pending_update
}

transaction_begin() {
  TX_RUNTIME=""
  TX_SWITCH=0
  TX_ACTIVE=0
  TX_ENABLED=0
  TX_OLD_GENERATION=""
  TX_TOUCHED=()
  TX_EXTERNAL=()
  TX_OLD=()
  TX_EXT_OLD=()
  acquire_install_lock
  TX_STAGE="$(mktemp -d "$PREFIX/.obhod-stage-XXXXXXXX")"
  trap 'transaction_exit "$?"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  mkdir -p "$TX_STAGE/payload" "$TX_STAGE/backup" "$TX_STAGE/external"
}

transaction_snapshot_external() {
  local target="$1" slot
  [ -n "$target" ] || return 0
  managed_file "installer rollback target" "$target"
  slot="${#TX_EXTERNAL[@]}"
  if [ -e "$target" ] || [ -L "$target" ]; then cp -a -- "$target" "$TX_STAGE/external/$slot"; fi
  TX_EXTERNAL+=("$target")
  TX_EXT_OLD["$target"]="$slot"
}

prepare_payload() {
  transaction_begin
  claim_custom_directory state "$STATE_DIR"
  if [ -d "${LOG_DIR:-/var/log/obhod}" ]; then claim_custom_directory log "${LOG_DIR:-/var/log/obhod}"; fi
  local source="$TX_STAGE/payload" extra
  spinner_start "staging payload..."
  [ -d "$PAYLOAD_DIR/BOT" ] || die "the bot source payload is missing"
  cp -a -- "$PAYLOAD_DIR/BOT" "$source/BOT"
  if [ -d "$PAYLOAD_DIR/tools" ]; then cp -a -- "$PAYLOAD_DIR/tools" "$source/tools"; fi
  if [ -d "$PAYLOAD_DIR/tests" ]; then cp -a -- "$PAYLOAD_DIR/tests" "$source/tests"; fi
  mkdir -p "$source/Storage/remote"
  if [ -d "$PAYLOAD_DIR/Storage" ]; then cp -a -- "$PAYLOAD_DIR/Storage/." "$source/Storage/"; fi
  for extra in requirements.txt get.sh run.sh .gitignore; do
    if [ -f "$PAYLOAD_DIR/$extra" ]; then cp -a -- "$PAYLOAD_DIR/$extra" "$source/$extra"; fi
  done
  if [ "$DEV" = "0" ] && [ -d "$PAYLOAD_DIR/.git" ] && [ "$PAYLOAD_DIR" != "$PREFIX" ]; then
    cp -a -- "$PAYLOAD_DIR/.git" "$source/.git"
    rm -f "$source/.git/index.lock"
  fi
  if [ "$DEV" = "0" ]; then
    chown -R root:root "$source/Storage" "$source/BOT"
    if [ -d "$source/tools" ]; then chown -R root:root "$source/tools"; fi
  fi
  chmod -R go-w "$source/Storage" "$source/BOT"
  find "$source/BOT" "$source/Storage" -name '__pycache__' -type d -prune -exec rm -rf {} +
  spinner_ok "payload staged" "$source/BOT"
  if [ -f "$source/requirements.txt" ]; then
    prepare_runtime "$source"
  elif [ -f "$source/BOT/telegram.py" ]; then
    die "the Telethon dependency manifest is missing"
  fi
  validate_staged_state "$source"
  transaction_snapshot_external "$CLI_BIN"
  if [ "$CMD" != "update" ]; then transaction_snapshot_external "$ENV_FILE"; fi
  if [ -n "$SERVICE" ]; then
    transaction_snapshot_external "$SERVICE"
    transaction_snapshot_external /usr/local/bin/obhod-get
  fi
  if [ -n "$SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet obhod.service 2>/dev/null; then TX_ACTIVE=1; fi
    if systemctl is-enabled --quiet obhod.service 2>/dev/null; then TX_ENABLED=1; fi
  fi
}

transaction_replace() {
  local name="$1" source="$2" target="$PREFIX/$1"
  TX_OLD["$name"]=0
  if [ -e "$target" ] || [ -L "$target" ]; then TX_OLD["$name"]=1; fi
  TX_TOUCHED+=("$name")
  if [ "${TX_OLD[$name]}" = "1" ]; then mv -- "$target" "$TX_STAGE/backup/$name"; fi
  if [ -n "$source" ] && { [ -e "$source" ] || [ -L "$source" ]; }; then mv -- "$source" "$target"; fi
}

remove_reinstall_stale_payload() {
  [ "$CMD" = "reinstall" ] || return 0
  local path name protected keep
  for path in "$PREFIX"/.[!.]* "$PREFIX"/..?* "$PREFIX"/*; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    name="${path##*/}"
    case "$name" in
      BOT|Storage|requirements.txt|.obhod-src|tests|tools|get.sh|run.sh|.gitignore|.git|venv|.env|obhod.env|.obhod-install.lock|.obhod-stage-*|.obhod-runtime-*) continue ;;
    esac
    keep=0
    for protected in "$STATE_DIR" "$CONF_DIR" "$ENV_FILE" "$CLI_BIN" "${LOG_DIR:-/var/log/obhod}"; do
      case "$protected" in "$path"|"$path"/*) keep=1 ;; esac
    done
    [ "$keep" = "0" ] || continue
    if [[ ! "$name" =~ ^[A-Za-z0-9._-]+$ ]]; then die "the reinstall found an unsupported stale filename"; fi
    transaction_replace "$name" ""
  done
}

install_payload() {
  [ -n "$TX_STAGE" ] || prepare_payload
  validate_staged_state "$TX_STAGE/payload"
  TX_SWITCH=1
  local name source="$TX_STAGE/payload"
  remove_reinstall_stale_payload
  for name in BOT Storage requirements.txt .obhod-src tests tools get.sh run.sh .gitignore; do
    transaction_replace "$name" "$source/$name"
  done
  if [ -d "$source/.git" ]; then
    transaction_replace .git "$source/.git"
    if command -v git >/dev/null 2>&1; then git config --global --add safe.directory "$PREFIX" 2>/dev/null || true; fi
  elif [ "$CMD" = "reinstall" ] && [ "$PAYLOAD_DIR" != "$PREFIX" ]; then
    transaction_replace .git ""
  fi
  if [ -n "$TX_RUNTIME" ]; then
    if [ -L "$PREFIX/venv" ]; then
      local old_target
      old_target="$(readlink -- "$PREFIX/venv")"
      if [[ "$old_target" =~ ^\.obhod-runtime-[A-Za-z0-9]{8}$ ]] && [ -d "$PREFIX/$old_target" ] && [ ! -L "$PREFIX/$old_target" ] && [ -f "$PREFIX/$old_target/.obhod-runtime" ]; then
        TX_OLD_GENERATION="$PREFIX/$old_target"
      fi
    fi
    ln -s -- "$(basename -- "$TX_RUNTIME")" "$source/venv"
    transaction_replace venv "$source/venv"
  fi
  if [ -f "$PREFIX/get.sh" ] && [ -n "$SERVICE" ]; then
    install -m 700 "$PREFIX/get.sh" /usr/local/bin/obhod-get 2>/dev/null || true
  fi
  install_cli
}

commit_install() {
  [ -n "$TX_STAGE" ] || return 0
  local stage="$TX_STAGE" previous="$TX_OLD_GENERATION"
  TX_STAGE=""
  TX_RUNTIME=""
  TX_SWITCH=0
  rm -rf -- "$stage" || warn_line "old payload snapshot could not be removed"
  if [ -n "$previous" ]; then rm -rf -- "$previous" || warn_line "old runtime generation could not be removed"; fi
}

install_cli() {
  [ -n "${CLI_BIN:-}" ] || return 0
  local cli_dir py_cmd temp
  cli_dir="$(dirname "$CLI_BIN")"
  mkdir -p "$cli_dir" 2>/dev/null || die "could not create the CLI directory"
  managed_file "CLI executable" "$CLI_BIN"
  temp="$(mktemp "$cli_dir/.obhod-cli-XXXXXXXX")" || die "could not stage the CLI executable"
  py_cmd="$(command -v "$PYTHON_BIN" 2>/dev/null || command -v python3 2>/dev/null || printf 'python3')"
  {
    printf '\043!/usr/bin/env bash\n'
    cat <<EOF
set -euo pipefail
export OBHOD_PREFIX="\${OBHOD_PREFIX:-$PREFIX}"
export OBHOD_ENV_FILE="\${OBHOD_ENV_FILE:-$ENV_FILE}"
export OBHOD_STATE_DIR="\${OBHOD_STATE_DIR:-$STATE_DIR}"
for candidate in "\$OBHOD_PREFIX/Storage/obhod_setup.py" "/opt/obhod-src/Storage/obhod_setup.py"; do
  if [ -f "\$candidate" ]; then
    exec "$py_cmd" "\$candidate" "\$@"
  fi
done
printf 'error: OBHOD TUI not found at %s/Storage/obhod_setup.py\n' "\$OBHOD_PREFIX" >&2
exit 1
EOF
  } > "$temp" || { rm -f -- "$temp"; die "could not write the staged CLI executable"; }
  if ! chmod 755 "$temp" || ! mv -fT -- "$temp" "$CLI_BIN"; then rm -f -- "$temp"; die "could not activate the CLI executable"; fi
}

INDEX_URL="${PIP_INDEX_URL:-https://pypi.org/simple/}"

check_index() {
  if [ "${INDEX_URL%/}" != "https://pypi.org/simple" ]; then
    note_line "using the configured package index; the dependency installer will validate it privately"
    return 0
  fi
  local url="https://pypi.org/simple/telethon/"
  if command -v curl >/dev/null 2>&1; then
    if ! curl -fsS -o /dev/null --max-time 15 "$url" >/dev/null 2>&1; then
      warn_line "the default package index is not reachable; dependency staging may fail"
    else
      note_line "default package index reachable"
    fi
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! "$PYTHON_BIN" -c 'import urllib.request; urllib.request.urlopen("https://pypi.org/simple/telethon/", timeout=15)' >/dev/null 2>&1; then
      warn_line "the default package index is not reachable; dependency staging may fail"
    fi
  fi
}

check_telethon_runtime() {
  local runtime="$1"
  [ -x "$runtime" ] || die "Telethon runtime missing; repeat without --skip-deps"
  "$runtime" -I -B -c 'from telethon.tl.types import InputRichMessageHTML, InputBotInlineMessageRichMessage; from telethon.tl.functions.messages import SendMessageRequest, EditInlineBotMessageRequest; from importlib.metadata import version; from inspect import isbuiltin; import qrcode, cryptg, sys; from telethon.crypto import aes; key=bytes(range(32)); iv=bytes(range(32)); data=bytes(range(32)); encrypted=aes.AES.encrypt_ige(data,key,iv); sys.exit(0 if version("cryptg")=="0.6.1" and aes.cryptg is cryptg and isbuiltin(cryptg.encrypt_ige) and isbuiltin(cryptg.decrypt_ige) and encrypted==cryptg.encrypt_ige(data,key,iv) and aes.AES.decrypt_ige(encrypted,key,iv)==data else 1)' >/dev/null 2>&1 || die "Telethon or native cryptg runtime incomplete; repeat without --skip-deps"
}

check_telethon_skip_deps() {
  [ "$DEV" = "0" ] && [ "$SKIP_DEPS" = "1" ] || return 0
  check_telethon_runtime "$(unit_runtime)"
}

validate_bot_import() {
  local runtime="$1" root="${2:-$PREFIX}"
  [ -f "$root/BOT/telegram.py" ] || return 0
  check_telethon_runtime "$runtime"
  (cd "$root" && "$runtime" -B -c 'from BOT.telegram import TelethonTransport; import BOT.app') >/dev/null 2>&1 || die "the staged Telegram runtime failed its import check"
}

validate_staged_state() {
  local source="$1" state="$STATE_DIR/state.json" marker="$STATE_DIR/.state.json.initialized" runtime
  if ! [ -e "$state" ] && ! [ -L "$state" ] && ! [ -e "$marker" ] && ! [ -L "$marker" ]; then return 0; fi
  [ -f "$source/BOT/store.py" ] || return 0
  runtime="$(unit_runtime)"
  if [ -n "$TX_RUNTIME" ]; then runtime="$TX_RUNTIME/bin/python"; fi
  if [ "$DEV" = "1" ] && [ ! -x "$runtime" ]; then runtime="$PYTHON_BIN"; fi
  if [ "$DEV" = "1" ] && [ "$SKIP_DEPS" = "1" ]; then runtime="$PYTHON_BIN"; fi
  (cd "$source" && "$runtime" -B -c 'import sys; from pathlib import Path; from BOT.store import Store; Store(Path(sys.argv[1])).load()' "$state") >/dev/null 2>&1 || die "the staged runtime rejected the existing state; state was preserved"
}

prepare_runtime() {
  local source="$1"
  if [ "$SKIP_DEPS" = "1" ]; then
    note_line "skipping the virtual environment because --skip-deps was given"
    if [ "$DEV" = "0" ]; then validate_bot_import "$(unit_runtime)" "$source"; fi
    return 0
  fi
  TX_RUNTIME="$(mktemp -d "$PREFIX/.obhod-runtime-XXXXXXXX")"
  printf 'OBHOD runtime generation\n' > "$TX_RUNTIME/.obhod-runtime"
  note_line "preparing a new isolated Python runtime"
  "$PYTHON_BIN" -m venv "$TX_RUNTIME"
  check_index
  local quiet=("--progress-bar" "off" "--quiet")
  if [ -t 1 ]; then quiet=(); fi
  spinner_start "upgrading pip & wheel..."
  if ! "$TX_RUNTIME/bin/python" -m pip install --disable-pip-version-check --no-input --timeout 20 --retries 2 "${quiet[@]}" --upgrade pip wheel >"$TX_STAGE/pip-tooling.log" 2>&1; then spinner_fail "pip upgrade failed"; die "the staged Python tooling did not install"; fi
  spinner_ok "pip & wheel" "up to date"
  spinner_start "installing Telethon dependencies..."
  if ! "$TX_RUNTIME/bin/python" -m pip install --disable-pip-version-check --no-input --timeout 20 --retries 2 "${quiet[@]}" -r "$source/requirements.txt" >"$TX_STAGE/pip-dependencies.log" 2>&1; then spinner_fail "dependencies failed"; die "the staged Python dependencies did not install"; fi
  spinner_ok "dependencies" "installed"
  "$TX_RUNTIME/bin/python" -m compileall -q "$source/BOT" >/dev/null 2>&1 || die "the staged Python modules did not compile"
  validate_bot_import "$TX_RUNTIME/bin/python" "$source"
}

install_venv() {
  if [ "$SKIP_DEPS" = "1" ]; then
    if [ "$DEV" = "0" ]; then validate_bot_import "$(unit_runtime)"; fi
    return 0
  fi
  [ -n "$TX_RUNTIME" ] && [ -x "$PREFIX/venv/bin/python" ] || die "the isolated Python runtime was not staged"
  validate_bot_import "$PREFIX/venv/bin/python"
}

heal_state_files() {
  [ -d "$STATE_DIR" ] || return 0
  managed_dir "state directory" "$STATE_DIR"
  if [ -e "$STATE_DIR/state.json" ] || [ -L "$STATE_DIR/state.json" ] || [ -e "$STATE_DIR/.state.json.initialized" ] || [ -L "$STATE_DIR/.state.json.initialized" ]; then
    if ! "$PYTHON_BIN" - "$STATE_DIR" >/dev/null 2>&1 <<'PYTHON'
import json, os, stat, sys

def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out

def invalid(value):
    raise ValueError("invalid constant")

def validate_depth(body):
    depth, quoted, escaped = 0, False, False
    for char in body:
        if quoted:
            if escaped:
                escaped = False
            elif char == 92:
                escaped = True
            elif char == 34:
                quoted = False
        elif char == 34:
            quoted = True
        elif char in (91, 123):
            depth += 1
            if depth > 128:
                raise ValueError("state structure is too deeply nested")
        elif char in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError("invalid state structure")
    if depth or quoted:
        raise ValueError("invalid state structure")

def read_regular(directory, name, limit, private=False):
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(handle)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & (0o077 if private else 0o022) or info.st_size > limit):
            raise ValueError("invalid state file")
        with os.fdopen(os.dup(handle), "rb") as stream:
            body = stream.read(limit + 1)
        if len(body) > limit:
            raise ValueError("state file too large")
        return handle, body
    except BaseException:
        os.close(handle)
        raise

directory = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    expected = b"OBHOD state initialized\n"
    try:
        marker, body = read_regular(directory, ".state.json.initialized", len(expected), True)
    except FileNotFoundError:
        pass
    else:
        os.close(marker)
        if body != expected:
            raise ValueError("invalid state initialization marker")
    handle, body = read_regular(directory, "state.json", 64 * 1024 * 1024)
    try:
        validate_depth(body)
        if not isinstance(json.loads(body.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid), dict):
            raise ValueError("invalid state object")
        os.fchmod(handle, 0o600)
    finally:
        os.close(handle)
finally:
    os.close(directory)
PYTHON
    then
      die "state.json is invalid or missing; recover the existing state before updating OBHOD (file preserved)"
    fi
  fi
  local can_clean=0 active=""
  if [ "$DEV" = "1" ]; then
    can_clean=1
  elif command -v systemctl >/dev/null 2>&1; then
    active="$(systemctl show obhod.service --property=ActiveState --value 2>/dev/null)" || active=""
    case "$active" in inactive|failed) can_clean=1 ;; esac
  fi
  if [ "$can_clean" = "1" ]; then
    rm -f "$STATE_DIR"/.state-*.json "$STATE_DIR"/.state-marker-*.tmp 2>/dev/null || true
  fi
  managed_dir "FreeTurn state directory" "$STATE_DIR/freeturn"
  mkdir -p -m 700 "$STATE_DIR/freeturn" || die "the FreeTurn state directory could not be created"
  chmod 700 "$STATE_DIR/freeturn" || die "the FreeTurn state directory could not be protected"
  if [ "$can_clean" = "1" ]; then
    rm -f "$STATE_DIR/freeturn"/.install-*.sh 2>/dev/null || true
  fi
}

check_bot_inline_mode() {
  [ "$DEV" = "0" ] || return 0
  local tok="$1"
  [ -n "$tok" ] || return 0
  local py="${PYTHON_BIN:-python3}"
  command -v "$py" >/dev/null 2>&1 || py="python3"
  command -v "$py" >/dev/null 2>&1 || return 0
  OBHOD_TUI_COLOR="$COLOR"
  export OBHOD_TUI_COLOR
  OBHOD_PROBE_TOKEN="$tok" "$py" -c '
import json, os, sys, urllib.request
tok = os.environ.get("OBHOD_PROBE_TOKEN", "").strip()
color = os.environ.get("OBHOD_TUI_COLOR") == "1"
def alert(message, tone):
    start = "\033[1;38;2;%sm" % tone if color else ""
    end = "\033[0m" if color else ""
    sys.stderr.write("\n  %s%s%s\n\n" % (start, message, end))
if not tok or ":" not in tok:
    raise SystemExit(0)
try:
    req = urllib.request.Request("https://api.telegram.org/bot%s/getMe" % tok, headers={"User-Agent": "obhod_install/1"})
    with urllib.request.urlopen(req, timeout=5) as r:
        data = json.loads(r.read(32768).decode("utf-8", "replace"))
except Exception:
    raise SystemExit(0)
res = data.get("result") if isinstance(data, dict) and data.get("ok") else None
if isinstance(res, dict):
    if res.get("supports_inline_queries") is False:
        uname = str(res.get("username") or "").strip()
        handle = ("@" + uname) if uname else "@your_bot"
        msg = "THE BOT IS ALIVE AND WILL BE CONFIGURED, BUT ENABLE INLINE MODE (BotFather -> /setinline -> %s)" % handle
        alert(msg, "88;98;196")

' || true
}

ensure_conntrack() {
  [ "$DEV" = "0" ] || return 0
  command -v conntrack >/dev/null 2>&1 && return 0
  if [ "$SKIP_DEPS" = "1" ]; then
    local path
    for path in /etc/obhod/freeturn-socks/config.json /etc/obhod/freeturn-socks/status.json /etc/obhod/freeturn-socks/blocked /etc/obhod/freeturn-socks/transition /etc/systemd/system/obhod-freeturn-socks.service /etc/systemd/system/obhod-freeturn-socks-guard.service; do
      if [ -e "$path" ] || [ -L "$path" ]; then die "conntrack is required for the existing FreeTurn proxy; install it before updating with --skip-deps"; fi
    done
    if [ -n "$TX_STAGE" ] && [ -f "$TX_STAGE/payload/BOT/store.py" ] && [ -f "$STATE_DIR/state.json" ]; then
      (cd "$TX_STAGE/payload" && "$(unit_runtime)" -B -c 'import sys; from pathlib import Path; from BOT.store import Store; state=Store(Path(sys.argv[1])).load(); assert state.freeturn.config.egress!="proxy"' "$STATE_DIR/state.json") >/dev/null 2>&1 || die "conntrack is required for the existing FreeTurn proxy; install it before updating with --skip-deps"
    fi
    warn_line "conntrack is not installed; FreeTurn proxy cannot be enabled until it is available"
    return 0
  fi
  note_line "installing the conntrack dependency for scoped FreeTurn route transitions"
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 &&
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq conntrack >/dev/null 2>&1 || die "could not install conntrack; the active runtime was retained"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q conntrack-tools >/dev/null 2>&1 || die "could not install conntrack-tools; the active runtime was retained"
  elif command -v pacman >/dev/null 2>&1; then
    pacman -S --needed --noconfirm conntrack-tools >/dev/null 2>&1 || die "could not install conntrack-tools; the active runtime was retained"
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache conntrack-tools >/dev/null 2>&1 || die "could not install conntrack-tools; the active runtime was retained"
  else
    die "install conntrack for FreeTurn proxy support before updating"
  fi
  command -v conntrack >/dev/null 2>&1 || die "conntrack is still unavailable; the active runtime was retained"
}

ensure_stage_dir() {
  local parent="${1:-/var/tmp}"
  "$PYTHON_BIN" -B -c '
import os,stat,sys
base=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    info=os.fstat(base)
    if info.st_uid not in (0,os.geteuid()) or (info.st_mode&0o022 and not info.st_mode&stat.S_ISVTX):
        raise RuntimeError("untrusted temporary parent")
    try:
        os.mkdir("obhod-stage",0o700,dir_fd=base)
    except FileExistsError:
        pass
    fd=os.open("obhod-stage",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=base)
    try:
        info=os.fstat(fd)
        if info.st_uid!=os.geteuid(): raise RuntimeError("foreign temporary directory")
        os.fchmod(fd,0o700)
    finally:
        os.close(fd)
finally:
    os.close(base)
' "$parent" >/dev/null 2>&1 || die "the private OBHOD temporary directory is unsafe"
}

heal_system() {
  heal_state_files
  [ "$DEV" = "0" ] || return 0
  ensure_conntrack
  if [ "$CMD" = "update" ] || [ "${REBUILD:-0}" = "1" ] || [ "$CMD" = "reinstall" ]; then
    note_line "existing routing runtimes and firewall are preserved"
    return 0
  fi
  managed_dir "SSH state directory" /root/.ssh
  mkdir -p -m 700 /root/.ssh
  ensure_stage_dir
  if [ ! -d /etc/wireguard ]; then
    mkdir -p -m 700 /etc/wireguard
  fi
  mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d /etc/fail2ban/action.d /etc/ssh/sshd_config.d /etc/sysctl.d /etc/obhod
  mkdir -p /usr/local/bin /usr/local/etc/xray /usr/local/share/xray /etc/systemd/system /opt/free-turn-proxy
  mkdir -p /var/lib/xray-manager /var/log/xray
  ensure_private_dir "${LOG_DIR:-/var/log/obhod}"
  if [ "$SKIP_DEPS" = "0" ]; then
    local firewall_packages="" iproute_package="iproute2"
    if command -v dnf >/dev/null 2>&1 && ! command -v apt-get >/dev/null 2>&1; then iproute_package="iproute"; fi
    if ! command -v nft >/dev/null 2>&1; then firewall_packages="nftables"; fi
    if ! command -v ss >/dev/null 2>&1; then firewall_packages="$firewall_packages $iproute_package"; fi
    if [ -n "${firewall_packages// /}" ]; then
      if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $firewall_packages >/dev/null 2>&1 || true
      elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q $firewall_packages >/dev/null 2>&1 || true
      elif command -v pacman >/dev/null 2>&1; then
        pacman -Sy --noconfirm $firewall_packages >/dev/null 2>&1 || true
      elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache $firewall_packages >/dev/null 2>&1 || true
      fi
    fi
  fi

  local logf="${LOG_DIR:-/var/log/obhod}/security.log"
  managed_file "security log" "$logf"
  if [ ! -f "$logf" ]; then (umask 077; : > "$logf"); fi

}

unit_runtime() {
  local runtime="$PREFIX/venv/bin/python"
  if [ -x "$runtime" ]; then
    printf '%s\n' "$runtime"
    return 0
  fi
  local system_python=""
  system_python="$(command -v "$PYTHON_BIN" 2>/dev/null || true)"
  if [ "$SKIP_DEPS" = "1" ] && [ -n "$system_python" ] && [ -x "$system_python" ]; then
    printf '%s\n' "$system_python"
    return 0
  fi
  printf '%s\n' "$runtime"
  return 0
}

render_unit() {
  local target="$1" runtime="" temp
  [ -f "$UNIT_SRC" ] || die "unit template not found at $UNIT_SRC"
  runtime="$(unit_runtime)"
  if [ "$runtime" != "$PREFIX/venv/bin/python" ]; then
    note_line "no virtual environment, the unit starts the system python at $runtime"
  fi
  managed_file "systemd unit" "$target"
  temp="$(mktemp "$(dirname "$target")/.obhod-unit-XXXXXXXX")" || die "could not stage the systemd unit"
  if ! sed -e "s|@PREFIX@/venv/bin/python|$runtime|g" -e "s|@PREFIX@|$PREFIX|g" -e "s|@ENV_FILE@|$ENV_FILE|g" -e "s|@STATE_DIR@|$STATE_DIR|g" "$UNIT_SRC" > "$temp" ||
     ! chmod 644 "$temp" || ! mv -fT -- "$temp" "$target"; then
    rm -f -- "$temp"
    die "could not activate the systemd unit"
  fi
}

rkn_unit_exists() { [ -e "$1" ] || [ -L "$1" ]; }

rkn_unit_owned() {
  local target="$1" name
  rkn_unit_exists "$target" || return 1
  (managed_file "optional systemd unit" "$target") >/dev/null 2>&1 || return 1
  name="${target##*/}"
  case "$name" in
    obhod-rkn-update.service)
      grep -Fxq 'Description=OBHOD RKN source update' "$target" && grep -Eq '^ExecStart=/[A-Za-z0-9_./-]+ -m BOT\.rkn_update( --scheduled)?$' "$target" ;;
    obhod-rkn-stats.service)
      grep -Fxq 'Description=OBHOD RKN event collector' "$target" && grep -Eq '^ExecStart=/[A-Za-z0-9_./-]+ /[A-Za-z0-9_./-]+/Storage/remote/ddos_agent\.py stats-collect$' "$target" ;;
    obhod-rkn-update.timer)
      grep -Fxq 'Description=OBHOD RKN list update' "$target" && grep -Fxq 'Unit=obhod-rkn-update.service' "$target" ;;
    obhod-rkn-stats.timer)
      grep -Fxq 'Description=Collect OBHOD RKN event statistics' "$target" && grep -Fxq 'Unit=obhod-rkn-stats.service' "$target" ;;
    *) return 1 ;;
  esac
}

rkn_stopped() {
  local unit="$1" state rc=0
  state="$(systemctl is-active "$unit" 2>/dev/null)" || rc=$?
  case "$state:$rc" in inactive:3|failed:3|unknown:4|not-found:4) ;; *) return 1 ;; esac
  if [[ "$unit" = *.timer ]]; then
    rc=0
    state="$(systemctl is-enabled "$unit" 2>/dev/null)" || rc=$?
    [ "$rc" != "0" ] && { [ "$state" = disabled ] || [ "$state" = not-found ]; } || return 1
  fi
}

rkn_active_timer() {
  [ "$(systemctl is-active "$1" 2>/dev/null)" = active ] && [ "$(systemctl is-enabled "$1" 2>/dev/null)" = enabled ]
}

write_optional_unit() {
  local target="$1" temp
  (managed_file "optional systemd unit" "$target") >/dev/null 2>&1 || return 1
  if rkn_unit_exists "$target" && ! rkn_unit_owned "$target"; then return 1; fi
  temp="$(mktemp "$(dirname "$target")/.obhod-unit-XXXXXXXX")" || return 1
  if ! cat > "$temp" || ! chmod 644 "$temp" || ! mv -fT -- "$temp" "$target"; then
    rm -f -- "$temp"
    return 1
  fi
}

write_rkn_schedule_service() {
  if [ "$DEV" != "0" ] || ! command -v systemctl >/dev/null 2>&1; then return 0; fi
  local runtime result target unit
  runtime="$(unit_runtime)"
  if [[ ! "$PREFIX" =~ ^(/[A-Za-z0-9_.-]+)+$ ]] || [[ ! "$STATE_DIR" =~ ^(/[A-Za-z0-9_.-]+)+$ ]] || [[ ! "$runtime" =~ ^(/[A-Za-z0-9_.-]+)+$ ]]; then
    warn_line "RKN timer not configured: unsupported paths"
    return 0
  fi
  for unit in obhod-rkn-update.service obhod-rkn-update.timer obhod-rkn-stats.service obhod-rkn-stats.timer; do
    target="/etc/systemd/system/$unit"
    if rkn_unit_exists "$target" && ! rkn_unit_owned "$target"; then
      warn_line "RKN scheduler not changed: unit ownership could not be confirmed"
      return 0
    fi
  done
  if ! write_optional_unit /etc/systemd/system/obhod-rkn-update.service <<EOF
[Unit]
Description=OBHOD RKN source update
After=network-online.target obhod-ddos.service
Wants=network-online.target

[Service]
Type=oneshot
WorkingDirectory=$PREFIX
Environment=OBHOD_STATE_DIR=$STATE_DIR
ExecStart=$runtime -m BOT.rkn_update --scheduled
UMask=0077
NoNewPrivileges=true
EOF
  then warn_line "RKN optional unit could not be staged safely"; return 0; fi
  if ! write_optional_unit /etc/systemd/system/obhod-rkn-stats.service <<EOF
[Unit]
Description=OBHOD RKN event collector
After=systemd-journald.service

[Service]
Type=oneshot
ExecStart=$runtime $PREFIX/Storage/remote/ddos_agent.py stats-collect
UMask=0077
NoNewPrivileges=true
EOF
  then warn_line "RKN optional unit could not be staged safely"; return 0; fi
  if ! write_optional_unit /etc/systemd/system/obhod-rkn-stats.timer <<EOF
[Unit]
Description=Collect OBHOD RKN event statistics

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
Unit=obhod-rkn-stats.service

[Install]
WantedBy=timers.target
EOF
  then warn_line "RKN optional unit could not be staged safely"; return 0; fi
  if ! systemctl daemon-reload >/dev/null 2>&1; then
    warn_line "RKN timer not confirmed: systemd reload failed"
    return 0
  fi
  if ! systemctl enable --now obhod-rkn-stats.timer >/dev/null 2>&1 || ! rkn_active_timer obhod-rkn-stats.timer; then
    warn_line "RKN statistics collector not confirmed; check journal access"
  fi
  result="$("${PYTHON_BIN:-python3}" "$PREFIX/Storage/remote/ddos_agent.py" schedule-set --mode=hours --value=12 --default=1 2>/dev/null)" || true
  if printf '%s' "$result" | "${PYTHON_BIN:-python3}" -c 'import json,sys; r=json.load(sys.stdin); d=r.get("data"); sys.exit(0 if r.get("ok") is True and isinstance(d,dict) and d.get("confirmed") is True else 1)' 2>/dev/null; then
    ok_line "RKN update timer state confirmed"
  else
    warn_line "RKN update timer not confirmed; check Tools"
  fi
}

remove_rkn_schedule_service() {
  if [ "$DEV" != "0" ] || ! command -v systemctl >/dev/null 2>&1; then return 0; fi
  local target unit
  local -a owned=()
  for unit in obhod-rkn-update.timer obhod-rkn-stats.timer obhod-rkn-update.service obhod-rkn-stats.service; do
    target="/etc/systemd/system/$unit"
    if rkn_unit_exists "$target"; then
      if ! rkn_unit_owned "$target"; then
        warn_line "RKN scheduler cleanup skipped: unit ownership could not be confirmed"
        return 1
      fi
      owned+=("$target")
    fi
  done
  [ "${#owned[@]}" -gt 0 ] || return 0
  for target in "${owned[@]}"; do
    unit="${target##*/}"
    if [[ "$unit" = *.timer ]]; then
      if ! systemctl disable --now "$unit" >/dev/null 2>&1 || ! rkn_stopped "$unit"; then
        warn_line "RKN scheduler cleanup stopped: timer shutdown not confirmed"
        return 1
      fi
    elif ! systemctl stop "$unit" >/dev/null 2>&1 || ! rkn_stopped "$unit"; then
      warn_line "RKN scheduler cleanup stopped: service shutdown not confirmed"
      return 1
    fi
  done
  rm -f -- "${owned[@]}" || return 1
  systemctl daemon-reload >/dev/null 2>&1 || return 1
}

remove_ddos_persistence_unit() {
  if [ "$DEV" = "0" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now obhod-ddos.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/obhod-ddos.service
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
}

wait_service_ready() {
  local attempt pid previous=""
  for attempt in 1 2 3; do
    systemctl is-active --quiet obhod.service || return 1
    pid="$(systemctl show --property=MainPID --value obhod.service 2>/dev/null)" || return 1
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
    if [ -n "$previous" ] && [ "$pid" != "$previous" ]; then return 1; fi
    previous="$pid"
    if [ "$attempt" != "3" ]; then sleep 1; fi
  done
}

write_service() {
  [ -n "$SERVICE" ] || return 0
  if ! command -v systemctl >/dev/null 2>&1; then
    warn_line "systemd not found, start the bot manually with $PREFIX/venv/bin/python -m BOT"
    return 0
  fi
  [ -f "$UNIT_SRC" ] || die "unit template not found at $UNIT_SRC"
  managed_file "systemd unit" "$SERVICE"
  mkdir -p "$(dirname "$SERVICE")"
  render_unit "$SERVICE"
  chmod 644 "$SERVICE"
  systemctl daemon-reload
  systemctl reset-failed obhod.service >/dev/null 2>&1 || true
  systemctl enable obhod.service >/dev/null 2>&1 || true
  systemctl restart obhod.service
  wait_service_ready || die "the new OBHOD unit did not stay active"
  ok_line "unit $SERVICE, service restarted"
}

install_exists() {
  if [ -d "$PREFIX/BOT" ]; then
    return 0
  fi
  if [ -f "$ENV_FILE" ]; then
    return 0
  fi
  return 1
}

stop_before_rebuild() {
  if [ -n "$SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
    local active
    active="$(systemctl show --property=ActiveState --value obhod.service 2>/dev/null)" || die "the OBHOD unit state could not be confirmed"
    case "$active" in
      inactive|failed) ;;
      *)
        systemctl stop obhod.service >/dev/null 2>&1 || die "the active OBHOD unit could not be stopped safely"
        active="$(systemctl show --property=ActiveState --value obhod.service 2>/dev/null)" || die "the OBHOD unit stop could not be confirmed"
        case "$active" in
          inactive|failed) note_line "the running unit was stopped" ;;
          *) die "the OBHOD unit stop could not be confirmed" ;;
        esac
        ;;
    esac
  fi
  local stopped
  stopped="$(kill_leftovers)"
  if [ -n "$stopped" ]; then
    note_line "$stopped"
  fi
}

cmd_install() {
  if [ "$DEV" = "0" ]; then
    require_root
  fi
  validate_install_paths
  assert_owned_install_prefix
  ui_init
  STEP_TOTAL=7
  banner
  kv host "$(hostname 2>/dev/null || echo localhost)"
  kv prefix "$PREFIX"
  kv config "$ENV_FILE"
  kv state "$STATE_DIR"

  step "checking the environment"
  check_python
  ensure_private_dir "$STATE_DIR"
  if [ "$DEV" = "0" ]; then
    ensure_private_dir "${LOG_DIR:-/var/log/obhod}"
  fi
  ok_line "$("$PYTHON_BIN" -c 'import sys; print("python %d.%d.%d" % sys.version_info[:3])')"
  if [ "$DEV" = "0" ]; then
    if ! command -v systemctl >/dev/null 2>&1; then
      warn_line "systemd is missing, the bot is copied but not started"
    fi
  fi

  step "reading the telegram credentials"
  local token api_id api_hash admin_id
  if [ "$INSTALL_OVERRIDE_TOKEN_SET" = "x" ]; then token="$INSTALL_OVERRIDE_TOKEN"; else token="$(env_get BOT_TOKEN)"; fi
  if [ "$INSTALL_OVERRIDE_API_ID_SET" = "x" ]; then api_id="$INSTALL_OVERRIDE_API_ID"; else api_id="$(env_get API_ID)"; fi
  if [ "$INSTALL_OVERRIDE_API_HASH_SET" = "x" ]; then api_hash="$INSTALL_OVERRIDE_API_HASH"; else api_hash="$(env_get API_HASH)"; fi
  if [ "$INSTALL_OVERRIDE_ADMIN_ID_SET" = "x" ]; then admin_id="$INSTALL_OVERRIDE_ADMIN_ID"; else admin_id="$(env_get ADMIN_ID)"; fi
  unset INSTALL_OVERRIDE_TOKEN INSTALL_OVERRIDE_API_ID INSTALL_OVERRIDE_API_HASH INSTALL_OVERRIDE_ADMIN_ID
  if [ -n "$token" ] || [ -n "$api_id" ]; then
    note_line "existing config at $ENV_FILE - press enter to keep current values"
    if [ -n "$token" ]; then
      note_line "current token: $(mask_token "$token")"
    fi
    if [ -n "$api_hash" ]; then
      note_line "current api_hash: $(mask_hash "$api_hash")"
    fi
    note_line "current services in $STATE_DIR will be kept (use --purge-all to wipe)"
  else
    note_line "the terminal echo is off until all four values are in, a paste made before the prompt will not show up either"
  fi
  quiet_tty
  token="$(read_value 'telegram bot token: ' "$token" 1)"
  api_id="$(read_value 'telegram api_id: ' "$api_id")"
  api_hash="$(read_value 'telegram api_hash: ' "$api_hash" 1)"
  admin_id="$(read_value 'admin telegram id: ' "$admin_id")"
  loud_tty
  validate_telegram_credentials "$token" "$api_id" "$api_hash" "$admin_id"
  note_line "token: $(mask_token "$token"), api_id: $api_id, admin id: $admin_id"
  ok_line "token ${token%%:*}:***, admin $admin_id"
  check_bot_inline_mode "$token"

  check_telethon_skip_deps
  step "checking for a previous install"
  REBUILD=0
  if install_exists; then
    REBUILD=1
    note_line "a previous install was found at $PREFIX"
    if [ -d "$STATE_DIR" ]; then
      note_line "state directory $STATE_DIR will be kept - xray/freeturn configs, clients and keys stay"
      note_line "payload in $PREFIX will be refreshed, services will be updated not wiped"
    fi
  else
    ok_line "there is nothing to replace, this is a clean install"
  fi
  step "copying the payload"
  prepare_payload
  heal_system
  TX_SWITCH=1
  if [ "$REBUILD" = "1" ]; then
    stop_before_rebuild
    ok_line "the old install is stopped and will be replaced (services kept)"
  fi
  install_payload
  FILES_COPIED="$(count_files "$PREFIX/BOT")"
  ok_line "$(plural_files "$FILES_COPIED") in $PREFIX/BOT"

  step "preparing the python runtime"
  if [ -f "$PREFIX/requirements.txt" ]; then
    install_venv
  else
    warn_line "requirements.txt is missing, the runtime is not prepared"
  fi

  step "checking the ports"
  resolve_ports

  step "writing the config and the unit"
  write_env "$token" "$api_id" "$api_hash" "$admin_id"
  ok_line "config $ENV_FILE, mode 600, subscription $SUB_PORT, api $API_PORT"
  write_service
  commit_install
  if [ "$DEV" = "0" ] && [ "$REBUILD" = "0" ] && [ "$CMD" = "install" ] && [ -f "$PREFIX/Storage/remote/ddos_agent.py" ]; then
    local ddos_result
    ddos_result="$("${PYTHON_BIN:-python3}" "$PREFIX/Storage/remote/ddos_agent.py" install --ports="22,443,${SUB_PORT}" --ssh_session="${SSH_CONNECTION:-}" 2>/dev/null)" || true
    if printf '%s' "$ddos_result" | "${PYTHON_BIN:-python3}" -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") and d.get("data",{}).get("table") and d.get("data",{}).get("enabled") else 1)' 2>/dev/null; then
      ok_line "OBHOD anti-ddos, scanner filter, and rkn-guard active"
    else
      warn_line "OBHOD protection not confirmed; check Tools > Anti-DDoS"
    fi
  fi
  write_rkn_schedule_service

  summary_box
  if [ "$REBUILD" = "1" ]; then
    say "installed over the previous install"
  else
    say "installed"
  fi
}

cmd_uninstall() {
  if [ "$DEV" = "0" ]; then
    require_root
  fi
  validate_install_paths
  require_data_outside_prefix
  assert_owned_install_prefix
  if [ "$DEV" = "0" ]; then acquire_install_lock; fi
  remove_rkn_schedule_service
  remove_ddos_persistence_unit
  if [ -n "$SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
    if [ -f "$SERVICE" ]; then nuke_stop_unit obhod.service; fi
    rm -f "$SERVICE"
    systemctl daemon-reload || true
  fi
  rm -rf "$PREFIX"
  if [ "$DEV" = "1" ]; then
    rm -f "$CLI_BIN" 2>/dev/null || true
  elif [ ! -f /opt/obhod-src/Storage/obhod_setup.py ]; then
    rm -f /usr/local/bin/obhod 2>/dev/null || true
  fi
  say "removed $PREFIX"
  say "kept $ENV_FILE and $STATE_DIR, delete them manually to forget credentials"
  say "kept Anti-DDoS rules and config, but removed their boot persistence unit; use nuke to wipe protection too"
}

nuke_xray_preflight() {
  local directory="${1:-/etc/systemd/system}" path name
  owned_runtime_directory "$directory" || die "the Xray service directory is unsafe"
  for path in "$directory/xray.service" "$directory"/obhod-xray-*.service; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    name="${path##*/}"
    if [ "$name" != "xray.service" ] && [[ ! "$name" =~ ^obhod-xray-([1-9][0-9]*)\.service$ ]]; then continue; fi
    managed_xray_unit "$path" || die "refusing to remove a foreign or modified Xray unit: $name"
    local dropin
    for dropin in "$path.d"/*; do
      if [ -e "$dropin" ] || [ -L "$dropin" ]; then die "Xray unit has unverified drop-ins: $name"; fi
    done
  done
  if [ -e "$directory/xray@.service" ] || [ -L "$directory/xray@.service" ]; then
    die "an unrelated Xray template uses shared core paths; remove it separately before nuke"
  fi
  if [ "$directory" = "/etc/systemd/system" ]; then
    for path in /usr/lib/systemd/system/xray.service /usr/lib/systemd/system/xray@.service /lib/systemd/system/xray.service /lib/systemd/system/xray@.service; do
      if [ -e "$path" ] || [ -L "$path" ]; then die "a separately installed Xray unit uses shared core paths; remove it separately before nuke"; fi
    done
  fi
}

nuke_stop_unit() {
  local unit="$1" state
  command -v systemctl >/dev/null 2>&1 || die "cannot verify that $unit stopped; systemctl is unavailable"
  systemctl stop "$unit" >/dev/null 2>&1 || die "could not stop $unit; configuration was retained"
  systemctl disable "$unit" >/dev/null 2>&1 || die "could not disable $unit; configuration was retained"
  state="$(systemctl is-active "$unit" 2>/dev/null || true)"
  case "$state" in inactive|failed|unknown) ;; *) die "could not confirm $unit stopped; configuration was retained" ;; esac
  state="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
  case "$state" in disabled|static|masked|not-found|unknown|indirect) ;; *) die "could not confirm $unit disabled; configuration was retained" ;; esac
}

nuke_managed_xray_units() {
  local directory="${1:-/etc/systemd/system}" path
  nuke_xray_preflight "$directory"
  local -a owned=()
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    nuke_stop_unit "${path##*/}"
    owned+=("$path")
  done < <(managed_xray_unit_paths "$directory")
  for path in "${owned[@]}"; do
    managed_xray_unit "$path" || die "an Xray unit changed during cleanup; configuration was retained"
    rm -f -- "$path" || die "could not remove the managed Xray unit"
  done
}

managed_freeturn_unit() {
  local path="$1"
  owned_runtime_file "$path" &&
    grep -Fxq 'Description=Free Turn Proxy server' "$path" &&
    grep -Fxq 'EnvironmentFile=/opt/free-turn-proxy/run.env' "$path" &&
    unit_exec_matches "$path" 'ExecStart=/opt/free-turn-proxy/server $FT_ARGS'
}

owned_freeturn_wg_conf() {
  local path="$1"
  owned_runtime_file "$path" || return 1
  "$PYTHON_BIN" -B -c '
import ipaddress,re,sys
from pathlib import Path
p=Path(sys.argv[1])
assert p.stat().st_size<=1048576
rows=[line.strip() for line in p.read_text(encoding="utf-8").splitlines()]
assert "# managed-by: free-turn-proxy" in rows
addresses=[m.group(1) for row in rows if (m:=re.fullmatch(r"Address\s*=\s*(\S+)",row))]
assert len(addresses)==1
network=ipaddress.ip_interface(addresses[0]).network
assert network.version==4
expected=[]
for hook,nat,fwd in (("postup","-A","-I"),("postdown","-D","-D")):
    expected.extend([
        (hook,f"iptables -t nat {nat} POSTROUTING -s {network} ! -d {network} -j MASQUERADE"),
        (hook,f"iptables {fwd} FORWARD -i %i -j ACCEPT"),
        (hook,f"iptables {fwd} FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
        (hook,f"iptables -t mangle {nat} FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"),
    ])
hooks=[(m.group(1).lower(),m.group(2).strip()) for row in rows if (m:=re.match(r"(PreUp|PostUp|PreDown|PostDown)\s*=(.*)$",row,re.I))]
assert hooks==expected
' "$path" >/dev/null 2>&1
}

nuke_freeturn_dropins() {
  local directory="$1" path name expected current dropin
  for name in free-turn-proxy.service wg-quick@ft-wg0.service wg-quick@.service obhod-freeturn-socks.service obhod-freeturn-socks-guard.service; do
    for path in "$directory/$name.d"/*; do
      [ -e "$path" ] || [ -L "$path" ] || continue
      dropin="${path##*/}"
      if { [ "$name" != "free-turn-proxy.service" ] && [ "$name" != "wg-quick@ft-wg0.service" ]; } || [ "$dropin" != "obhod-egress.conf" ] || ! owned_runtime_file "$path" || [ "$(stat -c '%s' -- "$path")" -gt 4096 ]; then
        die "FreeTurn/WireGuard has an unverified systemd drop-in; retained it"
      fi
      if [ "$name" = "free-turn-proxy.service" ]; then
        expected=$'[Unit]\nRequires=wg-quick@ft-wg0.service obhod-freeturn-socks-guard.service\nAfter=wg-quick@ft-wg0.service obhod-freeturn-socks-guard.service'
      else
        expected=$'[Unit]\nRequires=obhod-freeturn-socks-guard.service\nAfter=obhod-freeturn-socks-guard.service'
      fi
      current="$(cat -- "$path")"
      local legacy="${expected//-guard.service/.service}" escaped
      escaped="${legacy//$'\n'/\\n}"$'\\n'
      if [ "$current" != "$expected" ] && [ "$current" != "$legacy" ] && [ "$current" != "$escaped" ]; then
        die "FreeTurn/WireGuard has an unverified systemd drop-in; retained it"
      fi
    done
  done
  if [ -e "$directory/wg-quick@.service" ] || [ -L "$directory/wg-quick@.service" ]; then
    die "an overridden WireGuard template requires manual verification before nuke"
  fi
}

freeturn_install_value() {
  local ENV_FILE="$1"
  env_get "$2"
}

nuke_freeturn_preflight() {
  local directory="${1:-/etc/systemd/system}" root="${2:-/opt/free-turn-proxy}" wg="${3:-/etc/wireguard/ft-wg0.conf}"
  local config="$root/install.conf" unit="$directory/free-turn-proxy.service" names=""
  FT_NUKE_OWNED=0
  FT_NUKE_WG=0
  FT_NUKE_DOCKER=0
  FT_NUKE_PORT=""
  owned_runtime_directory "$directory" && owned_runtime_directory "$root" && owned_runtime_directory "$(dirname "$wg")" || die "refusing to follow an unverified FreeTurn runtime path"
  nuke_freeturn_dropins "$directory"
  if [ -e "$unit" ] || [ -L "$unit" ]; then
    managed_freeturn_unit "$unit" || die "refusing to remove a foreign or modified FreeTurn service"
    FT_NUKE_OWNED=1
  fi
  if [ -e "$wg" ] || [ -L "$wg" ]; then
    owned_freeturn_wg_conf "$wg" || die "refusing to remove a foreign or modified ft-wg0 configuration"
    FT_NUKE_WG=1
  fi
  if [ -e "$config" ] || [ -L "$config" ]; then
    owned_runtime_file "$config" || die "the FreeTurn install metadata is unsafe"
    local method backend version network
    method="$(freeturn_install_value "$config" INSTALL_METHOD)"
    backend="$(freeturn_install_value "$config" BACKEND)"
    version="$(freeturn_install_value "$config" VERSION)"
    if ! [[ "$backend" =~ ^(new|external)$ ]] || ! [[ "$version" =~ ^(latest|local|v?[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})$ ]]; then
      die "the FreeTurn install metadata does not match a managed installation"
    fi
    if [ "$backend" = "new" ]; then
      network="$(freeturn_install_value "$config" WG_NET)"
      "$PYTHON_BIN" -B -c 'import ipaddress,sys; assert ipaddress.ip_network(sys.argv[1],strict=True).version==4' "$network" >/dev/null 2>&1 || die "the FreeTurn installation has invalid WireGuard metadata"
    fi
    FT_NUKE_PORT="$(freeturn_install_value "$config" LISTEN_PORT)"
    [[ "$FT_NUKE_PORT" =~ ^[0-9]{1,5}$ ]] && [ "$((10#$FT_NUKE_PORT))" -ge 1 ] && [ "$((10#$FT_NUKE_PORT))" -le 65535 ] || die "the FreeTurn install metadata has an invalid port"
    FT_NUKE_PORT="$((10#$FT_NUKE_PORT))"
    if [ "$method" = "docker" ]; then
      command -v docker >/dev/null 2>&1 || die "cannot inspect the recorded FreeTurn container"
      names="$(docker container ls -a --filter 'name=^/free-turn-proxy$' --format '{{.Names}}' 2>/dev/null)" || die "cannot inspect the recorded FreeTurn container"
      if [ -n "$names" ]; then
        [ "$names" = "free-turn-proxy" ] || die "unexpected FreeTurn container listing"
        docker inspect --type container free-turn-proxy 2>/dev/null | "$PYTHON_BIN" -B -c '
import json,re,sys
values=json.load(sys.stdin)
assert isinstance(values,list) and len(values)==1
item=values[0]
assert item.get("Name")=="/free-turn-proxy"
assert re.fullmatch(r"ghcr[.]io/hackdiaz-dev/free-turn-proxy:[A-Za-z0-9_.-]+",item["Config"]["Image"])
assert item["Config"]["Entrypoint"]==["/app/server"]
assert item["HostConfig"]["NetworkMode"]=="host"
assert any(m.get("Source")=="/opt/free-turn-proxy/auth" and m.get("Destination")=="/opt/free-turn-proxy/auth" and m.get("RW") is False for m in item["Mounts"])
' >/dev/null 2>&1 || die "refusing to remove a foreign or modified FreeTurn container"
        FT_NUKE_DOCKER=1
      fi
    elif [ "$method" != "systemd" ]; then
      die "the FreeTurn installation method is not recognized"
    fi
    if [ "$FT_NUKE_OWNED" = "0" ] && [ "$FT_NUKE_WG" = "0" ] && [ "$FT_NUKE_DOCKER" = "0" ]; then
      if ! owned_runtime_file "$root/server" || ! [ -x "$root/server" ] || ! owned_runtime_file "$root/run.env" || ! grep -Eq '^FT_ARGS=' "$root/run.env"; then
        die "the FreeTurn metadata has no verified runtime ownership; retained its directory"
      fi
    fi
    FT_NUKE_OWNED=1
  fi
}

owned_ft_guard_cleanup() {
  local mode="$1" agent="$PAYLOAD_DIR/Storage/remote/freeturn_agent.py"
  [ -e "$STATE_DIR/freeturn/port-guards" ] || [ -L "$STATE_DIR/freeturn/port-guards" ] || return 0
  [ -f "$agent" ] && [ ! -L "$agent" ] || die "FreeTurn firewall ownership cleanup agent unavailable; retained state"
  OBHOD_STATE_DIR="$STATE_DIR" "$PYTHON_BIN" -B -c 'import runpy,sys; runpy.run_path(sys.argv[1])["guard_cleanup_owned"](preflight=sys.argv[2]=="preflight")' "$agent" "$mode" >/dev/null 2>&1 || die "FreeTurn firewall ownership review required; retained state and receipt"
}

nuke_legacy_ft_guard() {
  local port="$1" listing row proto count
  [ -n "$port" ] && command -v iptables >/dev/null 2>&1 || return 0
  listing="$(iptables -S OBHOD-FT 2>/dev/null || true)"
  [ -n "$listing" ] || return 0
  while IFS= read -r row; do
    case "$row" in
      '-N OBHOD-FT'|'-A OBHOD-FT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'|'-A OBHOD-FT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'|'-A OBHOD-FT -j DROP') ;;
      *) [[ "$row" =~ ^-A\ OBHOD-FT\ -s\ [0-9.]+(/[0-9]+)?\ -j\ ACCEPT$ ]] || die "the FreeTurn firewall chain contains foreign rules; retained it" ;;
    esac
  done <<< "$listing"
  for proto in udp tcp; do
    count=0
    while iptables -C INPUT -p "$proto" --dport "$port" -j OBHOD-FT >/dev/null 2>&1; do
      [ "$count" -lt 64 ] || die "too many FreeTurn firewall references; retained the chain"
      iptables -D INPUT -p "$proto" --dport "$port" -j OBHOD-FT >/dev/null 2>&1 || die "could not remove the owned FreeTurn firewall reference"
      count=$((count + 1))
    done
  done
  listing="$(iptables -S 2>/dev/null)" || die "could not verify remaining FreeTurn firewall references"
  if grep -Eq '(^|[[:space:]])(-j|-g) OBHOD-FT($|[[:space:]])' <<< "$listing"; then
    die "the FreeTurn firewall chain has foreign references; retained it"
  fi
  iptables -F OBHOD-FT >/dev/null 2>&1 && iptables -X OBHOD-FT >/dev/null 2>&1 || die "could not remove the owned FreeTurn firewall chain"
}

nuke_ddos_table() {
  local rules
  if ! command -v nft >/dev/null 2>&1; then
    if [ -f /etc/obhod/ddos.nft ]; then die "cannot verify the owned Anti-DDoS table; nft is unavailable"; fi
    return 0
  fi
  if ! rules="$(nft list table inet obhod_ddos 2>/dev/null)"; then
    rules="$(nft list tables 2>/dev/null)" || die "could not verify whether the Anti-DDoS table remains"
    if grep -Fxq 'table inet obhod_ddos' <<< "$rules"; then die "could not inspect the existing Anti-DDoS table"; fi
    return 0
  fi
  if ! grep -Eq 'set syn_flood[[:space:]]*\{' <<< "$rules" ||
     ! grep -Eq 'set conn_flood[[:space:]]*\{' <<< "$rules" ||
     ! grep -Eq 'set udp_flood[[:space:]]*\{' <<< "$rules" ||
     ! grep -Eq 'chain input[[:space:]]*\{' <<< "$rules" ||
     ! grep -Fq 'hook input priority' <<< "$rules"; then
    die "the reserved Anti-DDoS table has no OBHOD signature; retained it"
  fi
  nft delete table inet obhod_ddos >/dev/null 2>&1 || die "could not remove the owned Anti-DDoS table"
}

nuke_freeturn_egress() {
  local agent="${1:-$PAYLOAD_DIR/Storage/remote/freeturn_agent.py}" lock="${2:-/etc/obhod/.freeturn-operation.lock}" held="${3:-}"
  [ -f "$agent" ] && [ ! -L "$agent" ] || die "the FreeTurn cleanup agent is unavailable"
  "$PYTHON_BIN" -B -c '
import fcntl, os, runpy, stat, sys
from pathlib import Path
lock=Path(sys.argv[2])
lock.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
fd=os.dup(int(sys.argv[3])) if sys.argv[3] else os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
try:
    info=os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1 or info.st_mode&0o077 or lock.is_symlink() or (info.st_dev,info.st_ino)!=(lock.stat().st_dev,lock.stat().st_ino):
        raise RuntimeError("unsafe operation lock")
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    agent=runpy.run_path(sys.argv[1])
    if agent["proxy_resources_present"]():
        agent["begin_proxy_transition"]("direct")
        agent["disable_proxy_egress"]()
finally:
    os.close(fd)
' "$agent" "$lock" "$held" >/dev/null 2>&1 || die "FreeTurn egress cleanup failed safely; retained its guard and configuration for recovery"
}

nuke_lock_routes() {
  local xr="${1:-/var/lib/obhod/xray/.transaction.lock}" ft="${2:-/etc/obhod/.freeturn-operation.lock}"
  managed_file "Xray operation lock" "$xr"
  managed_file "FreeTurn operation lock" "$ft"
  mkdir -p -m 700 "$(dirname "$xr")" "$(dirname "$ft")"
  umask 077
  exec 7>>"$xr"
  verify_lock_identity "$xr" 7
  flock -n 7 || die "another Xray operation is still active; retained configuration"
  exec 8>>"$ft"
  verify_lock_identity "$ft" 8
  flock -n 8 || die "another FreeTurn operation is still active; retained configuration"
}

nuke_xray_pid_files() {
  local agent="$PAYLOAD_DIR/Storage/remote/xray_agent.py"
  [ -f "$agent" ] && [ ! -L "$agent" ] || die "the Xray cleanup agent is unavailable"
  "$PYTHON_BIN" -B -c '
import os,re,runpy,sys
from pathlib import Path
agent=runpy.run_path(sys.argv[1])
agent["stop_pid_file"](agent["pid_file"](),agent["CONF"])
idents=set(agent["list_inbound_ids"]())
for path in Path(agent["INB_STATE_ROOT"]).glob("inbound-*"):
    match=re.fullmatch(r"inbound-([1-9][0-9]*)",path.name)
    if match and path.is_dir() and not path.is_symlink(): idents.add(int(match.group(1)))
for ident in sorted(idents):
    agent["stop_pid_file"](agent["inb_pid_path"](ident),agent["inb_conf_path"](ident))
core=os.path.realpath(agent["CORE"])
for process in Path("/proc").glob("[0-9]*"):
    try:
        if os.path.realpath(os.readlink(process/"exe"))==core: raise RuntimeError("another Xray process remains")
    except OSError:
        pass
' "$agent" >/dev/null 2>&1 || die "could not verify standalone Xray daemons stopped; configuration was retained"
}

guard_purge_all() {
  [ "$DEV" = "0" ] || return 0
  if [ -e "$STATE_DIR/freeturn/port-guards" ] || [ -L "$STATE_DIR/freeturn/port-guards" ]; then die "FreeTurn firewall ownership receipts exist; use explicit nuke or review before purge-all"; fi
  local path found=""
  for path in /etc/systemd/system/xray.service /etc/systemd/system/obhod-xray-*.service /etc/obhod/xray/inbounds/inbound-*/config.json /var/lib/xray-manager/xray.pid /var/lib/obhod/xray/inbounds/inbound-*/xray.pid /etc/systemd/system/obhod-freeturn-socks.service /etc/systemd/system/obhod-freeturn-socks-guard.service /etc/systemd/system/free-turn-proxy.service /etc/obhod/freeturn-socks /opt/free-turn-proxy/install.conf /etc/wireguard/ft-wg0.conf; do
    if [ -e "$path" ] || [ -L "$path" ]; then found=1; break; fi
  done
  if command -v nft >/dev/null 2>&1; then
    if nft list table inet obhod_ftproxy >/dev/null 2>&1 || nft list table inet obhod_ftlock >/dev/null 2>&1; then found=1; fi
  fi
  if command -v ip >/dev/null 2>&1; then
    if ip link show ft-wg0 >/dev/null 2>&1; then found=1; fi
    if ip -4 rule show 2>/dev/null | grep -Eq 'fwmark 0x4f4248|iif ft-wg0 prohibit|lookup 55249'; then found=1; fi
    if ip -6 rule show 2>/dev/null | grep -Eq 'iif ft-wg0 prohibit'; then found=1; fi
  fi
  [ -z "$found" ] || die "managed routing resources may still exist; use explicit nuke before reinstall --purge-all"
}

nuke_source_cache() {
  local directory="$1" marker="$1/.obhod-src"
  [ -d "$directory" ] && [ ! -L "$directory" ] || return 0
  if ! [ -f "$marker" ] || [ -L "$marker" ] || ! [ -f "$directory/Storage/obhod_install.sh" ] || [ -L "$directory/Storage/obhod_install.sh" ] || ! [ -d "$directory/BOT" ] || [ -L "$directory/BOT" ]; then
    warn_line "unmarked source directory preserved: $directory"
    return 0
  fi
  managed_file "source ownership marker" "$marker"
  rm -rf -- "$directory" || die "could not remove the owned source cache"
}

nuke_private_stage() {
  local directory="${1:-/var/tmp/obhod-stage}"
  [ -d "$directory" ] && [ ! -L "$directory" ] || return 0
  if [ "$(stat -c '%u:%a' -- "$directory" 2>/dev/null || true)" != "$(id -u):700" ]; then
    warn_line "unverified temporary directory was preserved"
    return 0
  fi
  rm -rf -- "$directory" || die "could not remove the owned temporary directory"
}

assert_owned_install_prefix() {
  [ "$DEV" = "0" ] || return 0
  [ -d "$PREFIX" ] || return 0
  local path present=0 recognized=0
  if owned_runtime_file "$PREFIX/BOT/__init__.py" && owned_runtime_file "$PREFIX/Storage/obhod_install.sh"; then recognized=1; fi
  for path in "$PREFIX"/.[!.]* "$PREFIX"/..?* "$PREFIX"/*; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    [ "${path##*/}" = ".obhod-install.lock" ] && continue
    present=1
  done
  if [ "$present" = "1" ] && [ "$recognized" = "0" ]; then die "the destination is not a recognized OBHOD installation; retained its files"; fi
}

cmd_nuke() {
  if [ "$DEV" = "0" ]; then
    require_root
  fi
  validate_install_paths
  require_data_outside_prefix
  ui_init
  if [ "$DEV" = "1" ]; then
    local stopped_dev
    stopped_dev="$(kill_leftovers)"
    if [ -n "$stopped_dev" ]; then
      say "$stopped_dev"
    fi
    rm -rf "$PREFIX" "$STATE_DIR"
    rm -f "$ENV_FILE" "$CLI_BIN"
    rmdir "$(dirname "$ENV_FILE")" 2>/dev/null || true
    rmdir "$(dirname "$CLI_BIN")" 2>/dev/null || true
    rmdir "${HOME}/.obhod" 2>/dev/null || true
    say "wiped everything in dev mode ($PREFIX, $ENV_FILE, $STATE_DIR, $CLI_BIN)"
    return 0
  fi
  assert_owned_install_prefix
  require_custom_directory state "$STATE_DIR"
  require_custom_directory log "${LOG_DIR:-/var/log/obhod}"
  acquire_install_lock
  nuke_xray_preflight
  nuke_freeturn_preflight
  owned_ft_guard_cleanup preflight
  local xray_owned=0 path
  while IFS= read -r path; do [ -z "$path" ] || xray_owned=1; done < <(managed_xray_unit_paths)
  for path in /etc/obhod/xray/inbounds/inbound-*/config.json /var/lib/xray-manager/xray.pid /var/lib/obhod/xray/inbounds/inbound-*/xray.pid; do
    if [ -f "$path" ] && [ ! -L "$path" ]; then xray_owned=1; fi
  done
  remove_rkn_schedule_service
  say "stopping owned services"
  if [ -f "$SERVICE" ]; then nuke_stop_unit obhod.service; fi
  if command -v systemctl >/dev/null 2>&1; then
    local unit
    for unit in obhod-ddos.service obhod-self-update.service obhod-self-update-timer.timer obhod-honeypot.service; do
      if [ -f "/etc/systemd/system/$unit" ] && [ ! -L "/etc/systemd/system/$unit" ]; then nuke_stop_unit "$unit"; fi
    done
  fi
  local stopped
  stopped="$(kill_leftovers)"
  if [ -n "$stopped" ]; then say "$stopped"; fi
  nuke_lock_routes
  nuke_xray_preflight
  nuke_freeturn_preflight
  if [ "$FT_NUKE_DOCKER" = "1" ]; then docker rm -f free-turn-proxy >/dev/null 2>&1 || die "the owned FreeTurn container could not be stopped"; fi
  if managed_freeturn_unit /etc/systemd/system/free-turn-proxy.service; then
    nuke_stop_unit free-turn-proxy.service
  fi
  if [ "$FT_NUKE_WG" = "1" ]; then
    if command -v systemctl >/dev/null 2>&1; then
      nuke_stop_unit wg-quick@ft-wg0.service
    fi
    command -v ip >/dev/null 2>&1 || die "cannot verify the owned WireGuard interface stopped"
    if ip link show ft-wg0 >/dev/null 2>&1; then
      command -v wg-quick >/dev/null 2>&1 && wg-quick down /etc/wireguard/ft-wg0.conf >/dev/null 2>&1 || die "the owned WireGuard interface could not be stopped"
      if ip link show ft-wg0 >/dev/null 2>&1; then die "the owned WireGuard interface is still active; retained the guard"; fi
    fi
  elif command -v ip >/dev/null 2>&1 && ip link show ft-wg0 >/dev/null 2>&1; then
    die "an unverified ft-wg0 interface is still active; retained the guard"
  fi
  say "removing owned FreeTurn egress resources"
  nuke_freeturn_egress "$PAYLOAD_DIR/Storage/remote/freeturn_agent.py" /etc/obhod/.freeturn-operation.lock 8
  owned_ft_guard_cleanup remove
  if [ "$FT_NUKE_OWNED" = "1" ] && [ -n "$FT_NUKE_PORT" ]; then nuke_legacy_ft_guard "$FT_NUKE_PORT"; fi
  if managed_freeturn_unit /etc/systemd/system/free-turn-proxy.service; then rm -f /etc/systemd/system/free-turn-proxy.service; fi
  say "removing owned Xray daemons"
  nuke_managed_xray_units
  if [ "$xray_owned" = "1" ]; then nuke_xray_pid_files; fi
  nuke_ddos_table
  rm -f /etc/obhod/ddos.nft /etc/obhod/ddos.json /etc/obhod/.policy-transaction.json /etc/obhod/rkn_seed.zhex /etc/systemd/system/obhod-ddos.service /etc/sysctl.d/99-obhod-ddos.conf 2>/dev/null || true
  say "removing Xray-core and security drop-ins"
  rm -f "$SERVICE" \
    /etc/systemd/system/obhod.service \
    /etc/systemd/system/obhod-self-update.service \
    /etc/systemd/system/obhod-self-update-timer.timer \
    /etc/systemd/system/obhod-honeypot.service 2>/dev/null || true
  rm -f /etc/fail2ban/jail.d/obhod*.local \
    /etc/fail2ban/filter.d/obhod*.conf \
    /etc/fail2ban/action.d/obhod*.conf \
    /etc/ssh/sshd_config.d/99-obhod.conf 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1; then
    systemctl reload fail2ban >/dev/null 2>&1 || true
    systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || true
  fi
  say "removing OBHOD files, credentials and state"
  rm -f /usr/local/bin/obhod \
    /usr/local/bin/obhod-get "$ENV_FILE" 2>/dev/null || true
  if [ "$FT_NUKE_WG" = "1" ]; then rm -f /etc/wireguard/ft-wg0.conf; fi
  if [ "$FT_NUKE_OWNED" = "1" ]; then
    rm -f /usr/local/bin/free-turn-proxy /usr/local/bin/freeturn /etc/sysctl.d/99-freeturn.conf /etc/sysctl.d/99-free-turn-proxy.conf
    rm -rf /opt/free-turn-proxy
  fi
  if [ "$xray_owned" = "1" ]; then
    rm -f /usr/local/bin/xray
    rm -rf /usr/local/etc/xray /usr/local/share/xray /var/lib/xray-manager /var/log/xray
  fi
  for path in /opt/obhod-src /usr/local/share/obhod-src /var/lib/obhod-src /home/obhod-src; do nuke_source_cache "$path"; done
  nuke_private_stage
  rm -rf "$PREFIX" \
    "$STATE_DIR" \
    "${LOG_DIR:-/var/log/obhod}" \
    /etc/obhod 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed obhod.service >/dev/null 2>&1 || true
  fi
  say "wiped OBHOD and verified owned Xray/FreeTurn resources; unrelated rules and units were preserved"
}

is_caller_process() {
  local pid="$1"
  [ -z "$pid" ] && return 0
  [ "$pid" = "$$" ] && return 0
  [ "$pid" = "$PPID" ] && return 0
  if [ -n "${OBHOD_CALLER_PID:-}" ] && [ "$pid" = "$OBHOD_CALLER_PID" ]; then
    return 0
  fi
  local cmdline=""
  if [ -r "/proc/$pid/cmdline" ]; then
    cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
  elif command -v ps >/dev/null 2>&1; then
    cmdline="$(ps -o args= -p "$pid" 2>/dev/null || true)"
  fi
  case "$cmdline" in
    *obhod_setup.py*|*obhod_install.sh*)
      return 0
      ;;
  esac
  return 1
}

literal_process_pattern() {
  local value="$1" result="" char index
  for ((index=0; index<${#value}; index++)); do
    char="${value:index:1}"
    case "$char" in
      '.'|'['|']'|'('|')'|'{'|'}'|'*'|'+'|'?'|'^'|'$'|'|'|\\) result+="\\$char" ;;
      *) result+="$char" ;;
    esac
  done
  printf '%s' "$result"
}

owned_leftover_command() {
  local kind="$1"
  shift
  local first="${1:-}" second="${2:-}" interpreter
  interpreter="${first##*/}"
  case "$kind" in
    venv)
      [ "$first" = "$PREFIX/venv/bin/python" ] && return 0
      [ "$second" = "$PREFIX/venv/bin/python" ] || return 1
      ;;
    bot)
      case "$first" in "$PREFIX/BOT"|"$PREFIX/BOT"/*) return 0 ;; esac
      case "$second" in "$PREFIX/BOT"|"$PREFIX/BOT"/*) ;; *) return 1 ;; esac
      ;;
    *) return 1 ;;
  esac
  case "$interpreter" in bash|sh|python|python3|python3.[0-9]*) return 0 ;; esac
  return 1
}

owned_leftover_process() {
  local pid="$1" kind="$2" owner
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  owner="$(stat -c '%u' -- "/proc/$pid" 2>/dev/null)" || return 1
  [ "$owner" = "$(id -u)" ] || return 1
  local -a arguments=()
  mapfile -d '' -t arguments 2>/dev/null < "/proc/$pid/cmdline" || return 1
  owned_leftover_command "$kind" "${arguments[@]}"
}

kill_leftovers() {
  local pid count=0 sent_term=0 literal
  literal="$(literal_process_pattern "$PREFIX")"
  if command -v pgrep >/dev/null 2>&1; then
    for pid in $(pgrep -f "(^|[[:space:]])$literal/venv/bin/python([[:space:]]|$)" 2>/dev/null || true); do
      if is_caller_process "$pid" || ! owned_leftover_process "$pid" venv; then
        continue
      fi
      if kill -TERM "$pid" 2>/dev/null; then
        count=$((count + 1))
        sent_term=1
      fi
    done
    if [ "$sent_term" = "1" ]; then
      sleep 1
    fi
    for pid in $(pgrep -f "(^|[[:space:]])$literal/BOT(/|[[:space:]]|$)" 2>/dev/null || true); do
      if is_caller_process "$pid" || ! owned_leftover_process "$pid" bot; then
        continue
      fi
      if kill -KILL "$pid" 2>/dev/null; then
        count=$((count + 1))
      fi
    done
  fi
  if [ "$count" -gt 0 ]; then
    printf '%s leftover processes stopped' "$count"
  fi
  return 0
}

purge_install() {
  validate_install_paths
  require_data_outside_prefix
  if [ "$PURGE_ALL" = "1" ]; then require_custom_directory state "$STATE_DIR"; fi
  remove_rkn_schedule_service
  remove_ddos_persistence_unit
  if [ -n "$SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop obhod.service >/dev/null 2>&1 || true
    systemctl disable obhod.service >/dev/null 2>&1 || true
    rm -f "$SERVICE"
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed obhod.service >/dev/null 2>&1 || true
    say "unit removed"
  fi
  local stopped
  stopped="$(kill_leftovers)"
  if [ -n "$stopped" ]; then
    say "$stopped"
  fi
  rm -rf "$PREFIX"
  say "removed $PREFIX"
  if [ "$PURGE_ALL" = "1" ]; then
    rm -rf "$STATE_DIR"
    rm -f "$ENV_FILE"
    say "removed $ENV_FILE and $STATE_DIR"
  fi
}

prepare_purge_credentials() {
  local token="" api_id="" api_hash="" admin_id=""
  if [ "$INSTALL_OVERRIDE_TOKEN_SET" = "x" ]; then token="$INSTALL_OVERRIDE_TOKEN"; fi
  if [ "$INSTALL_OVERRIDE_API_ID_SET" = "x" ]; then api_id="$INSTALL_OVERRIDE_API_ID"; fi
  if [ "$INSTALL_OVERRIDE_API_HASH_SET" = "x" ]; then api_hash="$INSTALL_OVERRIDE_API_HASH"; fi
  if [ "$INSTALL_OVERRIDE_ADMIN_ID_SET" = "x" ]; then admin_id="$INSTALL_OVERRIDE_ADMIN_ID"; fi
  ui_init
  note_line "validate fresh credentials before deleting the previous installation; saved credentials are not reused"
  quiet_tty
  token="$(read_value 'telegram bot token: ' "$token" 1)"
  api_id="$(read_value 'telegram api_id: ' "$api_id")"
  api_hash="$(read_value 'telegram api_hash: ' "$api_hash" 1)"
  admin_id="$(read_value 'admin telegram id: ' "$admin_id")"
  loud_tty
  validate_telegram_credentials "$token" "$api_id" "$api_hash" "$admin_id"
  INSTALL_OVERRIDE_TOKEN="$token"
  INSTALL_OVERRIDE_API_ID="$api_id"
  INSTALL_OVERRIDE_API_HASH="$api_hash"
  INSTALL_OVERRIDE_ADMIN_ID="$admin_id"
  INSTALL_OVERRIDE_TOKEN_SET=x
  INSTALL_OVERRIDE_API_ID_SET=x
  INSTALL_OVERRIDE_API_HASH_SET=x
  INSTALL_OVERRIDE_ADMIN_ID_SET=x
  ASSUME_YES=1
}

cleanup_purge_source() {
  if [ -n "${PURGE_SOURCE_COPY:-}" ]; then rm -rf -- "$PURGE_SOURCE_COPY" || true; fi
  loud_tty
}

preserve_purge_source() {
  local name
  PURGE_SOURCE_COPY=""
  if [ "$PAYLOAD_DIR" != "$PREFIX" ]; then return 0; fi
  PURGE_SOURCE_COPY="$(mktemp -d "$(dirname "$PREFIX")/.obhod-purge-source-XXXXXXXX")" || die "could not preserve the installer source"
  trap 'cleanup_purge_source' EXIT
  for name in BOT Storage requirements.txt get.sh run.sh tests tools .git .gitignore; do
    if [ -e "$PAYLOAD_DIR/$name" ]; then cp -a -- "$PAYLOAD_DIR/$name" "$PURGE_SOURCE_COPY/$name" || die "could not preserve the installer source"; fi
  done
  PAYLOAD_DIR="$PURGE_SOURCE_COPY"
  UNIT_SRC="$PURGE_SOURCE_COPY/Storage/obhod.service"
  [ -d "$PAYLOAD_DIR/BOT" ] && [ -f "$UNIT_SRC" ] || die "the preserved installer source is incomplete"
}

cmd_reinstall() {
  if [ "$DEV" = "0" ]; then
    require_root
  fi
  say "reinstalling from scratch"
  if [ "$PURGE_ALL" = "1" ]; then
    validate_install_paths
    require_data_outside_prefix
    assert_owned_install_prefix
    require_custom_directory state "$STATE_DIR"
    if [ "$DEV" = "0" ]; then acquire_install_lock; fi
    guard_purge_all
    check_python
    prepare_purge_credentials
    preserve_purge_source
    purge_install
    if [ "$DEV" = "0" ]; then exec 9>&-; fi
    if [ -n "$PURGE_SOURCE_COPY" ]; then
      (cmd_install)
      cleanup_purge_source
      PURGE_SOURCE_COPY=""
    else
      cmd_install
    fi
    return
  fi
  CMD=reinstall
  validate_install_paths
  assert_owned_install_prefix
  cmd_install
  say "stale payload removed after successful activation"
}

cmd_status() {
  ui_init
  banner
  local service_state config_state runtime_state service_tone config_tone runtime_tone
  if [ -n "$SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
    service_state="$(systemctl is-active obhod.service 2>/dev/null || true)"
    [ -n "$service_state" ] || service_state="unknown"
    case "$service_state" in
      active) service_tone="$C_OK" ;;
      *) service_tone="$C_WARN" ;;
    esac
  else
    service_state="no systemd unit for this install"
    service_tone="$C_DIM"
  fi
  if [ -f "$ENV_FILE" ]; then
    config_state="config present: $ENV_FILE"
    config_tone="$C_OK"
  else
    config_state="config missing: $ENV_FILE"
    config_tone="$C_BAD"
  fi
  if [ -x "$PREFIX/venv/bin/python" ]; then
    runtime_state="runtime present: $PREFIX/venv"
    runtime_tone="$C_OK"
  else
    runtime_state="runtime missing: $PREFIX/venv"
    runtime_tone="$C_WARN"
  fi
  kv "service" "${service_tone}${service_state}${C_RESET}"
  kv "config" "${config_tone}${config_state}${C_RESET}"
  kv "runtime" "${runtime_tone}${runtime_state}${C_RESET}"
  kv "xray-core:" "$(core_xray_summary)"
  kv "freeturn:" "$(core_freeturn_summary)"
  note_line "use systemctl --no-pager --full status obhod.service for the complete journal"
}

cmd_service() {
  local action="$1"
  if [ -z "$SERVICE" ] || ! command -v systemctl >/dev/null 2>&1; then
    die "systemd is not available for this install"
  fi
  systemctl "$action" obhod.service
}

cmd_logs() {
  if [ -n "$SERVICE" ] && command -v journalctl >/dev/null 2>&1; then
    journalctl -u obhod.service -n 200 --no-pager
    return 0
  fi
  die "journalctl is not available"
}

cmd_help() {
  cat <<EOF
usage: bash $0 [command] [options]

commands:
  install     install the bot, create the config and the systemd unit (default)
  update      copy the payload again and reinstall dependencies
  reinstall   delete the payload, the unit and the running processes, then install again
  uninstall   remove the payload and the unit
  nuke        completely wipe OBHOD, Xray-core, FreeTurn, configs, state and units
  status      show unit state and file locations
  start       start the unit
  stop        stop the unit
  restart     restart the unit
  logs        show the last 200 journal lines

options:
  --dev             install under \$HOME/.obhod without root, for local testing
  --yes             accept values already present in the env file
  --prefix=PATH     install prefix, default /opt/obhod
  --env-file=PATH   config file, default /etc/obhod/obhod.env
  --python=PATH     interpreter used to create the venv, default python3
  --skip-deps       copy the payload only, do not build the virtual environment
  --purge-all       with reinstall: also delete the config file and the state directory

the installer refuses to run as a normal user unless --dev is given.
EOF
}

cmd_update() {
  if [ -n "$INSTALL_OVERRIDE_TOKEN_SET$INSTALL_OVERRIDE_API_ID_SET$INSTALL_OVERRIDE_API_HASH_SET$INSTALL_OVERRIDE_ADMIN_ID_SET" ]; then die "credential overrides are only accepted by install or reinstall"; fi
  if [ "$DEV" = "0" ]; then
    require_root
  fi
  validate_install_paths
  assert_owned_install_prefix
  if [ "$DEV" = "0" ] && [ ! -d "$PREFIX/BOT" ]; then die "OBHOD is not installed at the requested prefix"; fi
  ui_init
  STEP_TOTAL=4
  banner
  step "checking the environment and repairing runtime"
  check_python
  check_telethon_skip_deps
  ensure_private_dir "$STATE_DIR"
  step "copying the payload"
  prepare_payload
  heal_system
  TX_SWITCH=1
  stop_before_rebuild
  install_payload
  step "preparing the python runtime"
  if [ -f "$PREFIX/requirements.txt" ]; then
    install_venv
  fi
  step "updating the systemd unit"
  write_service
  commit_install
  write_rkn_schedule_service
  summary_box
  say "updated"
}

if [ "${OBHOD_LIB:-0}" != "1" ]; then
  case "$CMD" in
    install) cmd_install ;;
    update) cmd_update ;;
    uninstall) cmd_uninstall ;;
    nuke) cmd_nuke ;;
    reinstall) cmd_reinstall ;;
    status) cmd_status ;;
    start) cmd_service start ;;
    stop) cmd_service stop ;;
    restart) cmd_service restart ;;
    logs) cmd_logs ;;
    help) cmd_help ;;
    *) die "unknown command: $CMD" ;;
  esac
fi