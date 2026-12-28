#!/usr/bin/env bash
set -euo pipefail
set +x

REPO="${OBHOD_REPO:-i-execute/OBHOD}"
REF="${OBHOD_REF:-}"
DEST="${OBHOD_DIR:-/opt/obhod-src}"
SRC_DIR="${OBHOD_SRC_DIR:-}"
ENV_PATH="${OBHOD_ENV_FILE:-}"
DRY_RUN=0
NO_INSTALL=0
TUI=1
DEST_FIXED=0
HAS_INSTALLER_ARGS=0
ARGS=()
WORK=""
SOURCE_STAGE=""
SOURCE_BACKUP=""
SOURCE_PROMOTED=0

say() { printf '%s\n' "$*" ; }
note() { printf '%s\n' "$*" >&2 ; }
die() { printf 'error: %s\n' "$*" >&2 ; exit 1 ; }

check_dest() {
  case "$DEST" in
    /*) ;;
    *) die "OBHOD_DIR must be an absolute path" ;;
  esac
  command -v realpath >/dev/null 2>&1 || die "realpath is required for safe source synchronization"
  local normal resolved protected item
  normal="$(realpath -ms -- "$DEST")" || die "the source directory could not be normalized"
  resolved="$(realpath -m -- "$DEST")" || die "the source directory could not be resolved"
  [ "$normal" = "$resolved" ] || die "the source directory must not pass through a symbolic link"
  case "$normal" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var)
      die "OBHOD_DIR must point at a directory of its own, not $normal" ;;
  esac
  case "$DEST" in */../*|*/..) die "OBHOD_DIR must not contain .." ;; esac
  protected="${OBHOD_PREFIX:-/opt/obhod}"
  for item in "${ARGS[@]}"; do case "$item" in --prefix=*) protected="${item#*=}" ;; esac; done
  for item in "$protected" "${OBHOD_STATE_DIR:-/var/lib/obhod}" "${ENV_PATH:-/etc/obhod/obhod.env}"; do
    item="$(realpath -m -- "$item")" || die "a protected runtime path could not be resolved"
    case "$normal/" in "$item/"*) die "the source directory overlaps the installed runtime or configuration" ;; esac
    case "$item/" in "$normal/"*) die "the source directory contains the installed runtime or configuration" ;; esac
  done
  DEST="$normal"
  [ ! -e "$DEST" ] || [ -d "$DEST" ] || die "the source destination is not a directory"
  return 0
}

pick_writable_dest() {
  if [ -n "${OBHOD_DIR:-}" ] || [ "${DEST_FIXED:-0}" = "1" ]; then return 0; fi
  local candidate parent
  for candidate in "/opt/obhod-src" "/usr/local/share/obhod-src" "/var/lib/obhod-src" "/home/obhod-src"; do
    parent="$(dirname -- "$candidate")"
    [ -d "$parent" ] && [ -w "$parent" ] && [ ! -L "$candidate" ] || continue
    if [ -d "$candidate" ] && [ -n "$(ls -A -- "$candidate")" ] && [ ! -f "$candidate/.obhod-src" ]; then continue; fi
    DEST="$candidate"
    return 0
  done
  return 0
}

ECHO_OFF=0
STDIN_EATEN=0
CLONE_TIMEOUT="${OBHOD_CLONE_TIMEOUT:-180}"
TRACE="${OBHOD_TRACE:-0}"

trace() {
  if [ "$TRACE" = "1" ]; then
    note "trace: $*"
  fi
}

detach_stdin() {
  if [ -t 0 ]; then
    return 0
  fi
  STDIN_EATEN=1
  trace "stdin is a pipe, every child gets /dev/null so nothing swallows the rest of the script"
  return 0
}

mask_token() {
  local v="$1"
  if [ -z "$v" ]; then printf ''; return; fi
  case "$v" in *:*) printf '%s:****' "${v%%:*}" ;; *) printf '****' ;; esac
}
mask_hash() {
  local v="$1"
  if [ -z "$v" ]; then printf ''; return; fi
  if [ "${#v}" -le 8 ]; then printf '****'; else printf '%s****%s' "${v:0:4}" "${v: -4}"; fi
}
env_get() {
  local key="$1" path="${2:-${ENV_PATH:-/etc/obhod/obhod.env}}"
  [ -r "$path" ] || return 0
  awk -F= -v k="$key" '$1==k { sub(/^[^=]*=/, ""); print; exit }' "$path"
}
existing_env_path() {
  if [ -n "${ENV_PATH:-}" ]; then printf '%s' "$ENV_PATH"; return; fi
  for p in "/etc/obhod/obhod.env" "/opt/obhod/.env" "/opt/obhod/obhod.env" "/etc/obhod.env"; do
    if [ -f "$p" ]; then printf '%s' "$p"; return; fi
  done
  printf '%s' "/etc/obhod/obhod.env"
}

echo_off() {
  if [ "$CREDS" = "0" ] && tty_available; then
    note "secret input will show masked as **** (first 6 chars visible) - paste is safe"
  fi
  return 0
}

echo_on() {
  return 0
}

step_done() {
  say "  done in ${1}s"
}

cleanup() {
  if [ -n "$SOURCE_BACKUP" ] && [ -d "$SOURCE_BACKUP" ]; then
    if [ ! -e "$DEST" ] && [ ! -L "$DEST" ]; then
      mv -T --no-clobber -- "$SOURCE_BACKUP" "$DEST" || note "the prior source is retained at $SOURCE_BACKUP"
    elif [ "$SOURCE_PROMOTED" = "1" ] && source_owned; then
      rm -rf -- "$SOURCE_BACKUP" || note "the prior source is retained at $SOURCE_BACKUP"
    else
      note "the prior source is retained at $SOURCE_BACKUP"
    fi
  fi
  if [ -n "$SOURCE_STAGE" ] && [ -d "$SOURCE_STAGE" ]; then rm -rf -- "$SOURCE_STAGE"; fi
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then rm -rf -- "$WORK"; fi
  return 0
}
trap 'echo_on; cleanup' EXIT

for item in "$@"; do
  case "$item" in
    --ref=*) REF="${item#*=}" ;;
    --repo=*) REPO="${item#*=}" ;;
    --dir=*) DEST="${item#*=}"; DEST_FIXED=1 ;;
    --src=*) SRC_DIR="${item#*=}" ;;
    --env-file=*) ENV_PATH="${item#*=}" ;;
    --dry-run) DRY_RUN=1 ;;
    --no-install) NO_INSTALL=1 ;;
    --no-tui|--plain) TUI=0 ;;
    *) ARGS+=("$item"); HAS_INSTALLER_ARGS=1 ;;
  esac
done

if [ "${#ARGS[@]}" -eq 0 ]; then
  ARGS=("install")
fi
MODE="install"
for item in "${ARGS[@]}"; do
  case "$item" in install|reinstall|update|uninstall|nuke|status|start|stop|restart|logs|help) MODE="$item" ;; esac
done
NEEDS_CREDS=0
case "$MODE" in install|reinstall) NEEDS_CREDS=1 ;; esac

if [ "$(id -u)" != "0" ]; then
  die "the install is possible only from root, run curl ... | sudo bash"
fi

CREDS=0
if [ "$NEEDS_CREDS" = "1" ] && { [ -n "${OBHOD_TOKEN:-}${BOT_TOKEN:-}" ] || [ -n "${OBHOD_API_ID:-}${API_ID:-}" ] || [ -n "${OBHOD_API_HASH:-}${API_HASH:-}" ] || [ -n "${OBHOD_ADMIN_ID:-}${ADMIN_ID:-}" ]; }; then
  CREDS=1
fi

TOKEN="${OBHOD_TOKEN:-${BOT_TOKEN:-}}"
API_ID="${OBHOD_API_ID:-${API_ID:-}}"
API_HASH="${OBHOD_API_HASH:-${API_HASH:-}}"
ADMIN_ID="${OBHOD_ADMIN_ID:-${ADMIN_ID:-}}"
export -n TOKEN API_ID API_HASH ADMIN_ID
unset BOT_TOKEN OBHOD_TOKEN OBHOD_API_ID OBHOD_API_HASH OBHOD_ADMIN_ID OBHOD_INSTALL_TOKEN OBHOD_INSTALL_API_ID OBHOD_INSTALL_API_HASH OBHOD_INSTALL_ADMIN_ID

tty_available() {
  if [ -t 0 ]; then
    return 0
  fi
  if [ -c /dev/tty ] && ( exec 3</dev/tty ) 2>/dev/null; then
    return 0
  fi
  return 1
}

need_tools() {
  if [ -n "$SRC_DIR" ]; then
    return 0
  fi
  if command -v git >/dev/null 2>&1; then
    return 0
  fi
  if command -v curl >/dev/null 2>&1 && command -v "${OBHOD_PYTHON:-python3}" >/dev/null 2>&1; then
    return 0
  fi
  die "git is needed, or curl and Python for a validated archive, install them and repeat"
}

download_archive() {
  local primary="https://codeload.github.com/$REPO/tar.gz/${REF:-HEAD}"
  local fallback="https://github.com/$REPO/archive/${REF:-HEAD}.tar.gz"
  local progress=("-sS")
  if [ -t 2 ]; then
    progress=("--progress-bar")
  fi
  say "downloading $primary"
  mkdir -p "$WORK/repo"
  if ! curl -fL --proto '=https' --proto-redir '=https' --max-filesize 268435456 --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 \
      "${progress[@]}" "$primary" -o "$WORK/repo.tar.gz" </dev/null; then
    note "primary archive host failed, trying $fallback"
    if ! curl -fL --proto '=https' --proto-redir '=https' --max-filesize 268435456 --retry 2 --retry-delay 2 --connect-timeout 15 --max-time 300 \
        "${progress[@]}" "$fallback" -o "$WORK/repo.tar.gz" </dev/null; then
      note "the archive could not be downloaded, check the network and the proxy settings"
      return 1
    fi
  fi
  if [ -n "${OBHOD_SHA256:-}" ]; then
    local actual
    actual="$(sha256sum "$WORK/repo.tar.gz" | cut -d' ' -f1)"
    [ "$actual" = "$OBHOD_SHA256" ] || die "the source archive digest does not match"
    say "source digest matches"
  fi
  "${OBHOD_PYTHON:-python3}" - "$WORK/repo.tar.gz" "$WORK/repo" <<'PYTHON' || return 1
import copy
import pathlib
import sys
import tarfile

try:
    with tarfile.open(sys.argv[1], "r:gz") as archive:
        members, seen, first, total = [], set(), None, 0
        for member in archive:
            path = pathlib.PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not path.parts or len(member.name) > 1024:
                raise ValueError("unsafe archive path")
            if not (member.isdir() or member.isfile()):
                raise ValueError("unsupported archive member")
            if first is None:
                first = path.parts[0]
            if path.parts[0] != first:
                raise ValueError("multiple archive roots")
            if len(path.parts) == 1:
                if not member.isdir():
                    raise ValueError("invalid archive root")
                continue
            name = str(pathlib.PurePosixPath(*path.parts[1:]))
            if name in seen or len(members) >= 30000:
                raise ValueError("archive member limit or duplicate")
            total += member.size
            if total > 536870912:
                raise ValueError("archive size limit")
            seen.add(name)
            info = copy.copy(member)
            info.name = name
            members.append(info)
        if not members:
            raise ValueError("empty archive")
        archive.extractall(sys.argv[2], members=members, filter="data")
except (OSError, ValueError, tarfile.TarError):
    print("error: the downloaded source archive did not pass validation", file=sys.stderr)
    raise SystemExit(1)
PYTHON
  SRC="$WORK/repo"
  return 0
}

clone_repo() {
  local args=(clone --depth 1 --single-branch --no-tags --filter=blob:none)
  if [ -n "$REF" ]; then
    args+=(--branch "$REF")
  fi
  if [ "$TRACE" != "1" ]; then
    args+=(--quiet)
  fi
  say "cloning https://github.com/$REPO.git, the wait is capped at ${CLONE_TIMEOUT}s"
  if GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true GIT_HTTP_LOW_SPEED_LIMIT=1024 GIT_HTTP_LOW_SPEED_TIME=25 \
      timeout "$CLONE_TIMEOUT" git "${args[@]}" "https://github.com/$REPO.git" "$WORK/repo" >&2 </dev/null; then
    return 0
  fi
  rm -rf "$WORK/repo"
  note "retrying git clone over HTTP/1.1"
  GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true GIT_HTTP_LOW_SPEED_LIMIT=1024 GIT_HTTP_LOW_SPEED_TIME=25 \
    timeout "$CLONE_TIMEOUT" git -c http.version=HTTP/1.1 "${args[@]}" "https://github.com/$REPO.git" "$WORK/repo" >&2 </dev/null
}

fetch_source() {
  local started
  started="$(date +%s)"
  if [ -n "$SRC_DIR" ]; then
    [ -f "$SRC_DIR/Storage/obhod_install.sh" ] || die "there is no Storage/obhod_install.sh in $SRC_DIR"
    say "source: $SRC_DIR"
    SRC="$SRC_DIR"
    return 0
  fi
  WORK="$(mktemp -d)"
  if command -v git >/dev/null 2>&1; then
    if clone_repo; then
      SRC="$WORK/repo"
      step_done "$(( $(date +%s) - started ))"
      return 0
    fi
    note "git clone did not finish, falling back to the branch archive"
    rm -rf "$WORK/repo"
  else
    say "git is missing, the branch archive is used instead"
  fi
  if download_archive; then
    step_done "$(( $(date +%s) - started ))"
    return 0
  fi
  die "the source could not be fetched: no git clone and no archive, check that github.com is reachable from this server"
}

validate_source_destination() {
  if [ -n "$SRC_DIR" ] && [ "$(realpath -m -- "$SRC_DIR")" = "$DEST" ]; then return 0; fi
  if [ -d "$DEST" ] && [ -n "$(ls -A -- "$DEST")" ] && ! source_owned; then
    die "the destination is not a managed OBHOD source directory; choose an empty directory"
  fi
}

source_owned() {
  [ -d "$DEST" ] && [ ! -L "$DEST" ] || return 1
  [ ! -L "$DEST/.obhod-src" ] && [ -f "$DEST/.obhod-src" ] && [ -f "$DEST/Storage/obhod_install.sh" ] && [ -d "$DEST/BOT" ]
}

acquire_source_lock() {
  local parent lock permissions
  parent="$(dirname -- "$DEST")"
  mkdir -p -- "$parent" || return 1
  [ -w "$parent" ] || die "the source directory parent cannot be written; choose a writable directory"
  [ "$(stat -c %u -- "$parent")" = "$EUID" ] || die "the source parent must belong to the installing account"
  permissions="$(stat -c %a -- "$parent")" || return 1
  (( (8#$permissions & 8#022) == 0 )) || die "the source parent must not be writable by other users"
  lock="$DEST.obhod-source.lock"
  [ ! -L "$lock" ] && { [ ! -e "$lock" ] || [ -f "$lock" ]; } || die "the source lock is not a regular file"
  command -v flock >/dev/null 2>&1 || die "flock is required for safe source synchronization"
  umask 077
  if [ -e "$lock" ]; then
    [ "$(stat -c '%u:%h' -- "$lock")" = "$EUID:1" ] || die "the source lock has an unsafe owner or link count"
  fi
  exec 8>>"$lock" || return 1
  [ "$(stat -Lc '%d:%i' -- "/proc/$$/fd/8")" = "$(stat -c '%d:%i' -- "$lock")" ] || die "the source lock changed while opening"
  flock -n 8 || die "another OBHOD source synchronization is already active"
  check_dest
  validate_source_destination
}

validate_runtime_source() {
  local actual="$1"
  [ -d "$actual/BOT" ] && [ -d "$actual/Storage" ] && [ -f "$actual/Storage/obhod_install.sh" ] || return 1
  if [ -n "$(find "$actual/BOT" "$actual/Storage" ! -type d ! -type f -print -quit)" ]; then
    die "the payload contains a symbolic link or special file in the runtime source"
  fi
  if [ -n "$(find "$actual/BOT" "$actual/Storage" -type f \( -name '.env' -o -name 'obhod.env' -o -name '*.session' -o -name '*.session-*' -o -name '*.sqlite' -o -name '*.db' \) -print -quit)" ]; then
    die "the runtime source contains a private configuration or session file"
  fi
  bash -n "$actual/Storage/obhod_install.sh"
}

sync_source() {
  local actual parent item name copied=0
  actual="$(realpath -e -- "$SRC")" || return 1
  validate_runtime_source "$actual" || return 1
  if [ "$actual" = "$DEST" ]; then
    say "using existing source at $DEST"
    return 0
  fi
  case "$actual/" in "$DEST/"*) die "the source is inside the destination" ;; esac
  case "$DEST/" in "$actual/"*) die "the destination is inside the source" ;; esac
  validate_source_destination
  parent="$(dirname -- "$DEST")"
  SOURCE_STAGE="$(mktemp -d "$parent/.obhod-source-stage-XXXXXXXX")" || return 1
  for item in "$actual"/* "$actual"/.[!.]*; do
    [ -e "$item" ] || continue
    name="$(basename -- "$item")"
    case "$name" in
      .venv|venv|__pycache__|.pytest_cache|.obhod-src|.env|obhod.env|.state|*.session|*.session-*|*.sqlite|*.db|*.log|.obhod-runtime-*|.obhod-stage-*|.obhod-deps-backup-*|.obhod-install.lock|*.obhod-source.lock) continue ;;
      .git) [ -d "$item" ] || continue ;;
    esac
    [ ! -L "$item" ] || die "the source contains an unsafe top-level symbolic link"
    cp -a -- "$item" "$SOURCE_STAGE/$name" || return 1
    copied=$((copied+1))
  done
  validate_runtime_source "$SOURCE_STAGE" || return 1
  : > "$SOURCE_STAGE/.obhod-src" || return 1
  chmod 600 "$SOURCE_STAGE/.obhod-src" || return 1
  if [ -d "$DEST" ]; then
    SOURCE_BACKUP="$(mktemp -d "$parent/.obhod-source-backup-XXXXXXXX")" || return 1
    rmdir -- "$SOURCE_BACKUP" || return 1
    mv -T --no-clobber -- "$DEST" "$SOURCE_BACKUP" || return 1
    [ ! -e "$DEST" ] || return 1
  fi
  if ! mv -T --no-clobber -- "$SOURCE_STAGE" "$DEST" || [ -e "$SOURCE_STAGE" ]; then
    if [ -n "$SOURCE_BACKUP" ] && [ ! -e "$DEST" ]; then mv -T --no-clobber -- "$SOURCE_BACKUP" "$DEST" || true; fi
    return 1
  fi
  SOURCE_PROMOTED=1
  SOURCE_STAGE=""
  if [ -n "$SOURCE_BACKUP" ]; then rm -rf -- "$SOURCE_BACKUP" || note "the prior source is retained at $SOURCE_BACKUP"; SOURCE_BACKUP=""; fi
  say "copied $copied paths into $DEST (validated and atomically promoted)"
  return 0
}

if ! [[ "$REPO" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then die "the repository must be owner/name on GitHub"; fi
if [ -n "$REF" ]; then
  if ! [[ "$REF" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] || [[ "$REF" == *..* || "$REF" == *//* || "$REF" == */ ]]; then die "invalid Git reference"; fi
fi
need_tools
check_dest
say "repository: $REPO"
say "branch: ${REF:-default}"
say "directory: $DEST"

if [ "$DRY_RUN" = "1" ]; then
  if [ -n "$SRC_DIR" ]; then
    say "source: $SRC_DIR"
  elif command -v git >/dev/null 2>&1; then
    say "step: git clone --depth 1 https://github.com/$REPO.git"
  else
    say "step: curl https://codeload.github.com/$REPO/tar.gz/${REF:-HEAD} and validate the source archive"
  fi
  say "step: syncing the files into $DEST"
  if [ "$NEEDS_CREDS" = "0" ]; then
    say "credentials: unchanged"
  elif [ "$CREDS" = "1" ]; then
    say "credentials: from the environment $(mask_token "$TOKEN") api_id:${API_ID:-missing} $(mask_hash "$API_HASH")"
  else
    _ep="$(existing_env_path)"
    if [ -f "$_ep" ]; then
      say "existing config at $_ep - press enter to keep current values"
      _t="$(env_get BOT_TOKEN "$_ep")"; [ -n "$_t" ] && say "current token: $(mask_token "$_t")"
      _h="$(env_get API_HASH "$_ep")"; [ -n "$_h" ] && say "current api_hash: $(mask_hash "$_h")"
      say "current services will be kept (state in /var/lib/obhod or OBHOD_STATE_DIR)"
    fi
    say "credentials: asked in the terminal (masked as ****, first 6 chars visible while typing)"
  fi
  if [ -n "$ENV_PATH" ]; then say "env file (not written during dry run): $ENV_PATH"; fi
  if [ "$TUI" = "1" ] && [ "$HAS_INSTALLER_ARGS" = "0" ] && [ "$CREDS" = "0" ]; then
    say "screen: python3 $DEST/Storage/obhod_setup.py"
  fi
  say "command: bash $DEST/Storage/obhod_install.sh ${ARGS[*]}"
  exit 0
fi

if [ "$NO_INSTALL" = "0" ] && [ "$NEEDS_CREDS" = "1" ] && [ "$CREDS" = "0" ] && ! tty_available; then
  _existing="$(existing_env_path)"
  case " ${ARGS[*]} " in
    *" --yes "*)
      for _key in BOT_TOKEN API_ID API_HASH ADMIN_ID; do [ -n "$(env_get "$_key" "$_existing")" ] || die "there is no terminal and the existing credentials are incomplete"; done ;;
    *) die "there is no terminal for the input, pass BOT_TOKEN API_ID API_HASH ADMIN_ID through the environment" ;;
  esac
fi

if [ -n "$SRC_DIR" ] && [ ! -f "$SRC_DIR/Storage/obhod_install.sh" ]; then die "there is no Storage/obhod_install.sh in $SRC_DIR"; fi
pick_writable_dest
check_dest
validate_source_destination
acquire_source_lock
detach_stdin
echo_off
fetch_source
[ -f "$SRC/Storage/obhod_install.sh" ] || die "there is no Storage/obhod_install.sh in the source"
if ! sync_source; then
  die "the files were not updated completely: look at the list above, fix the permissions in $DEST and run the script again"
fi
say "files updated in $DEST"

if [ "$NO_INSTALL" = "1" ]; then
  say "the install is skipped, run it by hand: bash $DEST/Storage/obhod_install.sh ${ARGS[*]}"
  exit 0
fi

if [ "$TUI" = "1" ] && [ "$HAS_INSTALLER_ARGS" = "0" ] && [ "$CREDS" = "0" ] && tty_available; then
  PY_BIN="$(command -v python3 || true)"
  if [ -n "$PY_BIN" ] && [ -f "$DEST/Storage/obhod_setup.py" ]; then
    if [ -n "$ENV_PATH" ]; then
      export OBHOD_ENV_FILE="$ENV_PATH"
    fi
    echo_on
    say "starting the setup screen"
    exec "$PY_BIN" "$DEST/Storage/obhod_setup.py"
  fi
  if [ -z "$PY_BIN" ]; then
    say "python3 is missing, the plain installer is used instead"
  else
    say "the setup screen source is missing, the plain installer is used instead"
  fi
fi

INSTALL_ARGS=("${ARGS[@]}")
if [ "$CREDS" = "1" ]; then
  if [ -z "$ENV_PATH" ]; then
    case " ${ARGS[*]} " in *" --dev "*) ;; *) ENV_PATH="$(existing_env_path)" ;; esac
  fi
  INSTALL_ARGS+=("--yes")
  say "credentials: from the environment $(mask_token "$TOKEN") api_id:${API_ID:-missing} admin:${ADMIN_ID:-missing}"
  if [ -n "$TOKEN" ]; then export OBHOD_INSTALL_TOKEN="$TOKEN"; fi
  if [ -n "$API_ID" ]; then export OBHOD_INSTALL_API_ID="$API_ID"; fi
  if [ -n "$API_HASH" ]; then export OBHOD_INSTALL_API_HASH="$API_HASH"; fi
  if [ -n "$ADMIN_ID" ]; then export OBHOD_INSTALL_ADMIN_ID="$ADMIN_ID"; fi
  unset BOT_TOKEN API_ID API_HASH ADMIN_ID OBHOD_TOKEN OBHOD_API_ID OBHOD_API_HASH OBHOD_ADMIN_ID
elif [ "$NEEDS_CREDS" = "1" ]; then
  _ep2="$(existing_env_path)"
  if [ -f "$_ep2" ]; then
    say "existing config at $_ep2 - press enter to keep current values ($(mask_token "$(env_get BOT_TOKEN "$_ep2")") / $(mask_hash "$(env_get API_HASH "$_ep2")"))"
    say "current services will be kept"
  fi
  say "credentials: existing values or terminal input (masked as ****)"
else
  unset BOT_TOKEN API_ID API_HASH ADMIN_ID OBHOD_TOKEN OBHOD_API_ID OBHOD_API_HASH OBHOD_ADMIN_ID
  say "credentials: unchanged"
fi
if [ -n "$ENV_PATH" ]; then INSTALL_ARGS+=("--env-file=$ENV_PATH"); fi

say "starting the installer"
if [ -t 0 ]; then
  bash "$DEST/Storage/obhod_install.sh" "${INSTALL_ARGS[@]}"
elif tty_available; then
  bash "$DEST/Storage/obhod_install.sh" "${INSTALL_ARGS[@]}" < /dev/tty
else
  bash "$DEST/Storage/obhod_install.sh" "${INSTALL_ARGS[@]}" < /dev/null
fi

echo_on
unset OBHOD_INSTALL_TOKEN OBHOD_INSTALL_API_ID OBHOD_INSTALL_API_HASH OBHOD_INSTALL_ADMIN_ID
say "done, check the service with systemctl status obhod (or run: obhod)"
say "to update later run this script again with the same keys"
say "sources on the server: $DEST"
