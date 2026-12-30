# shellcheck shell=bash
# Sourced by the Vault scripts. Prints the host directory Docker Compose mounts
# as ${VAULT_PATH:-./vault}: VAULT_PATH from the shell if set, else the last
# VAULT_PATH= line of deployment/.env, else ./vault. The line is read, never
# sourced, the way Compose reads it: optional `export `, a quoted value ends at
# its closing quote, an unquoted one at ` #`, blanks and CR trimmed. A leading
# ~ and $HOME / ${HOME} are expanded as Compose does; any other variable is
# refused. A relative path is taken from deployment/.
vault_dir() {
  local deploy_dir="$1" v="${VAULT_PATH:-}" line
  if [ -z "$v" ] && [ -f "$deploy_dir/.env" ]; then
    line="$(grep -E '^[[:space:]]*(export[[:space:]]+)?VAULT_PATH[[:space:]]*=' "$deploy_dir/.env" \
      | tail -n 1 | tr -d '\r')" || true
    v="${line#*=}"
    v="${v#"${v%%[![:space:]]*}"}"
    case "$v" in
      \"*) v="${v#\"}"; v="${v%%\"*}" ;;
      \'*) v="${v#\'}"; v="${v%%\'*}" ;;
      *)   v="${v%%[[:space:]]#*}"; v="${v%"${v##*[![:space:]]}"}" ;;
    esac
  fi
  v="${v:-./vault}"
  # shellcheck disable=SC2088  # a literal tilde in the value is what we match
  case "$v" in
    "~"|"~/"*) v="$HOME${v#\~}" ;;
  esac
  v="${v//\$\{HOME\}/$HOME}"; v="${v//\$HOME/$HOME}"
  case "$v" in
    *'$'*) echo "ERROR: VAULT_PATH=$v uses a variable; set a plain path in .env." >&2; return 1 ;;
  esac
  case "$v" in
    /*) printf '%s\n' "$v" ;;
    *)  printf '%s\n' "$deploy_dir/${v#./}" ;;
  esac
}
