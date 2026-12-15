# Sourced by the Vault scripts. Prints the host directory Docker Compose mounts
# as ${VAULT_PATH:-./vault}: VAULT_PATH from the shell if set, else the last
# VAULT_PATH= line of deployment/.env (read, never sourced; quotes stripped),
# else ./vault. A relative path is taken from deployment/, as Compose does.
vault_dir() {
  local deploy_dir="$1" v="${VAULT_PATH:-}"
  if [ -z "$v" ] && [ -f "$deploy_dir/.env" ]; then
    v="$(grep -E '^[[:space:]]*VAULT_PATH=' "$deploy_dir/.env" | tail -n 1 | cut -d= -f2- | tr -d '\r')" || true
    v="${v%\"}"; v="${v#\"}"; v="${v%\'}"; v="${v#\'}"
  fi
  v="${v:-./vault}"
  case "$v" in
    /*) printf '%s\n' "$v" ;;
    *)  printf '%s\n' "$deploy_dir/${v#./}" ;;
  esac
}
