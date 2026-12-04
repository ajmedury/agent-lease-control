# Sourced by both demo runners.
check_docker() {
  local context=$1 error
  printf 'Docker context: %s\n' "$context"
  if ! error=$(docker context inspect "$context" 2>&1 >/dev/null); then
    printf 'Cannot inspect Docker context %s. Run docker context ls and set DOCKER_CONTEXT to an available context.\n%s\n' "$context" "$error" >&2
    return 1
  fi
  if ! error=$(docker --context "$context" info 2>&1 >/dev/null); then
    case "$error" in
      *"permission denied"*|*"operation not permitted"*)
        echo 'Docker socket access denied. Use a terminal with access to OrbStack and check docker context ls.' >&2 ;;
      *"Cannot connect"*|*"connection refused"*|*"no such file"*)
        echo 'Docker daemon unreachable. Start the engine for the selected context and retry.' >&2 ;;
      *) echo 'Docker daemon check failed. Check docker context ls and docker info for the selected context.' >&2 ;;
    esac
    printf '%s\n' "$error" >&2
    return 1
  fi
}
