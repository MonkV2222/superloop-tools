#!/bin/sh
# Sourced by the two mapped pool tests under podman unshare.
pool_clear_contents() {
  if test -L "$1" || ! test . -ef "$1"; then
    printf 'Refusing replaced fixture %s\n' "$1" >&2
    return 1
  fi
  # GNU rm checks device boundaries. Also refuse same-device bind mounts
  # before removing anything. The test makes no mounts during cleanup.
  # Preserve trailing newlines in the physical name across command substitution.
  here=$(pwd -P && printf .) || here=
  here=${here%??}
  if test -z "$here" || test "$here" = / || ! test . -ef "$here"; then
    printf "Cannot establish the fixture's place; nothing removed\\n" >&2
    return 1
  fi
  # Supply the leading zero required by %b so a following octal digit
  # stays separate from mountinfo's three-digit escape.
  mounts=$(sed 's/\\/\\0/g' /proc/self/mountinfo) || return 1
  while read -r id parent_id device source target rest; do
    case "$(printf '%b/' "$target")" in
      "$here"/*) printf 'Refusing mount at %b\n' "$target" >&2; return 1 ;;
      /?*) ;;
      *) printf 'Cannot read the mount list\n' >&2; return 1 ;;
    esac
  done <<EOF || return 1
$mounts
EOF
  rm -rf --one-file-system --preserve-root=all -- ./* ./.[!.]* ./..?*
}

pool_fixture() {
  # Announcements reach the caller even while a command's output is redirected.
  exec 9>&2
  parent="${TMPDIR:-}"
  case "$parent" in
    /*) ;;
    *) printf 'TMPDIR must be an absolute path\n' >&2; exit 2 ;;
  esac
  # The working directory pins the original even if its name moves.
  work=$(mktemp -d -- "$parent/claude-pool-$1.XXXXXXXX")
  cd -P -- "$work"
  cleanup() {
    result=$?
    trap - EXIT
    trap '' HUP INT TERM PIPE
    if test -L "$work" || ! test . -ef "$work"; then
      printf 'Refusing replaced fixture %s\n' "$work" >&9
      exit 1
    fi
    if test "$result" -ne 0 && test "${SUPERLOOP_KEEP_FAILED_POOL:-}" = 1; then
      printf 'Retained failed fixture %s; remove it with podman unshare rm -rf -- PATH\n' "$work" >&9
    else
      # Delete relative to the pinned directory even if its name moves.
      pool_clear_contents "$work" 2>&9 || exit 1
      test ! -L "$work" && test . -ef "$work" || exit 1
      rmdir -- "$work" || exit 1
    fi
    exit "$result"
  }
  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 141' PIPE
}

# Exercise the exit paths only after private storage belongs to a mapped user.
pool_stop_after_chown() {
  case "${SUPERLOOP_POOL_TEST_STOP:-}" in
    fail) exit 42 ;;
    term) kill -TERM "$$" ;;
    kill) kill -KILL "$$" ;;
  esac
}

# The launcher passes the directory it pinned before starting the test on
# standard input. Refuse a different working directory after namespace entry.
if test "${0##*/}" = claude_pool_fixture.sh; then
  set -eu
  case "${1:-}" in /*) ;; *) printf 'Expected an absolute launcher root\n' >&2; exit 2 ;; esac
  case "${1##*/}" in
    claude-pool-launch-?*) ;;
    *) printf 'Expected an absolute claude-pool-launch- directory\n' >&2; exit 2 ;;
  esac
  test . -ef /proc/self/fd/0 || { printf 'Launcher directory changed\n' >&2; exit 1; }
  pool_clear_contents "$1"
fi
