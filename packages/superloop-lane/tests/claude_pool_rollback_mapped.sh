#!/bin/sh
# Run inside `podman unshare` with a mapped nonzero SUPERLOOP_TEST_POOL_UID.
set -eu
bin="${SUPERLOOP_TEST_BINARY:?bind the built superloop-lane binary}"
work="${TMPDIR:?use a private test directory}"
mapped_uid="${SUPERLOOP_TEST_POOL_UID:?bind the mapped loop uid}"
entered_request() {
  exec 3< "$bin"
  /usr/bin/unshare -m --propagation private /bin/sh -c '/usr/bin/mount --bind "$1" /tmp || exit; uid="$2"; request="$3"; shift 3; HOME=/tmp exec /usr/bin/setpriv --reuid="$uid" --regid="$uid" --clear-groups /proc/self/fd/3 _claude-provider "$request" alpha "$@"' entered-test "$private" "$mapped_uid" "$@"
}
for stage in rollback-journal rollback-gate rollback-directory rollback-stage rollback-chown rollback-rename rollback-marker private-active; do
  root="$work/claude-pool-rollback-$$-$stage"
  owner="$root/owner"
  host="$owner/.config/loops/alpha/claude"
  private="$owner/.var/loops/alpha/private"
  source="$private/lanes/claude"
  old="$owner/.claude-alpha"
  mkdir -p "$host" "$source/.pool-staging" "$source/.pool-retired"
  chmod 700 "$owner/.config" "$owner/.config/loops" "$owner/.config/loops/alpha"
  chmod 700 "$owner" "$host" "$private" "$private/lanes" "$source" "$source/.pool-staging" "$source/.pool-retired"
  printf 'synthetic-alpha\n' > "$host/.credentials.json"
  printf 'synthetic-beta\n' > "$host/.credentials.json.pool-b"
  chmod 600 "$host/.credentials.json" "$host/.credentials.json.pool-b"
  original_a=$(stat -c '%d:%i' "$host/.credentials.json")
  original_b=$(stat -c '%d:%i' "$host/.credentials.json.pool-b")
  : > "$source/.refresh.lock"
  : > "$source/.pool-intent.lock"
  chmod 600 "$source/.refresh.lock" "$source/.pool-intent.lock"
  chown -R "$mapped_uid:$mapped_uid" "$private"
  printf '{"schema":1,"active":"a","members":[{"member":"a","source_name":".credentials.json","former_host_path":"%s","prior_reading_member":"old-a"},{"member":"b","source_name":".credentials.json.pool-b","former_host_path":"%s","prior_reading_member":"old-b"}]}' "$old/.credentials.json" "$old/.credentials.json.pool-b" > "$owner/inventory.json"
  chmod 600 "$owner/inventory.json"
  import_digest=$($bin _pool-import-private "$owner" alpha "$owner/inventory.json" --dry-run | jq -r .digest)
  count=0
  while test "$count" -lt 8; do
    count=$((count + 1))
    result=$($bin _pool-import-private "$owner" alpha "$owner/inventory.json" --expect-digest "$import_digest")
    next=$(printf '%s' "$result" | jq -r '.next // empty')
    if test -z "$next"; then printf '%s\n' "$result" > "$root/imported.out"; break; fi
    member=$(printf '%s' "$result" | jq -r .member)
    case "$next" in
      place) request=pool-place ;;
      init) request=pool-init ;;
      *) printf 'unknown import act\n'; exit 1 ;;
    esac
    entered_request "$request" "$member" >/dev/null
  done
  test -f "$root/imported.out"
  printf '{"schema":1,"loop_name":"beta","import_digest":"%s"}' "$import_digest" > "$owner/.config/loops/.claude-first-move.json"
  if "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --dry-run > "$root/other-loop.out" 2>&1; then
    printf 'second-loop claim was accepted\n'
    exit 1
  fi
  grep -q 'claude-pool-rollback-first-loop-claim' "$root/other-loop.out"
  printf '{"schema":1,"loop_name":"alpha","import_digest":"%s"}' "$import_digest" > "$owner/.config/loops/.claude-first-move.json"
  if [ "$stage" = private-active ]; then
    mv "$source/.credentials.json" "$source/.credentials.json.pool-a"
    printf 'synthetic-private-c\n' > "$source/.credentials.json"
    chown "$mapped_uid:$mapped_uid" "$source/.credentials.json"
    chmod 600 "$source/.credentials.json"
    printf 'c\n' > "$source/.signin-pool-active"
    printf '{"schema":1,"generation":1,"active":"c"}' > "$source/.pool-selection.json"
    chown "$mapped_uid:$mapped_uid" "$source/.signin-pool-active" "$source/.pool-selection.json"
    chmod 600 "$source/.signin-pool-active" "$source/.pool-selection.json"
  fi
  printf '{"schema":1,"first_loop":false,"private_rollback_installed":false,"loop_name":"alpha","import_digest":"%s","restore_active":"a","reason":"synthetic refusal"}' "$import_digest" > "$owner/rollback-bound.json"
  chmod 600 "$owner/rollback-bound.json"
  if "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --dry-run > "$root/bound-refusal.out" 2>&1; then
    printf 'first-loop bound was not enforced\n'
    exit 1
  fi
  grep -q 'claude-pool-rollback-first-loop-bound' "$root/bound-refusal.out"
  printf '{"schema":1,"first_loop":true,"private_rollback_installed":true,"loop_name":"alpha","import_digest":"%s","restore_active":"a","reason":"synthetic installed rollback"}' "$import_digest" > "$owner/rollback-bound.json"
  if "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --dry-run > "$root/installed-refusal.out" 2>&1; then
    printf 'installed private rollback bound was accepted\n'
    exit 1
  fi
  grep -q 'claude-pool-rollback-first-loop-bound' "$root/installed-refusal.out"
  printf '{"schema":1,"first_loop":true,"private_rollback_installed":false,"loop_name":"alpha","import_digest":"%s","restore_active":"a","reason":"synthetic first-loop trial"}' "$import_digest" > "$owner/rollback-bound.json"
  chmod 600 "$owner/rollback-bound.json"
  rollback_digest=$($bin _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --dry-run | jq -r .digest)
  if "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --expect-digest 0000000000000000000000000000000000000000000000000000000000000000 > "$root/digest-refusal.out" 2>&1; then
    printf 'stale rollback digest was accepted\n'
    exit 1
  fi
  grep -q 'claude-pool-rollback-digest' "$root/digest-refusal.out"
  if [ "$stage" != private-active ]; then
    if SUPERLOOP_POOL_IMPORT_STOP_AFTER="$stage" "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --expect-digest "$rollback_digest" > "$root/stopped.out" 2>&1; then
      printf 'unexpected rollback completion at %s\n' "$stage"
      exit 1
    fi
    grep -q 'claude-pool-import-test-stop' "$root/stopped.out"
    if [ "$stage" = rollback-rename ]; then
      test -f "$source/.pool-returning.json"
      if entered_request pool-switch a 1 > "$root/switch-refusal.out" 2>&1; then exit 1; fi
      grep -q 'pool-return-pending' "$root/switch-refusal.out"
      if entered_request inspect > "$root/private-refusal.out" 2>&1; then exit 1; fi
      grep -q 'pool-return-pending' "$root/private-refusal.out"
    fi
  fi
  "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --expect-digest "$rollback_digest" > "$root/restored.out"
  jq -e '.outcome == "restored"' "$root/restored.out" >/dev/null
  test "$(stat -c '%d:%i' "$host/.credentials.json")" = "$original_a"
  test "$(stat -c '%d:%i' "$host/.credentials.json.pool-b")" = "$original_b"
  test "$(stat -c '%u:%a:%h' "$host/.credentials.json")" = '0:600:1'
  test "$(stat -c '%u:%a:%h' "$host/.credentials.json.pool-b")" = '0:600:1'
  test ! -e "$source/.credentials.json.pool-a"
  test ! -e "$source/.credentials.json.pool-b"
  test ! -e "$private/lanes/.claude-private-active"
  test ! -e "$source/.pool-returning.json"
  test "$(cat "$host/.signin-pool-active")" = a
  if [ "$stage" = private-active ]; then
    test "$(cat "$source/.credentials.json")" = synthetic-private-c
    test "$(stat -c '%u:%a:%h' "$source/.credentials.json")" = "$mapped_uid:600:1"
  else
    test ! -e "$source/.credentials.json"
  fi
  test "$(jq -r .phase "$host/.pool-rollback.json")" = complete
  printf 'ROLLBACK-RESTART stage=%s result=pass\n' "$stage"
done
printf 'RUN-REPORT exit=0\n'
