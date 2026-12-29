#!/bin/sh
# Run inside `podman unshare` with a mapped nonzero SUPERLOOP_TEST_POOL_UID.
set -eu
bin="${SUPERLOOP_TEST_BINARY:?bind the built superloop-lane binary}"
case "$0" in
  */*) . "${0%/*}/claude_pool_fixture.sh" ;;
  *) . ./claude_pool_fixture.sh ;;
esac
pool_fixture rollback
mapped_uid="${SUPERLOOP_TEST_POOL_UID:?bind the mapped loop uid}"
entered_request() {
  exec 3< "$bin"
  /usr/bin/unshare -m --propagation private /bin/sh -c '/usr/bin/mount --bind "$1" /tmp || exit; uid="$2"; request="$3"; shift 3; HOME=/tmp exec /usr/bin/setpriv --reuid="$uid" --regid="$uid" --clear-groups /proc/self/fd/3 _claude-provider "$request" alpha "$@"' entered-test "$private" "$mapped_uid" "$@"
}
for stage in rollback-preflight rollback-journal rollback-gate rollback-reopen rollback-directory rollback-stage rollback-chown rollback-rename rollback-readings rollback-marker private-active retired-resting; do
  root="$work/claude-pool-rollback-$$-$stage"
  owner="$root/owner"
  host="$owner/.config/loops/alpha/claude"
  private="$owner/.var/loops/alpha/private"
  source="$private/lanes/claude"
  old="$owner/.claude-alpha"
  mkdir -p "$host" "$source/.pool-staging" "$source/.pool-retired"
  mkdir -p "$owner/runs"
  printf 'namespace = "org.superloop-tools.loophome.registry"\nversion = [1, 0, 0]\nloops = [{ name = "alpha", uid = 41001, launch = "src", runs_root = "%s" }]\n' "$owner/runs" > "$owner/registry.toml"
  chmod 700 "$owner/.config" "$owner/.config/loops" "$owner/.config/loops/alpha"
  chmod 700 "$owner" "$host" "$private" "$private/lanes" "$source" "$source/.pool-staging" "$source/.pool-retired"
  printf 'synthetic-alpha\n' > "$host/.credentials.json"
  printf 'synthetic-beta\n' > "$host/.credentials.json.pool-b"
  chmod 600 "$host/.credentials.json" "$host/.credentials.json.pool-b"
  printf '{"status":"rejected","observed_at":1,"resets_at":9999999999,"run_dir":"synthetic-old-a"}\n' > "$host/lane-pool.json"
  printf '{"status":"allowed","observed_at":1,"run_dir":"synthetic-old-b"}\n' > "$host/lane-pool.json.pool-old-b"
  chmod 600 "$host/lane-pool.json" "$host/lane-pool.json.pool-old-b"
  original_a=$(stat -c '%d:%i' "$host/.credentials.json")
  original_b=$(stat -c '%d:%i' "$host/.credentials.json.pool-b")
  : > "$source/.refresh.lock"
  : > "$source/.pool-intent.lock"
  chmod 600 "$source/.refresh.lock" "$source/.pool-intent.lock"
  chown -R "$mapped_uid:$mapped_uid" "$private"
  pool_stop_after_chown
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
  if HOME="$owner" LANE_RUNS_ROOT="$owner/runs" ENTER_LOOP_REGISTRY="$owner/registry.toml" "$bin" driver start --backend claude > "$root/import-host-refusal.out" 2>&1; then exit 1; fi
  grep -q 'claude-pool-import-private' "$root/import-host-refusal.out"
  jq -e --arg digest "$import_digest" '.schema == 2 and .import_digest == $digest and .legacy.status == "rejected" and .members.a.member == "a" and .members.b.member == "b"' "$host/lane-pool.json" >/dev/null
  jq '.members.a.observed_at = 2 | .members.a.status = "allowed" | .members.b.observed_at = 2 | .members.b.status = "rejected"' "$host/lane-pool.json" > "$root/new-readings.json"
  mv "$root/new-readings.json" "$host/lane-pool.json"
  chmod 600 "$host/lane-pool.json"
  printf '{"schema":1,"loop_name":"beta","import_digest":"%s"}' "$import_digest" > "$owner/.config/loops/.claude-first-move.json"
  if "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --dry-run > "$root/other-loop.out" 2>&1; then
    printf 'second-loop claim was accepted\n'
    exit 1
  fi
  grep -q 'claude-pool-rollback-first-loop-claim' "$root/other-loop.out"
  printf '{"schema":1,"loop_name":"alpha","import_digest":"%s"}' "$import_digest" > "$owner/.config/loops/.claude-first-move.json"
  if [ "$stage" = private-active ]; then
    printf '{"schema":1,"loop_name":"alpha","import_digest":"%064d"}' 0 > "$owner/.config/loops/.claude-first-move.json"
  fi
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
  if [ "$stage" = retired-resting ]; then
    entered_request pool-retire b >/dev/null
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
  "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --dry-run > "$root/preview.out"
  jq -e --arg host "$host" '.members | length == 2 and .[0].member == "a" and .[0].destination == ($host + "/.credentials.json") and .[1].member == "b"' "$root/preview.out" >/dev/null
  if [ "$stage" = private-active ]; then
    jq -e '.privately_enrolled == ["c"]' "$root/preview.out" >/dev/null
  fi
  if [ "$stage" = retired-resting ]; then
    jq -e '.members[1].private_placement == "retired" and (.members[1].destination | test("/\\.credentials\\.json\\.retired-[0-9]{8}T[0-9]{6}\\.[0-9]{9}Z$"))' "$root/preview.out" >/dev/null
  fi
  rollback_digest=$(jq -r .digest "$root/preview.out")
  if "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --expect-digest 0000000000000000000000000000000000000000000000000000000000000000 > "$root/digest-refusal.out" 2>&1; then
    printf 'stale rollback digest was accepted\n'
    exit 1
  fi
  grep -q 'claude-pool-rollback-digest' "$root/digest-refusal.out"
  if [ "$stage" != private-active ] && [ "$stage" != retired-resting ]; then
    if [ "$stage" = rollback-preflight ]; then
      if SUPERLOOP_POOL_IMPORT_STOP_AFTER=rollback-preflight "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --expect-digest "$rollback_digest" > "$root/preflight-stopped.out" 2>&1; then exit 1; fi
      grep -q 'claude-pool-import-test-stop' "$root/preflight-stopped.out"
      test ! -e "$source/.pool-returning.json"
      test ! -e "$host/.pool-rollback.json"
      test -f "$private/lanes/.claude-private-active"
    else
    stop_stage="$stage"
    if [ "$stage" = rollback-reopen ]; then stop_stage=rollback-gate; fi
    if SUPERLOOP_POOL_IMPORT_STOP_AFTER="$stop_stage" "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --expect-digest "$rollback_digest" > "$root/stopped.out" 2>&1; then
      printf 'unexpected rollback completion at %s\n' "$stage"
      exit 1
    fi
    grep -q 'claude-pool-import-test-stop' "$root/stopped.out"
    if [ "$stage" = rollback-reopen ]; then
      printf 'synthetic-beta-renewed\n' > "$source/.credentials.json.pool-b"
      "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --reopen "$rollback_digest" > "$root/reopened.out"
      jq -e '.outcome == "reopened"' "$root/reopened.out" >/dev/null
      test -f "$private/lanes/.claude-private-active"
      test ! -e "$source/.pool-returning.json"
      rollback_digest=$($bin _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --dry-run | jq -r .digest)
    fi
    if [ "$stage" = rollback-rename ]; then
      test -f "$source/.pool-returning.json"
      if entered_request pool-switch a 1 > "$root/switch-refusal.out" 2>&1; then exit 1; fi
      grep -q 'pool-return-pending' "$root/switch-refusal.out"
      if entered_request inspect > "$root/private-refusal.out" 2>&1; then exit 1; fi
      grep -q 'pool-return-pending' "$root/private-refusal.out"
      if entered_request publish R ordinary 10 > "$root/publication-refusal.out" 2>&1; then exit 1; fi
      grep -q 'pool-return-pending' "$root/publication-refusal.out"
      if HOME="$owner" LANE_RUNS_ROOT="$owner/runs" ENTER_LOOP_REGISTRY="$owner/registry.toml" "$bin" driver start --backend claude > "$root/host-refusal.out" 2>&1; then exit 1; fi
      grep -q 'claude-pool-return-pending' "$root/host-refusal.out"
    fi
    fi
  fi
  "$bin" _pool-rollback-private "$owner" alpha "$owner/rollback-bound.json" --expect-digest "$rollback_digest" > "$root/restored.out"
  jq -e '.outcome == "restored"' "$root/restored.out" >/dev/null
  test "$(stat -c '%d:%i' "$host/.credentials.json")" = "$original_a"
  if [ "$stage" = retired-resting ]; then
    retired=$(jq -r '.members[1].destination' "$root/preview.out")
    test "$(stat -c '%d:%i' "$retired")" = "$original_b"
    test ! -e "$host/.credentials.json.pool-b"
  else
    test "$(stat -c '%d:%i' "$host/.credentials.json.pool-b")" = "$original_b"
  fi
  test "$(stat -c '%u:%a:%h' "$host/.credentials.json")" = '0:600:1'
  if [ "$stage" != retired-resting ]; then
    test "$(stat -c '%u:%a:%h' "$host/.credentials.json.pool-b")" = '0:600:1'
  fi
  test ! -e "$source/.credentials.json.pool-a"
  test ! -e "$source/.credentials.json.pool-b"
  test ! -e "$private/lanes/.claude-private-active"
  test ! -e "$source/.pool-returning.json"
  test "$(cat "$host/.signin-pool-active")" = a
  jq -e '.status == "allowed" and .observed_at == 2' "$host/lane-pool.json" >/dev/null
  if [ "$stage" = retired-resting ]; then
    test ! -e "$host/lane-pool.json.pool-b"
  else
    jq -e '.status == "rejected" and .observed_at == 2' "$host/lane-pool.json.pool-b" >/dev/null
  fi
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
