#!/bin/sh
# Run inside `podman unshare` with a mapped nonzero SUPERLOOP_TEST_POOL_UID.
# TMPDIR must be on the filesystem of the synthetic owner and private homes.
set -eu
bin="${SUPERLOOP_TEST_BINARY:?bind the built superloop-lane binary}"
case "$0" in
  */*) . "${0%/*}/claude_pool_fixture.sh" ;;
  *) . ./claude_pool_fixture.sh ;;
esac
pool_fixture import
mapped_uid="${SUPERLOOP_TEST_POOL_UID:?bind the mapped loop uid}"
entered_request() {
  exec 3< "$bin"
  /usr/bin/unshare -m --propagation private /bin/sh -c '/usr/bin/mount --bind "$1" /tmp && HOME=/tmp exec /usr/bin/setpriv --reuid="$2" --regid="$2" --clear-groups /proc/self/fd/3 _claude-provider "$3" alpha "$4"' entered-test "$private" "$mapped_uid" "$1" "$2"
}
apply_import() {
  phase="$1"
  count=0
  while test "$count" -lt 8; do
    count=$((count + 1))
    result=$($bin _pool-import-private "$owner" alpha "$owner/inventory.json" --expect-digest "$digest") || return 1
    next=$(printf '%s' "$result" | jq -r '.next // empty')
    if test -z "$next"; then printf '%s\n' "$result"; return 0; fi
    member=$(printf '%s' "$result" | jq -r .member)
    case "$next" in
      place) request=pool-place ;;
      init) request=pool-init ;;
      *) printf 'unknown import act\n'; return 1 ;;
    esac
    if test "$phase" = place-pending && test "$next" = place; then
      if SUPERLOOP_POOL_PLACE_STOP_AFTER_RENAME=1 entered_request "$request" "$member" >/dev/null 2>&1; then
        printf 'placement interruption was not reached\n'
        return 1
      fi
      printf 'claude-pool-import-test-stop: place-pending\n'
      return 1
    fi
    entered_request "$request" "$member" >/dev/null || return 1
    if test "$phase" = "$next"; then
      printf 'claude-pool-import-test-stop: %s\n' "$next"
      return 1
    fi
  done
  printf 'import did not settle\n'
  return 1
}
for stage in journal chown rename place-pending place init digest; do
  root="$work/claude-pool-import-$$-$stage"
  owner="$root/owner"
  host="$owner/.config/loops/alpha/claude"
  private="$owner/.var/loops/alpha/private"
  source="$private/lanes/claude"
  mkdir -p "$host" "$source/.pool-staging" "$source/.pool-retired"
  chmod 700 "$owner/.config" "$owner/.config/loops" "$owner/.config/loops/alpha"
  chmod 711 "$owner" "$owner/.var" "$owner/.var/loops" "$owner/.var/loops/alpha"
  chmod 700 "$host" "$private" "$private/lanes" "$source" "$source/.pool-staging" "$source/.pool-retired"
  printf 'synthetic-alpha\n' > "$host/.credentials.json"
  printf 'synthetic-beta\n' > "$host/.credentials.json.pool-b"
  chmod 600 "$host/.credentials.json" "$host/.credentials.json.pool-b"
  original_a=$(stat -c '%d:%i' "$host/.credentials.json")
  original_b=$(stat -c '%d:%i' "$host/.credentials.json.pool-b")
  : > "$source/.refresh.lock"
  : > "$source/.pool-intent.lock"
  chmod 600 "$source/.refresh.lock" "$source/.pool-intent.lock"
  chown -R "$mapped_uid:$mapped_uid" "$private"
  pool_stop_after_chown
  printf '{"schema":1,"active":"a","members":[{"member":"a","source_name":".credentials.json","former_host_path":"%s","prior_reading_member":"old-a"},{"member":"b","source_name":".credentials.json.pool-b","former_host_path":"%s","prior_reading_member":"old-b"}]}' "$host/.credentials.json" "$host/.credentials.json.pool-b" > "$owner/inventory.json"
  chmod 600 "$owner/inventory.json"
  digest=$($bin _pool-import-private "$owner" alpha "$owner/inventory.json" --dry-run | jq -r .digest)
  if [ "$stage" = digest ]; then
    if "$bin" _pool-import-private "$owner" alpha "$owner/inventory.json" --expect-digest 0000000000000000000000000000000000000000000000000000000000000000 > "$root/stopped.out" 2>&1; then
      printf 'unexpected digest acceptance\n'
      exit 1
    fi
    grep -q 'claude-pool-import-digest' "$root/stopped.out"
  else
  if SUPERLOOP_POOL_IMPORT_STOP_AFTER="$stage" apply_import "$stage" > "$root/stopped.out" 2>&1; then
    printf 'unexpected success at %s\n' "$stage"
    exit 1
  fi
  grep -q 'claude-pool-import-test-stop' "$root/stopped.out"
  fi
  apply_import resumed > "$root/resumed.out"
  jq -e '.outcome == "imported"' "$root/resumed.out" >/dev/null
  test ! -e "$host/.credentials.json"
  test ! -e "$host/.credentials.json.pool-b"
  test "$(stat -c '%d:%i' "$source/.credentials.json")" = "$original_a"
  test "$(stat -c '%d:%i' "$source/.credentials.json.pool-b")" = "$original_b"
  test "$(stat -c '%u:%a:%h' "$source/.credentials.json")" = "$mapped_uid:600:1"
  test "$(stat -c '%u:%a:%h' "$source/.credentials.json.pool-b")" = "$mapped_uid:600:1"
  test "$(jq -r .phase "$host/.pool-import.json")" = complete
  if grep -q 'synthetic-alpha\|synthetic-beta' "$root/stopped.out" "$root/resumed.out"; then
    printf 'credential content escaped output\n'
    exit 1
  fi
  printf 'IMPORT-RESTART stage=%s result=pass\n' "$stage"
done
root="$work/claude-pool-import-$$-raced"
owner="$root/owner"
host="$owner/.config/loops/alpha/claude"
private="$owner/.var/loops/alpha/private"
source="$private/lanes/claude"
mkdir -p "$host" "$source/.pool-staging" "$source/.pool-retired"
chmod 700 "$owner/.config" "$owner/.config/loops" "$owner/.config/loops/alpha"
chmod 711 "$owner" "$owner/.var" "$owner/.var/loops" "$owner/.var/loops/alpha"
chmod 700 "$host" "$private" "$private/lanes" "$source" "$source/.pool-staging" "$source/.pool-retired"
printf 'original\n' > "$host/.credentials.json"
printf 'replacement\n' > "$host/other"
chmod 600 "$host/.credentials.json" "$host/other"
original=$(stat -c '%d:%i' "$host/.credentials.json")
replacement=$(stat -c '%d:%i' "$host/other")
: > "$source/.refresh.lock"
: > "$source/.pool-intent.lock"
chmod 600 "$source/.refresh.lock" "$source/.pool-intent.lock"
chown -R "$mapped_uid:$mapped_uid" "$private"
printf '{"schema":1,"active":"a","members":[{"member":"a","source_name":".credentials.json","former_host_path":"%s","prior_reading_member":null}]}' "$host/.credentials.json" > "$owner/inventory.json"
chmod 600 "$owner/inventory.json"
digest=$($bin _pool-import-private "$owner" alpha "$owner/inventory.json" --dry-run | jq -r .digest)
SUPERLOOP_POOL_IMPORT_TEST_PAUSE="$root/ready" "$bin" _pool-import-private "$owner" alpha "$owner/inventory.json" --expect-digest "$digest" > "$root/raced.out" 2>&1 &
pid=$!
attempt=0
while test ! -f "$root/ready"; do
  attempt=$((attempt + 1))
  if test "$attempt" -ge 500; then kill "$pid"; printf 'pause unavailable\n'; exit 1; fi
  sleep 0.01
done
mv -T "$host/.credentials.json" "$host/original"
mv -T "$host/other" "$host/.credentials.json"
: > "$root/ready.go"
if wait "$pid"; then printf 'raced name accepted\n'; exit 1; fi
grep -q 'claude-pool-import-raced' "$root/raced.out"
test "$(stat -c '%d:%i:%u' "$host/.credentials.json")" = "$replacement:0"
test "$(stat -c '%d:%i:%u' "$host/original")" = "$original:0"
test ! -e "$source/.pool-staging/a"
mv -T "$host/.credentials.json" "$host/other"
mv -T "$host/original" "$host/.credentials.json"
test "$(stat -c '%d:%i' "$host/.credentials.json")" = "$original"
test "$(stat -c '%d:%i' "$host/other")" = "$replacement"
printf 'IMPORT-RACE result=pass\n'
printf 'RUN-REPORT exit=0\n'
