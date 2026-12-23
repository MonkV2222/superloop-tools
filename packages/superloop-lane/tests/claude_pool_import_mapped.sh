#!/bin/sh
# Run inside `podman unshare` with a mapped nonzero SUPERLOOP_TEST_POOL_UID.
# TMPDIR must be on the filesystem of the synthetic owner and private homes.
set -eu
bin="${SUPERLOOP_TEST_BINARY:?bind the built superloop-lane binary}"
work="${TMPDIR:?use a private test directory}"
mapped_uid="${SUPERLOOP_TEST_POOL_UID:?bind the mapped loop uid}"
for stage in journal chown rename place init digest; do
  root="$work/claude-pool-import-$$-$stage"
  owner="$root/owner"
  host="$owner/.config/loops/alpha/claude"
  private="$owner/.var/loops/alpha/private"
  source="$private/lanes/claude"
  mkdir -p "$host" "$source/.pool-staging" "$source/.pool-retired"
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
  if SUPERLOOP_POOL_IMPORT_STOP_AFTER="$stage" "$bin" _pool-import-private "$owner" alpha "$owner/inventory.json" --expect-digest "$digest" > "$root/stopped.out" 2>&1; then
    printf 'unexpected success at %s\n' "$stage"
    exit 1
  fi
  grep -q 'claude-pool-import-test-stop' "$root/stopped.out"
  fi
  "$bin" _pool-import-private "$owner" alpha "$owner/inventory.json" --expect-digest "$digest" > "$root/resumed.out"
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
