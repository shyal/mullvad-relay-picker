#!/bin/sh
# Tests the program on macOS against the real Mullvad app, with the VPN on.
#
#   tests/macos.sh PART [LIMIT]
#     PART  = test:  the program tests the current relay around the tunnel
#             scan:  from a slow relay, `mullvad-relay-picker scan all` changes Mullvad to a faster relay
#             watch: from a slow relay, `mullvad-relay-picker watch --countries all` changes Mullvad to a faster relay
#             outage: a real outage: Wi-Fi off. The restore step must get the
#                    internet back
#             hang:  a real hang: the Mullvad daemon is stopped (SIGSTOP). There
#                    is no internet and the daemon answers no command. The
#                    restore step must restart the daemon. Needs the sudo rule
#             drill: the restore step gets 8 failed checks that are not real,
#                    so each of its actions runs, the Wi-Fi off and on included
#             hung:  the restore step gets 4 failed checks that are not real, and
#                    its mullvad commands do nothing, as with a daemon that hangs
#     LIMIT = seconds, default 90
#
# The test does not assume that Mullvad works:
# - Each command has its own time limit.
# - A watchdog process, separate from the test, stops the test after LIMIT
#   seconds, or earlier if the test process dies.
# - At the end, in each case, Mullvad goes back to its first state (connected
#   or not, its relay, and lockdown mode), and the program's file of the
#   location setting from before goes back to its first state. Then the
#   internet is checked, and the check repeats until it passes.
# - The restore step can set lockdown mode to off, to get the internet back.
#   It then writes tests/.macos.lockdown. If lockdown mode was on at the
#   start, or that file is there (from this run or an earlier one), lockdown
#   mode goes back to on once the internet works. If it cannot be set to on,
#   or there is no internet with it on, the test fails, with a notification.
# - Lockdown mode on and Mullvad disconnected at the start: there is no
#   internet by design. The test stops at once and changes nothing.
# - A run does not start while the watchdog of an earlier run still runs.
# The log is tests/macos.log.
set -u
cd "$(dirname "$0")/.."
# The path of this script, for the watchdog: "$0" can be relative to the
# directory from before the cd.
SELF=$PWD/tests/macos.sh
VPN=$PWD/target/release/mullvad-relay-picker
LOG=$PWD/tests/macos.log
DONE=$PWD/tests/.macos.done
SLOW=sg-sin-wg-101
# The file in which the program saves the location setting of Mullvad from
# before its change. The scan and watch parts write to it, so a copy from the
# start goes back at the end. No copy: there was no file.
ORIGIN=$HOME/.local/share/mullvad-relay-picker/mullvad-location
SAVED=$PWD/tests/.macos.origin
# The restore step writes this file when it sets lockdown mode to off. The
# test and the watchdog then set it back to on, even if the first state of
# lockdown mode is unknown.
LOCKDOWN_OFF=$PWD/tests/.macos.lockdown

say() { echo "$(date +%H:%M:%S) $*" | tee -a "$LOG"; }
# Run a command for $1 seconds at most.
limit() { perl -e 'alarm shift; exec @ARGV or die "cannot run $ARGV[0]\n"' "$@"; }
# True if a request to an IP address gets an answer.
reachable() { curl -s --max-time 5 https://1.1.1.1/cdn-cgi/trace 2> /dev/null | grep -q '^ip='; }
# True if a DNS lookup through the system resolver gets an answer.
dns_works() { limit 8 dig +short +time=3 +tries=2 example.com 2> /dev/null | grep -q '[0-9]'; }
# True if the internet works: a request to an IP address and a DNS lookup.
online() { reachable && dns_works; }
state() { limit 10 mullvad status 2> /dev/null | head -1 | awk '{print $1}'; }
connected_relay() { limit 10 mullvad status 2> /dev/null | grep -oE '[a-z]{2}-[a-z]{3}-wg-[0-9]+' | head -1; }
selected_relay() { limit 10 mullvad relay get 2> /dev/null | grep -oE '[a-z]{2}-[a-z]{3}-wg-[0-9]+' | head -1; }
lockdown() { limit 10 mullvad lockdown-mode get 2> /dev/null | awk '{print $NF}'; }
# The lockdown mode: on, off, or nothing if it is unknown. A slow daemon can
# give no answer in 10 s: ask one more time.
lockdown_state() {
  _ld=$(lockdown)
  [ -n "$_ld" ] || _ld=$(lockdown)
  case "$_ld" in on | off) echo "$_ld" ;; esac
}
# The relay that the traffic of this computer leaves through, or nothing.
# The address of the check server is found at the start, because the DNS of
# Mullvad can be dead while its tunnel works.
exit_relay() {
  curl -s --max-time 8 --resolve "am.i.mullvad.net:443:$CHECK_IP" https://am.i.mullvad.net/json 2> /dev/null |
    grep -oE '"mullvad_exit_ip_hostname":"[^"]*"' | cut -d'"' -f4
}
# Wait $1 seconds at most until traffic leaves through relay $2.
wait_exit() {
  end=$(($(date +%s) + $1))
  while [ "$(date +%s)" -lt "$end" ]; do
    [ "$(exit_relay)" = "$2" ] && return 0
    sleep 1
  done
  return 1
}

# A mullvad command that changes the state. False if the daemon does not do
# it: the command fails, or it gets no answer in 5 s. (The hung part makes
# the commands do nothing while the forced failed checks last.)
obey() {
  if [ "${FAKE_HUNG:-0}" = 1 ] && [ "${FAKE_OFFLINE:-0}" -gt 0 ]; then
    say "  (hung part: the daemon ignores: mullvad $*)"; return 1
  fi
  limit 5 mullvad "$@" > /dev/null 2>&1
  rc=$?
  # No answer in 5 s (the time limit stopped the command): the daemon hangs.
  # Restart it one time, then give the command again.
  if [ $rc -eq 142 ] && [ "${RESTARTED:-0}" = 0 ]; then
    RESTARTED=1
    say "restore: no answer from the daemon to: mullvad $*"
    restart_daemon && limit 5 mullvad "$@" > /dev/null 2>&1
    rc=$?
  fi
  return $rc
}
# `online`, but the drill and hung parts make the first checks fail.
online_check() {
  if [ "${FAKE_OFFLINE:-0}" -gt 0 ]; then FAKE_OFFLINE=$((FAKE_OFFLINE - 1)); return 1; fi
  online
}
# Restart the Mullvad daemon. This is a root operation: it needs the sudo rule
# from tests/allow-daemon-restart.sh. Without the rule, this script cannot
# restart the daemon, so it tells the person at the computer.
restart_daemon() {
  say "restore: the Mullvad daemon does not obey. Restart it"
  if sudo -n /bin/launchctl kickstart -k system/net.mullvad.daemon 2> /dev/null; then
    say "restore: daemon restarted (sudo rule)"; sleep 8; return 0
  fi
  sudo -n /usr/bin/pkill -CONT -x mullvad-daemon 2> /dev/null
  say "restore: CANNOT RESTART THE DAEMON: no sudo rule. Run: ~/bin/fix-vpn"
  osascript -e 'display notification "No internet, and the Mullvad daemon does not obey. Run: ~/bin/fix-vpn" with title "VPN test"' 2> /dev/null
  return 1
}

# Mullvad back to its first state ($1 connected yes/no, $2 relay, $3 lockdown
# mode on, off, or empty if unknown), then the internet must work. This does
# not give up: it repeats until a request and a DNS lookup get an answer.
# - Each failed check: disconnect Mullvad.
# - From check 2: lockdown mode off, if it is on (it blocks all traffic when
#   the VPN is off). After the internet works, `restore_lockdown` sets it back.
#   The result of `restore_lockdown` is the result of this function.
# - If the daemon ignores two commands: restart the daemon, and again later.
# - Each 8th check: Wi-Fi off and on.
restore() {
  say "restore: first state was connected=$1 relay=${2:-none} lockdown=${3:-unknown}"
  pkill -f "$VPN" 2> /dev/null
  if [ -e "$SAVED" ]; then cp -p "$SAVED" "$ORIGIN"; else rm -f "$ORIGIN"; fi
  [ "$1" = no ] && obey disconnect
  [ -n "$2" ] && obey relay set location "$2"
  [ "$1" = yes ] && obey connect
  sleep 3
  checks=0
  ignored=0
  again=0
  while :; do
    until online_check; do
      checks=$((checks + 1))
      say "restore: no internet (check $checks). Disconnect Mullvad"
      obey disconnect || ignored=$((ignored + 1))
      wifi=$(networksetup -listallhardwareports | awk '/Wi-Fi|AirPort/{getline; print $2; exit}')
      if [ -n "$wifi" ] && networksetup -getairportpower "$wifi" | grep -q 'Off$'; then
        say "restore: Wi-Fi ($wifi) is off. Set it to on"
        networksetup -setairportpower "$wifi" on; sleep 10
      fi
      if [ $checks -ge 2 ] && [ "$(lockdown)" = on ]; then
        say "restore: lockdown mode is on, it blocks all traffic. Set it to off"
        touch "$LOCKDOWN_OFF"
        obey lockdown-mode set off || ignored=$((ignored + 1))
      fi
      if [ $ignored -ge 2 ]; then
        if restart_daemon; then ignored=0; else ignored=-8; fi
      fi
      if [ $((checks % 8)) -eq 0 ]; then
        wifi=$(networksetup -listallhardwareports | awk '/Wi-Fi|AirPort/{getline; print $2; exit}')
        if [ -n "$wifi" ]; then
          say "restore: Wi-Fi ($wifi) off and on"
          networksetup -setairportpower "$wifi" off; sleep 3; networksetup -setairportpower "$wifi" on; sleep 12
        fi
      fi
      if [ $checks -lt 30 ]; then sleep 3; else sleep 20; fi
    done
    # The internet works. Now the first state: a daemon that restarted can
    # connect by itself, and a failed check disconnected a VPN that was on.
    now=$(state)
    again=$((again + 1))
    [ $again -gt 3 ] && break
    if [ "$1" = no ] && [ "$now" != Disconnected ]; then
      say "restore: Mullvad is $now, the first state was disconnected. Disconnect"
      obey disconnect; sleep 3; continue
    fi
    if [ "$1" = yes ] && [ "$now" != Connected ] && [ $again -eq 1 ]; then
      say "restore: the first state was connected. Connect Mullvad one time"
      obey connect; sleep 6
      if online; then continue; fi
      say "restore: no internet with Mullvad on. Disconnect"
      obey disconnect; sleep 3; continue
    fi
    break
  done
  [ "$1" = yes ] && [ "$now" != Connected ] && say "restore: Mullvad had no internet when connected, so it is not connected (Mullvad: $now)"
  restore_lockdown "${3:-}"
  result=$?
  now=$(state)
  if [ $result -eq 0 ]; then
    say "restore: the internet works after $checks failed checks. Mullvad: $now, relay setting: $(selected_relay), lockdown mode: $(lockdown)"
  else
    say "restore: NOT RESTORED (see above), after $checks failed checks. Mullvad: $now, relay setting: $(selected_relay), lockdown mode: $(lockdown)"
  fi
  return $result
}

# Lockdown mode back to on, if it was on at the start ($1), or if the restore
# step set it to off ($LOCKDOWN_OFF). Then the internet must still work: with
# lockdown mode on, a disconnected Mullvad blocks all traffic, so Mullvad gets
# one try to connect. False, with a notification, if lockdown mode stays off
# (the kill switch of the computer is off) or there is no internet. Lockdown
# mode stays on in that case: it is the setting of the user.
restore_lockdown() {
  if [ "$1" != on ] && [ ! -e "$LOCKDOWN_OFF" ]; then
    [ -z "$1" ] && say "restore: the first lockdown state is unknown, and the restore step did not set it to off. It stays: $(lockdown)"
    return 0
  fi
  if [ "$(lockdown_state)" = on ]; then rm -f "$LOCKDOWN_OFF"; return 0; fi
  if [ -e "$LOCKDOWN_OFF" ]; then say "restore: a restore step (of this run or an earlier one) set lockdown mode to off. Set it to on again"
  else say "restore: lockdown mode was on at the start. Set it to on again"; fi
  obey lockdown-mode set on
  if [ "$(lockdown_state)" != on ]; then
    say "restore: CANNOT SET LOCKDOWN MODE TO ON. The kill switch is off. Run: mullvad lockdown-mode set on"
    osascript -e 'display notification "Lockdown mode (the kill switch) is off. Run: mullvad lockdown-mode set on" with title "VPN test"' 2> /dev/null
    return 1
  fi
  rm -f "$LOCKDOWN_OFF"
  say "restore: lockdown mode is on"
  sleep 3
  online && return 0
  say "restore: no internet with lockdown mode on (Mullvad: $(state)). Connect Mullvad one time"
  obey connect; sleep 6
  if online; then say "restore: Mullvad is connected, the internet works"; return 0; fi
  say "restore: NO INTERNET. Lockdown mode is on and the tunnel of Mullvad does not work (Mullvad: $(state)): no internet until Mullvad connects. Run: ~/bin/fix-vpn"
  osascript -e 'display notification "Lockdown mode is on and the tunnel of Mullvad does not work: no internet until Mullvad connects. Run: ~/bin/fix-vpn" with title "VPN test"' 2> /dev/null
  return 1
}

# Kill process $1 and all its descendants, the children first. Each process
# is stopped before its children are listed, so it starts no new child.
kill_tree() {
  kill -STOP "$1" 2> /dev/null
  for child in $(pgrep -P "$1"); do
    # The watchdog is a child of the test shell: never kill it. (BSD pgrep
    # leaves out its own ancestors, but do not count on that.)
    [ "$child" = "$$" ] && continue
    kill_tree "$child"
  done
  kill -KILL "$1" 2> /dev/null
}

# --- The watchdog: tests/macos.sh --watchdog LIMIT TEST_PID WAS_CONNECTED FIRST_RELAY FIRST_LOCKDOWN
if [ "${1:-}" = --watchdog ]; then
  trap '' HUP INT TERM
  start=$(date +%s)
  while :; do
    sleep 1
    [ -e "$DONE" ] && exit 0
    if ! kill -0 "$3" 2> /dev/null; then
      sleep 5
      [ -e "$DONE" ] && exit 0
      say "watchdog: the test process stopped before its end"
      break
    fi
    if [ $(($(date +%s) - start)) -ge "$2" ]; then
      say "watchdog: time limit of $2 s. Stop the test"
      # Stop the test shell so it starts no new command, then kill it and its
      # children: a mullvad command of the test must not land after the
      # restore. A command the daemon already got can still land: wait 6 s.
      kill -STOP "$3" 2> /dev/null
      # The test can end between the check of $DONE above and the stop.
      [ -e "$DONE" ] && { kill -CONT "$3"; exit 0; }
      kill_tree "$3"
      sleep 6
      break
    fi
  done
  restore "$4" "${5:-}" "${6:-}"
  exit 1
fi

# --- The test
PART=${1:-}
LIMIT=${2:-90}
case "$PART" in test | scan | watch | outage | hang | drill | hung) ;; *) echo "usage: $0 test|scan|watch|outage|hang|drill|hung [LIMIT]"; exit 2 ;; esac
# The watchdog of an earlier run can still restore (after a time limit or a
# test that died). A new run would change Mullvad and remove the files of
# that restore, so it does not start. The pattern matches the command line of
# a watchdog only: `sh PATH/macos.sh --watchdog ...`. A watchdog that ends
# (its test passed) gets 5 s.
WATCHDOG_PATTERN='^sh ([^ ]*/)?macos\.sh --watchdog '
i=0
while pgrep -f "$WATCHDOG_PATTERN" > /dev/null && [ $i -lt 5 ]; do
  sleep 1; i=$((i + 1))
done
if pids=$(pgrep -f "$WATCHDOG_PATTERN"); then
  pids=$(echo $pids)
  echo "an earlier run (its test or its restore) still runs: watchdog PID(s) $pids. See tests/macos.log. Wait for it to end."
  echo "If it never ends (for example, the restore gets no internet), stop it with: kill -9 $pids (a watchdog ignores other signals)."
  echo "Then the restore is not finished: check Mullvad (mullvad status) and lockdown mode (mullvad lockdown-mode get) by hand."
  exit 1
fi
: > "$LOG"; rm -f "$DONE"
[ -x "$VPN" ] || { say "no program: run cargo build --release"; exit 1; }
rm -f "$SAVED"
[ ! -e "$ORIGIN" ] || cp -p "$ORIGIN" "$SAVED" || { say "cannot copy $ORIGIN"; exit 1; }
if [ "$(state)" = Connected ]; then WAS_CONNECTED=yes; else WAS_CONNECTED=no; fi
FIRST_RELAY=$(selected_relay)
NOW_LOCKDOWN=$(lockdown_state)
FIRST_LOCKDOWN=$NOW_LOCKDOWN
say "start: part $PART, limit $LIMIT s. Mullvad: connected=$WAS_CONNECTED, relay setting=${FIRST_RELAY:-none}, lockdown mode: ${NOW_LOCKDOWN:-unknown}"
# The file is left when a run could not set lockdown mode back to on, or when
# the test and the watchdog both died. It stays until lockdown mode is on.
if [ -e "$LOCKDOWN_OFF" ] && [ "$NOW_LOCKDOWN" = on ]; then
  say "start: an earlier run set lockdown mode to off, and it is on again"
  rm -f "$LOCKDOWN_OFF"
elif [ -e "$LOCKDOWN_OFF" ]; then
  say "start: an earlier run set lockdown mode to off: it goes back to on at the end"
  FIRST_LOCKDOWN=on
elif [ -z "$FIRST_LOCKDOWN" ]; then
  say "start: the lockdown state is unknown. If the restore step sets it to off, it sets it back to on"
fi
# The state now, not the first state of an earlier run: lockdown mode off
# (left by an earlier run) does not block the internet.
if [ $WAS_CONNECTED = no ] && [ "$NOW_LOCKDOWN" = on ]; then
  say "start: lockdown mode is on and Mullvad is disconnected: there is no internet by design. Stop, nothing changed"
  say "RESULT: FAIL"
  exit 1
fi
nohup sh "$SELF" --watchdog "$LIMIT" $$ "$WAS_CONNECTED" "$FIRST_RELAY" "$FIRST_LOCKDOWN" > /dev/null 2>&1 &
WATCHDOG=$!
FAILED=0
finish() {
  trap - EXIT
  restore "$WAS_CONNECTED" "$FIRST_RELAY" "$FIRST_LOCKDOWN" || FAILED=1
  # The restore step is over (it passed, or it failed and sent its
  # notification), so a stop signal from here on does not change the result.
  trap '' INT TERM HUP
  if ! touch "$DONE"; then
    # The watchdog would wait for $DONE until the time limit, then restore again.
    say "cannot write $DONE: stop the watchdog"
    kill -KILL "$WATCHDOG" 2> /dev/null
    FAILED=1
  fi
  # The watchdog sees $DONE within 1 s and ends. Wait for it, so that a run
  # right after this one does not find it.
  wait "$WATCHDOG" 2> /dev/null
  if [ $FAILED -eq 0 ]; then say "RESULT: PASS"; else say "RESULT: FAIL"; fi
  exit $FAILED
}
trap finish EXIT
trap 'say "the test got a stop signal"; FAILED=1; exit 1' INT TERM HUP
pass() { say "PASS $1"; }
fail() { say "FAIL $1"; FAILED=1; }

CHECK_IP=$(dig +short +time=3 +tries=2 am.i.mullvad.net | grep -E '^[0-9.]+$' | head -1)
i=0
while [ -z "$CHECK_IP" ] && [ $i -lt 3 ]; do
  sleep 2; i=$((i + 1))
  CHECK_IP=$(dig +short +time=3 +tries=1 am.i.mullvad.net | grep -E '^[0-9.]+$' | head -1)
done
if [ -z "$CHECK_IP" ] || ! reachable; then
  # With Mullvad on, its DNS can be dead. Try one time with Mullvad off.
  if [ $WAS_CONNECTED = yes ]; then
    say "no internet with Mullvad on. Disconnect it to find the check server"
    limit 15 mullvad disconnect > /dev/null 2>&1; sleep 3
    CHECK_IP=$(dig +short +time=3 +tries=2 am.i.mullvad.net | grep -E '^[0-9.]+$' | head -1)
  fi
  if [ -z "$CHECK_IP" ] || ! reachable; then
    fail "no internet before the test: stop"
    exit 1
  fi
fi


if [ "$PART" = outage ]; then
  say "== outage: Wi-Fi off. There is no network"
  wifi=$(networksetup -listallhardwareports | awk '/Wi-Fi|AirPort/{getline; print $2; exit}')
  networksetup -setairportpower "$wifi" off; sleep 3
  if online; then fail "the internet still works"; else pass "there is no internet now"; fi
  exit $FAILED
fi
if [ "$PART" = hang ]; then
  say "== hang: the Mullvad daemon is stopped. It answers no command"
  [ "$(state)" = Connected ] || { fail "Mullvad must be connected for this part"; exit 1; }
  if ! sudo -n /usr/bin/pkill -STOP -x mullvad-daemon 2> /dev/null; then
    fail "no sudo rule to stop the daemon: run tests/allow-daemon-restart.sh"; exit 1
  fi
  sleep 3
  if online; then fail "the internet still works"; else pass "there is no internet now"; fi
  if limit 5 mullvad status > /dev/null 2>&1; then fail "the daemon still answers"; else pass "the daemon gives no answer"; fi
  exit $FAILED
fi
if [ "$PART" = drill ]; then
  say "== drill: the restore step gets 8 failed checks"
  FAKE_OFFLINE=8
  exit 0
fi
if [ "$PART" = hung ]; then
  say "== hung: the restore step gets 4 failed checks, and the daemon ignores its commands"
  FAKE_OFFLINE=4; FAKE_HUNG=1
  exit 0
fi

say "== Mullvad connects"
[ "$(state)" = Connected ] || limit 20 mullvad connect --wait > /dev/null 2>&1
if [ "$(state)" = Connected ]; then pass "connected to $(connected_relay)"; else fail "Mullvad does not connect (state: $(state))"; exit 1; fi
if dns_works; then say "note: the DNS of Mullvad works"
else say "note: THE DNS OF MULLVAD GIVES NO ANSWER. Pages do not load with Mullvad on. Fix: ~/bin/fix-vpn"; fi

if [ "$PART" = test ]; then
  relay=$(connected_relay)
  if wait_exit 10 "$relay"; then pass "traffic leaves through $relay"; else fail "no web request leaves through $relay in 10 s"; fi
  say "== mullvad-relay-picker test: the current relay, around the tunnel"
  # About 17 s, and about 6 s more when a slow run downloads again.
  out=$(limit 32 "$VPN" test 2>&1); echo "$out" | tee -a "$LOG"
  if echo "$out" | grep -q "^$relay "; then pass "the program tested $relay with the VPN on"; else fail "no result for $relay"; fi
  exit $FAILED
fi

# The scan and watch parts start from a slow relay. Mullvad then has Singapore
# only, so the two get all countries: there are faster relays than this one.
# Each gives a full test to two relays, the slow one and a faster one. A slow
# run downloads again: about 6 s more for each of the two.
limit 15 mullvad relay set location $SLOW > /dev/null 2>&1
# Both parts read `mullvad relay get`, which cargo test knows only from the
# saved output for each version of Mullvad it was checked against
# (tests/fixtures/mullvad-relay-get). Since the Mullvad app updates itself, a
# new version often shows up here first. Only the file's existence is checked,
# because its contents depend on the relay settings it was taken with.
version=$(limit 10 mullvad --version 2> /dev/null | awk '{print $2}')
if [ -z "$version" ]; then fail "mullvad --version gives no version"
elif [ ! -f "tests/fixtures/mullvad-relay-get/$version.txt" ]; then
  fail "no relay get fixture for mullvad-cli $version: add tests/fixtures/mullvad-relay-get/$version.txt, see docs/development.md"
fi
i=0; until [ "$(connected_relay)" = $SLOW ] && [ "$(state)" = Connected ] || [ $i -ge 12 ]; do sleep 1; i=$((i + 1)); done

if [ "$PART" = scan ]; then
  say "== mullvad-relay-picker scan: from $SLOW, Mullvad changes to a faster relay"
  out=$(limit 55 "$VPN" scan --relays 1 all 2>&1); echo "$out" | tee -a "$LOG"
else
  say "== mullvad-relay-picker watch: from $SLOW, Mullvad changes to a faster relay"
  "$VPN" watch --interval 4 --countries all > tests/.macos.watch 2>&1 &
  watch_pid=$!
  end=$(($(date +%s) + 55))
  until grep -q "uses it now" tests/.macos.watch || [ "$(date +%s)" -ge "$end" ]; do sleep 1; done
  kill $watch_pid 2> /dev/null
  tee -a "$LOG" < tests/.macos.watch; rm -f tests/.macos.watch
fi
new=$(selected_relay)
if [ -n "$new" ] && [ "$new" != $SLOW ]; then
  if wait_exit 15 "$new"; then pass "Mullvad changed to $new, and traffic leaves through it"
  else fail "Mullvad is set to $new, but no traffic leaves through it (state: $(state))"; fi
else fail "the relay did not change (relay setting: ${new:-none})"; fi
exit $FAILED
