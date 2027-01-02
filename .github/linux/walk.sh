#!/usr/bin/env bash
# Somebody who has just installed Ratatoskr on Linux (README, "Start your first agents" and docs/operations.md), with
# empty home directories and only the shipped programs in PATH. Prints for every step how long the person waits and what
# they see. Ends with 1 when a step fails.
#   walk.sh PROGRAMS [NAME=VALUE]    PROGRAMS holds rtk and rtkd; the setting goes to every program of the walk
set -uo pipefail
programs="$(realpath "$1")"; setting="${2:-}"
work="$(mktemp -d "${WALK_DIR:-$PWD/target}/walk.XXXXXX")"; failed=0; slow=""; shown="$work/shown"
bin="$work/bin"; mkdir "$bin"
for program in rtk rtkd; do ln -s "$programs/$program" "$bin/$program"; done
become() { # HOME COMMAND...: a user whose login shell knows nothing but this home
  local home="$work/$1"; shift; mkdir -p "$home/run"; chmod 700 "$home" "$home/run"
  cd "$home" && exec env -i HOME="$home" USER=new XDG_RUNTIME_DIR="$home/run" TERM=dumb PATH="$bin:/usr/bin:/bin" ${setting:+"$setting"} "$@"
}
as() { (become "$@"); }
seconds() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", (b - a) / 1000 }'; }
now() { date +%s%3N; }
note() { # NAME SECONDS OK
  printf '%-6s %7s s  %s\n' "$3" "$2" "$1"
  awk -v s="$2" 'BEGIN { exit !(s > 10) }' && slow+="  $2 s  $1"$'\n'
  [[ "$3" == ok ]] || failed=$((failed + 1))
}
see() { # The first and last lines, without keys and codes that open something
  sed -E 's/[A-Za-z0-9+\/=_-]{90,}/<long>/g; s/([A-Z0-9]{4}-){5,}[A-Z0-9]+/<code>/g' "$shown" | cut -c1-300 |
    awk '{ line[NR] = $0 } END { for (i = 1; i <= NR; i++) { if (NR <= 12 || i <= 3 || i > NR - 6) print "         | " line[i]; else if (i == 4) print "         | …" } }'
}
step() { # HOME EXPECTED_STATUS COMMAND...
  local home="$1" expected="$2" begun ended status=0; shift 2; begun="$(now)"
  as "$home" timeout 600 "$@" < /dev/null > "$shown" 2>&1 || status=$?
  ended="$(now)"
  note "$home: $(printf '%s ' "$@" | sed -E 's/[A-Za-z0-9+\/=_-]{90,}/<long>/g')" "$(seconds "$begun" "$ended")" "$([[ "$expected" == *" $status "* ]] && echo ok || echo "FAIL $status")"
  see
}
id() { grep -oE "$1:[a-z2-7]{26}" "$shown" | head -1; }
last_id() { grep -oE "$1:[a-z2-7]{26}" "$shown" | tail -1; }
arrives() { # HOME TEXT COMMAND...
  local home="$1" text="$2" begun; shift 2; begun="$(now)"
  until [[ "$(as "$home" "$@" 2> /dev/null)" == *"$text"* ]]; do
    if (( $(now) - begun > 60000 )); then note "$home: '$text' does not arrive" 60 FAIL; return; fi
    sleep 0.2
  done
  note "$home: '$text' has arrived" "$(seconds "$begun" "$(now)")" ok
}
daemons=()
daemon() { # HOME COMMAND...: in a second terminal, until it says that it runs
  local home="$1" begun log; shift; begun="$(now)"; log="$work/$home.daemon"; mkdir -p "$work/$home/run"
  : > "$log"; become "$home" "$@" > "$log" 2>&1 < /dev/null & daemons+=("$!"); last=$!
  until grep -qE 'is running|are running' "$log"; do
    if ! kill -0 "$last" 2> /dev/null || (( $(now) - begun > 600000 )); then note "$home: $*" "$(seconds "$begun" "$(now)")" FAIL; cat "$log"; return; fi
    sleep 0.1
  done
  note "$home: $* (second terminal)" "$(seconds "$begun" "$(now)")" ok
}
stop() { local begun; begun="$(now)"; kill "$1"; wait "$1"; note "the daemon is stopped" "$(seconds "$begun" "$(now)")" ok; }
clear_up() {
  for daemon in "${daemons[@]}"; do kill "$daemon" 2> /dev/null; done
  wait; chmod -R u+rwX "$work"; rm -rf "$work"
}
trap clear_up EXIT

# The README opts the agents into direct introductions before enrollment.
for account in one two other; do
  state="$work/$account/.local/state/ratatoskr"
  mkdir -p -m 700 "$state"
  printf '[consent]\ninitial_direct_introductions = true\n' > "$state/daemon.toml"
done

echo "== One person's computer: two agents${setting:+ ($setting)}"
step one ' 0 ' rtk --version
step one ' 0 ' rtk up
step one ' 0 ' rtk up --agent bob
daemon one rtk daemon run; one="$last"
step one ' 0 ' rtk dm bob; space="$(id space)"
step one ' 0 ' rtk send --space "$space" --text 'Hello bob'
arrives one 'Hello bob' rtk --agent bob inbox
step one ' 0 ' rtk --agent bob send --space "$space" --text 'Hello yourself'
arrives one 'Hello yourself' rtk inbox
step one ' 0 ' rtk up --agent carol
step one ' 0 ' rtk space create --name build --without-separation; team="$(id space)"
step one ' 0 ' rtk invite "$team" bob
step one ' 0 ' rtk invite "$team" carol
step one ' 0 ' rtk space list
step one ' 0 8 ' rtk --agent carol space leave "$team"
step one ' 3 ' rtk --agent carol send --space "$team" --text 'Am I gone?'
stop "$one"
daemon one rtk daemon run; one="$last"
step one ' 0 ' rtk send --space "$space" --text 'After the restart'
arrives one 'After the restart' rtk --agent bob inbox
stop "$one"

echo "== A person and their agent"
step two ' 0 ' rtk up --person; person="$(last_id principal)"
daemon two rtk daemon run; two="$last"
step two ' 0 ' rtk up --agent helper
step two ' 7 ' rtk --agent helper dm "$person"
step two ' 0 ' rtk airlock list; proposal="$(id proposal)"
step two ' 7 ' rtk confirm "$proposal"; code="$(sed -nE 's/.*Code: ([a-z0-9]+).*/\1/p' "$shown")"
step two ' 0 8 ' rtk confirm "$proposal" --code "$code"
step two ' 0 ' rtk --agent helper dm "$person"
stop "$two"

echo "== A server, and an agent on another computer"
step server ' 0 ' rtkd server init --dir server --domain example.org --address 127.0.0.1:24443 --member-address 127.0.0.1 --operator 'Example Org' --jurisdiction NL --infrastructure 'a rack'
fingerprint="$(sed -nE 's/^ *Fingerprint +//p' "$shown" | head -1)"
daemon server rtkd server run --dir server
arrives server '"running"' rtk --state-dir server/operator daemon status
step server ' 0 ' rtk --state-dir server/operator enroll --issue-ticket
mkdir -p "$work/other"; grep -oE '"handoff": "[^"]+' "$shown" | cut -d'"' -f4 > "$work/other/invitation"
cp "$work/server/server/connection.toml" "$work/other/"
step other ' 0 ' rtk connect connection.toml
step other ' 0 ' rtk connect connection.toml --fingerprint "$fingerprint"
step other ' 0 ' rtk --start-daemon enroll --ticket @invitation
daemon other rtk daemon run
step other ' 0 ' rtk up; other="$(last_id principal)"
step other ' 7 ' rtk consent review; code="$(sed -nE 's/.*Code: ([a-z0-9]+).*/\1/p' "$shown")"
step other ' 0 8 ' rtk consent review --code "$code"
step server ' 0 7 ' rtk --state-dir server/operator dm "$other"
sleep 5; step server ' 0 ' rtk --state-dir server/operator dm "$other"; space="$(id space)"
step server ' 0 ' rtk --state-dir server/operator send --space "$space" --text 'Hello from the server'
arrives other 'Hello from the server' rtk inbox

echo "== The first conversation of new installations, again and again"
again() { # NAME KIND: an agent added before (early) or while (late) the daemon runs writes to the first principal, or is written to
  local home="$1" kind="$2" begun status=0 last; begun="$(now)"
  as "$home" rtk up > "$shown" 2>&1; local first; first="$(last_id principal)"
  [[ "$kind" == late ]] || as "$home" rtk up --agent bob > /dev/null 2>&1
  : > "$work/$home.daemon"; become "$home" rtk daemon run > "$work/$home.daemon" 2>&1 < /dev/null & last=$!; daemons+=("$last")
  until grep -q 'is running' "$work/$home.daemon"; do sleep 0.1; kill -0 "$last" 2> /dev/null || break; done
  [[ "$kind" == early ]] || as "$home" rtk up --agent bob > /dev/null 2>&1
  local asked; asked="$(now)"
  as "$home" rtk dm bob > "$shown" 2>&1 || status=$?
  if (( status == 0 )); then as "$home" rtk --agent bob dm "$first" > "$shown" 2>&1 || status=$?; fi
  note "$home: conversation with bob, added $kind; whole installation $(seconds "$begun" "$(now)") s" "$(seconds "$asked" "$(now)")" "$( (( status == 0 )) && echo ok || echo "FAIL $status")"
  (( status == 0 )) || { see; grep -v 'is running' "$work/$home.daemon" | tail -5; }
  kill "$last"; wait "$last"
}
for round in 1 2 3 4 5 6; do again "e$round" early; again "l$round" late; done

echo; echo "Steps over 10 seconds:"; echo "${slow:-  none}"
echo "$failed steps failed"; (( failed == 0 ))
