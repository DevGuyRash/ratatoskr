# Run by the woken agent in its workspace (PRD §12.6, §17.5).
set -eu
cat > briefing
cat /usr/local/marker '/usr/local/more tools/marker' input/marker > output/result
cat /proc/self/mountinfo > mounts
test ! -e output/covered
test ! -e /etc/passwd
test ! -e /run
if echo changed > /usr/local/marker; then exit 1; fi
if echo changed > '/usr/local/more tools/marker'; then exit 1; fi
if echo changed > input/marker; then exit 1; fi
if output/true; then exit 1; fi
echo done > finished
