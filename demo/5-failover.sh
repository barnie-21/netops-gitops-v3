#!/usr/bin/env bash
# Demo 5: cut the link to isp1 and show the website stays up through isp2, then restore the link.
set -euo pipefail
LAB=clab-netops3
web() { docker exec $LAB-inet1 curl -s -o /dev/null -m 3 -w "%{http_code}" http://198.51.100.10/ || true; }
route() { echo "   default route: $(docker exec $LAB-hq-edge Cli -p 15 -c "show ip route 0.0.0.0/0" | grep -m1 'via' | sed 's/^ *//')"; }

echo "== before: website from the internet -> $(web)"; route
echo "== cutting hq-edge Ethernet1 (link to isp1)"
docker exec $LAB-hq-edge Cli -p 15 -c $'configure\ninterface Ethernet1\nshutdown\nend' >/dev/null
for i in $(seq 1 12); do sleep 5; code=$(web); echo "   t+$((i*5))s  website -> $code"; [ "$code" = 200 ] && break; done
route
echo "== restoring the link"
docker exec $LAB-hq-edge Cli -p 15 -c $'configure\ninterface Ethernet1\nno shutdown\nend' >/dev/null
sleep 20
echo "== after: website -> $(web)"; route
