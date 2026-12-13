#!/usr/bin/env bash
# Demo 3: a change that passes Batfish but breaks the live network, and is rolled back automatically.
source "$(dirname "$0")/lib.sh"
start_branch demo/3-tidy-web-acl
sed -i '/remark: "http replies"/d; /remark: "https replies"/d' intent/acls.yml
git --no-pager diff --stat
open_pr "Tidy WEB-IN: remove unneeded outbound rules" \
  "Web servers only receive connections, so the outbound tcp/80 and tcp/443 lines in WEB-IN look unnecessary."
