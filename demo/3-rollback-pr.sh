#!/usr/bin/env bash
# Scenario 3 - passes Batfish, breaks the live network, is rolled back automatically.
# "Clean-up": remove WEB-IN's reply rules because "web only receives traffic". Stateless ACL -> replies die.
source "$(dirname "$0")/lib.sh"
start_branch demo/3-tidy-web-acl
sed -i '/remark: "http replies"/d; /remark: "https replies"/d' intent/acls.yml
git --no-pager diff --stat
open_pr "Tidy WEB-IN: remove unneeded outbound rules" \
  "Web servers only receive connections, so the outbound tcp/80 and tcp/443 lines in WEB-IN look unnecessary."
