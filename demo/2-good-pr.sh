#!/usr/bin/env bash
# Scenario 2 - a good PR is verified and deployed: web -> app over TLS on 8443.
source "$(dirname "$0")/lib.sh"
start_branch demo/2-web-app-tls
insert_after intent/acls.yml "{seq: 30, action: permit, protocol: tcp, src: zone:web, dst: zone:app, dst_port: 8080}" \
  '      - {seq: 35, action: permit, protocol: tcp, src: zone:web, dst: zone:app, dst_port: 8443, remark: "TLS to app"}'
insert_after intent/acls.yml 'src_port: 8080, dst: zone:web, remark: "replies to web"}' \
  '      - {seq: 15, action: permit, protocol: tcp, src: zone:app, src_port: 8443, dst: zone:web, remark: "TLS replies"}'
insert_after tests/policy.yml "{name: web-to-app-8080," \
  '  - {name: web-to-app-8443, src: web, dst: app, port: 8443, expect: allow, scheme: https}'
git --no-pager diff --stat
open_pr "Allow web -> app over TLS (tcp/8443)" \
  "App team is moving the API to HTTPS on 8443. Adds the rule, its reply rule, and the expected flow to tests/policy.yml."
