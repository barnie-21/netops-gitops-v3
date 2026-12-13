#!/usr/bin/env bash
# Scenario 1 - a dangerous PR is blocked: "vendor needs the database" opens db:5432 to the internet.
source "$(dirname "$0")/lib.sh"
start_branch demo/1-vendor-db-access
insert_after intent/acls.yml "{seq: 1040, action: permit, protocol: icmp, dst: zone:web}" \
  '      - {seq: 1050, action: permit, protocol: tcp, dst: zone:db, dst_port: 5432, remark: "vendor needs DB"}'
insert_after intent/acls.yml "{seq: 40, action: permit, protocol: icmp, dst: zone:web}" \
  '      - {seq: 45, action: permit, protocol: tcp, dst: zone:db, dst_port: 5432, remark: "vendor needs DB"}'
git --no-pager diff --stat
open_pr "Allow vendor access to the database (tcp/5432)" \
  "Vendor support needs direct access to Postgres for troubleshooting. Opens tcp/5432 to the db segment."
