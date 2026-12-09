#!/usr/bin/env bash
# Write .env.local for the dev pod from the orders-dev ConfigMap mounted at /etc/orders-dev.
set -eu
CFG=/etc/orders-dev
{
  echo "ORDERS_DB_HOST=$(cat $CFG/db_host)"
  echo "ORDERS_DB_PORT=$(cat $CFG/db_port)"
  echo "ORDERS_DB_NAME=$(cat $CFG/db_name)"
  echo "ORDERS_DB_USER=$(cat $CFG/db_usr)"
  echo "ORDERS_DB_PASSWORD=$(cat $CFG/db_password)"
} > .env.local
echo "wrote .env.local"
