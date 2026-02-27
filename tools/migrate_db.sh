#!/usr/bin/env bash

set -e

#
# Script to migrate the database based on a custom migration table setup.
#
# By default when the docker image is build without the standalone flag this
# script is used to migrate the database when the application is started.
#
# This script is not intended to run on production.
#

GREEN="\033[32m"
YELLOW="\033[33m"
BLUE="\033[34m"
NC="\033[0m"

APP_PATH="${FASTAPI_CONFIG_PATH:-app.conf}"

echo -e "${GREEN}👀 Checking migrations ${NC}"

source <(grep dsn $APP_PATH | sed -r 's/\+psycopg//')

# check if the migration table exists
if
  psql $dsn -t -c "\dt" | grep 'migrations' >/dev/null
  [ $? -eq 1 ]
then
  echo -e "${YELLOW}⚠️ Migration table does not exists. Creating migrations table.${NC}"

  # create the migration table
  echo "CREATE TABLE migrations (id serial PRIMARY KEY, name VARCHAR(255) NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);" | psql $dsn -q -o /dev/null
fi

for file in sql/*.sql; do
  # Check each SQL file to see if it's already in the migrations table
  if psql $dsn -c "SELECT name FROM migrations WHERE name = '$file';" | grep -q $file; then
    echo -e "${YELLOW}⏩ File $file is already in the migrations table. Skipping.${NC}"
  else
    echo -e "${GREEN}▶️ Running migration $file${NC}"
    psql $dsn -f $file -q -o /dev/null
    echo "INSERT INTO migrations (name) VALUES ('$file');" | psql $dsn -o /dev/null
  fi
done
