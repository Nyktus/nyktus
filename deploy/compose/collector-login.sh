#!/bin/sh
# SPDX-FileCopyrightText: The Nyktus Authors
# SPDX-License-Identifier: AGPL-3.0-or-later

# Creates the login of the collector if it is missing, as a member of its group
# role, see collector.compose.yaml. The connection comes from the libpq
# variables of the environment, as a superuser.
#
# The password arrives in the environment and reaches PostgreSQL as a psql
# variable, so that the quoting is psql's and the password is in no file and no
# arguments of a process.

set -eu

psql --no-psqlrc --quiet --set ON_ERROR_STOP=1 --dbname postgres <<'SQL'
\getenv password NYKTUS_COLLECTOR_DB_PASSWORD
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'nyktus_collector_login') AS missing \gset
\if :missing
CREATE ROLE nyktus_collector_login LOGIN PASSWORD :'password' IN ROLE nyktus_collector;
\endif
SQL
