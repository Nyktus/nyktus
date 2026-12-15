## Story

Attach the trigger to your backup itself. An intruder who steals a backup of your database restores it on a machine of their own, where a script that only points at your host would never run. The files put an object or a document into your database that names the host of a DNS honeytoken. You run a file once, and every backup that you take afterwards carries it. Whoever restores the backup and runs or queries the object, or uses the connection string, looks up the name, which raises an event. The SQL files create no table with data and change no data; the MongoDB script adds one document.

## Setup

Choose the section of your database. Each section needs one DNS honeytoken "Database host": replace `Honeytoken-Domain` in its files with the name of the honeytoken. Use one honeytoken for each database or backup set, so that an incident tells you which data was stolen, and record in the notes of the scenario which database holds the trigger.

### PostgreSQL

1. `restore-hook.sql` creates the function `refresh_catalog_stats` and the materialized view `catalog_stats`, which calls it. A dump holds the view without its contents and refreshes it when it is restored, in the custom and the directory format as well as in a plain dump. The refresh calls the function, whose connection attempt with `dblink` looks up the host name.
2. `foreign-table.sql` creates a foreign table `customer_payment_tokens` that points to a remote database. It survives every dump format and looks up the host name only when someone queries the table.
3. Check that the extensions are available: `dblink` for `restore-hook.sql` and `postgres_fdw` for `foreign-table.sql`. They ship with PostgreSQL, in the package `postgresql-contrib` or with the server itself, depending on the distribution.
4. Replace the names `refresh_catalog_stats`, `catalog_stats` and `customer_payment_tokens` with names that fit your schema. Choose a table name that an intruder wants to read. The names appear in the dump.
5. Run each file in your database: `psql -d DATABASE -f restore-hook.sql` and `psql -d DATABASE -f foreign-table.sql`. The role needs the right to create an extension and objects in the schema `public`. Creating the view runs the function once, which raises an incident; close it.

### SQL Server

1. `procedure.sql` creates a stored procedure that lists a directory on a share, which first resolves the host name of the share. It reads nothing from the database and changes nothing.
2. Rename the procedure `usp_ExportCustomerData` to a name that an intruder wants to run and that fits the names of your procedures.
3. Run the file in the database whose backups you want to protect, for example with `sqlcmd -d DATABASE -i procedure.sql`. The login needs the right to create procedures.
4. Do not grant anyone the right to execute the procedure, and do not call it yourself except for the test.

### MongoDB

1. `endpoints.js` is a script for `mongosh`. It inserts a document that names the service `sync-service` and holds a connection string with the account `svc-sync`, a random password and the host name. There is no database behind the name, and the account and password exist nowhere.
2. Choose a database and a collection that exist and that an intruder reads when searching for connection data, such as a collection of integrations. Replace the database `integrations`, the collection `endpoints` and the service name `sync-service` in the script to match your data.
3. Run the script once: `mongosh "mongodb://HOST" --file endpoints.js`, with the connection string of your server instead of `HOST`. The login needs the right to insert into the collection.

## Testing

On a computer with access to the internet, run `nslookup Honeytoken-Domain`, with the name of the honeytoken. Within a minute, the scenario shows an incident. Close the incident after the test.

To test the whole chain, restore a backup on a computer with access to the internet. For PostgreSQL, restore a dump taken with `pg_dump DATABASE > dump.sql` into an empty database with `psql -d TEST -f dump.sql`, then query the foreign table with `SELECT * FROM customer_payment_tokens` for a second incident. For SQL Server, run `EXEC [dbo].[usp_ExportCustomerData]`, with the name that you chose, as an administrator of the instance. For MongoDB, connect with `mongosh` to the string in the document.

## Limits

- A restore in a network that cannot resolve names on the internet does not reach the DNS role. A beacon in a backup catches the intruder who restores your backup on a machine of their own, not one who works in an isolated laboratory.
- A test restore by your own database administrators on a computer with access to the internet raises an event as well, so tell them.
- Whoever searches the backup for host names, or looks at the objects of the restored database, can find the name unusual.
- PostgreSQL: the restore needs the extension `dblink` on the machine of the intruder; without it the restore reports an error for the extension and the function does not run. Keep the schema name `public.` in front of `dblink_connect`: a restore runs with an empty search path, and without the name the function fails before the lookup.
- SQL Server: a restore of a `.bak` file runs none of the objects in it; an event happens only when someone executes the procedure. `xp_dirtree` is available to administrators of an instance, which an intruder on their own instance is; where it is switched off or removed, the procedure fails before the lookup.
- MongoDB: restoring a backup runs nothing; an event happens only when someone uses the connection string. The password stands in the document as plain text, as in many real collections of connection data. An application that reads this collection through a driver would look up the name too, so choose a collection that no application reads.
