-- One database per case of e2e/provider-names, each with the source
-- landing.orders (2 rows) and the targets of that case only. Run by psql on
-- a new server.
\set ON_ERROR_STOP 1
CREATE DATABASE lowercase;
CREATE DATABASE quoted_schema;
CREATE DATABASE unquoted_mixed;
CREATE DATABASE quoted_table;
CREATE DATABASE twins;

\c lowercase
CREATE SCHEMA landing; CREATE SCHEMA raw;
CREATE TABLE landing.orders AS SELECT 1 AS id, 10.0 AS amount UNION ALL SELECT 2, 20.0;
CREATE TABLE raw.orders (LIKE landing.orders);

\c quoted_schema
CREATE SCHEMA landing; CREATE SCHEMA "Sales";
CREATE TABLE landing.orders AS SELECT 1 AS id, 10.0 AS amount UNION ALL SELECT 2, 20.0;
CREATE TABLE "Sales"."Orders" (LIKE landing.orders);

\c unquoted_mixed
CREATE SCHEMA landing; CREATE SCHEMA raw;
CREATE TABLE landing.orders AS SELECT 1 AS id, 10.0 AS amount UNION ALL SELECT 2, 20.0;
CREATE TABLE raw.orders_unquoted (LIKE landing.orders);

-- raw."Orders" only: no raw.orders here.
\c quoted_table
CREATE SCHEMA landing; CREATE SCHEMA raw;
CREATE TABLE landing.orders AS SELECT 1 AS id, 10.0 AS amount UNION ALL SELECT 2, 20.0;
CREATE TABLE raw."Orders" (LIKE landing.orders);

-- Both. Only raw.orders has the column other_table, so that a schema facet
-- shows which of the two it describes.
\c twins
CREATE SCHEMA landing; CREATE SCHEMA raw;
CREATE TABLE landing.orders AS SELECT 1 AS id, 10.0 AS amount UNION ALL SELECT 2, 20.0;
CREATE TABLE raw."Orders" (LIKE landing.orders);
CREATE TABLE raw.orders (LIKE landing.orders, other_table text);
