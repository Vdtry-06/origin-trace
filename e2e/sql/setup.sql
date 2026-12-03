-- Source data for the end-to-end pipeline. Run once by psql before any job;
-- no OpenLineage producer writes landing.orders, so it is a source.
CREATE SCHEMA IF NOT EXISTS landing;
CREATE SCHEMA IF NOT EXISTS raw;
CREATE SCHEMA IF NOT EXISTS analytics;

DROP TABLE IF EXISTS landing.orders;
CREATE TABLE landing.orders (
    order_id    integer PRIMARY KEY,
    customer_id integer NOT NULL,
    amount      numeric(10, 2) NOT NULL,
    ordered_at  date NOT NULL
);
INSERT INTO landing.orders VALUES
    (1, 10, 12.50, '2026-11-01'),
    (2, 11, 40.00, '2026-11-02'),
    (3, 10, 7.25, '2026-11-03'),
    (4, 12, 99.90, '2026-11-04');

DROP TABLE IF EXISTS raw.orders;
CREATE TABLE raw.orders (LIKE landing.orders);

-- Tables with names that test how integrations and origin-trace name them
-- (e2e/airflow/dags/special_names.py). Quoted identifiers keep their case
-- and may hold any character; unquoted ones are folded to lowercase.
CREATE SCHEMA IF NOT EXISTS "Sales";
DROP TABLE IF EXISTS "Sales"."Orders";
CREATE TABLE "Sales"."Orders" (LIKE landing.orders);
DROP TABLE IF EXISTS raw.orders_unquoted;
CREATE TABLE raw.orders_unquoted (LIKE landing.orders);
CREATE SCHEMA IF NOT EXISTS special;
DROP TABLE IF EXISTS special."order-items", special."price$", special."orders.v2",
    special."with space", special."Ünïcode";
CREATE TABLE special."order-items" (LIKE landing.orders);
CREATE TABLE special."price$" (LIKE landing.orders);
CREATE TABLE special."orders.v2" (LIKE landing.orders);
CREATE TABLE special."with space" (LIKE landing.orders);
CREATE TABLE special."Ünïcode" (LIKE landing.orders);
