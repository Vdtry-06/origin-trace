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
