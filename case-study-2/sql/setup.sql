-- An empty database for one run of both days. `truth` holds the delivered
-- rows for the manifests; no pipeline step reads it and no record names it.
DROP SCHEMA IF EXISTS landing, raw, analytics, truth CASCADE;
CREATE SCHEMA landing;
CREATE SCHEMA raw;
CREATE SCHEMA analytics;
CREATE SCHEMA truth;

-- Columns in the order of the delivered files. Numbers that are not whole are
-- numeric, which is exact and keeps the decimals as written (1e3 becomes 1000).
CREATE TABLE landing.flights (
    year integer, month integer, day integer,
    dep_time integer, sched_dep_time integer, dep_delay integer,
    arr_time integer, sched_arr_time integer, arr_delay integer,
    carrier text, flight integer, tailnum text, origin text, dest text,
    air_time integer, distance integer, hour integer, minute integer, time_hour text
);
CREATE TABLE landing.planes (
    tailnum text, year integer, type text, manufacturer text, model text,
    engines integer, seats integer, speed integer, engine text
);
CREATE TABLE landing.weather (
    origin text, year integer, month integer, day integer, hour integer,
    temp numeric, dewp numeric, humid numeric, wind_dir numeric, wind_speed numeric,
    wind_gust numeric, precip numeric, pressure numeric, visib numeric, time_hour text
);
CREATE TABLE landing.exclusions (tailnum text);

CREATE TABLE raw.flights (LIKE landing.flights);
CREATE TABLE raw.planes (LIKE landing.planes);
CREATE TABLE raw.weather (LIKE landing.weather);
CREATE TABLE raw.exclusions (LIKE landing.exclusions);
