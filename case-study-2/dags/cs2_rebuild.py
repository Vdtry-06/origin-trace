"""Rebuild every raw table from its landing table, one task per table.

The OpenLineage provider parses the SQL and reports landing.X as input and
raw.X as output, one run per task. check_events.py fails if it reports raw.X
at both ends because of the TRUNCATE (DESIGN.md, "Records").
"""

import datetime

from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.sdk import DAG

with DAG(
    dag_id="cs2_rebuild",
    start_date=datetime.datetime(2026, 11, 1),
    schedule=None,
    catchup=False,
):
    for table in ("flights", "exclusions", "planes", "weather"):
        SQLExecuteQueryOperator(
            task_id="rebuild_" + table,
            conn_id="pg_main",
            sql=["TRUNCATE raw.%s" % table, "INSERT INTO raw.%s SELECT * FROM landing.%s" % (table, table)],
        )
