"""Load landing.orders into raw.orders.

The OpenLineage provider parses the SQL and reports landing.orders as input
and raw.orders as output, under the namespace of connection pg_main.
"""

import datetime

from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.sdk import DAG

with DAG(
    dag_id="load_orders",
    start_date=datetime.datetime(2026, 11, 1),
    schedule=None,
    catchup=False,
):
    SQLExecuteQueryOperator(
        task_id="load",
        conn_id="pg_main",
        sql="INSERT INTO raw.orders SELECT * FROM landing.orders",
    )
