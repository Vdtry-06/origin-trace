"""One DAG per case of e2e/provider-names: INSERT into one target table.

Each case has a database and a connection of its own (setup.sql), so a table
of one case is never in the information_schema of another.
"""

import datetime

from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.sdk import DAG

CASES = {
    "lowercase": "raw.orders",
    "quoted_schema": '"Sales"."Orders"',
    "unquoted_mixed": "Raw.Orders_Unquoted",
    "quoted_table": 'raw."Orders"',
    "twins": 'raw."Orders"',
}

for case, table in CASES.items():
    with DAG(
        dag_id="names_%s" % case,
        start_date=datetime.datetime(2026, 11, 1),
        schedule=None,
        catchup=False,
    ) as dag:
        SQLExecuteQueryOperator(
            task_id="load",
            conn_id="pg_%s" % case,
            sql="INSERT INTO %s SELECT * FROM landing.orders" % table,
        )
    globals()[dag.dag_id] = dag
