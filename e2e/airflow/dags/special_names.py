"""Load landing.orders into tables whose names test naming rules.

One task per table, so each OpenLineage event names one output. The cases:

- "Sales"."Orders": a quoted schema and table in uppercase;
- Raw.Orders_Unquoted: unquoted mixed case, which Postgres folds to
  raw.orders_unquoted (does the SQL parser fold it too?);
- special."order-items", special."price$": characters origin-trace accepts
  in a joinable table name;
- special."orders.v2", special."with space", special."Ünïcode": names
  origin-trace does not join by name, which must say why.
"""

import datetime

from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.sdk import DAG

TABLES = {
    "quoted_upper": '"Sales"."Orders"',
    "unquoted_mixed": "Raw.Orders_Unquoted",
    "hyphen": 'special."order-items"',
    "dollar": 'special."price$"',
    "dot": 'special."orders.v2"',
    "space": 'special."with space"',
    "non_ascii": 'special."Ünïcode"',
}

with DAG(
    dag_id="special_names",
    start_date=datetime.datetime(2026, 11, 1),
    schedule=None,
    catchup=False,
):
    for task_id, table in TABLES.items():
        SQLExecuteQueryOperator(
            task_id=task_id,
            conn_id="pg_main",
            sql="INSERT INTO %s SELECT * FROM landing.orders" % table,
        )
