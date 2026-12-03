select customer_id, count(*) as n_orders, sum(amount) as total_amount
from {{ ref('stg_orders') }}
group by customer_id
order by customer_id
