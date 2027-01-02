-- Whole numbers only: a sum of floats would depend on the order of the rows.
select p.tailnum, 2013 - p.year as age, p.seats,
       count(*) as n_flights, sum(f.arr_delay) as sum_arr_delay
from {{ source('raw', 'planes') }} p
join {{ ref('stg_flights') }} f on f.tailnum = p.tailnum
where p.year is not null
group by p.tailnum, p.year, p.seats
