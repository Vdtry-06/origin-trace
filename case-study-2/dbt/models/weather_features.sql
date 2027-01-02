-- Whole numbers only: a sum of floats would depend on the order of the rows.
select w.origin, w.year, w.month, w.day, w.hour, w.wind_speed, w.visib, w.precip,
       count(*) as n_flights, sum(f.arr_delay) as sum_arr_delay
from {{ source('raw', 'weather') }} w
join {{ ref('stg_flights') }} f
  on f.origin = w.origin and f.year = w.year and f.month = w.month and f.day = w.day and f.hour = w.hour
where w.wind_speed is not null
group by w.origin, w.year, w.month, w.day, w.hour, w.wind_speed, w.visib, w.precip
