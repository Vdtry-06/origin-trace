select f.year, f.month, f.day, f.hour, f.carrier, f.flight, f.origin, f.tailnum, f.arr_delay
from {{ source('raw', 'flights') }} f
where f.arr_delay is not null
  and f.tailnum is not null
  and not exists (select 1 from {{ source('raw', 'exclusions') }} x where x.tailnum = f.tailnum)
