# Case study 2: how the code is laid out

The question, the rules and the limits are in [DESIGN.md](DESIGN.md), and the expected results in [PREDICTIONS.md](PREDICTIONS.md). Both were fixed before this code was written. **Nothing has been measured yet.** The code is frozen in the commit that adds the `study` period to the workflow; the measurement runs once, on that commit. Until then no `impact` and no `audit` runs on a graph of this pipeline, and `analysis.py` refuses records of any months but the ones the design measures.

| File | What it does |
|---|---|
| `data.py` | downloads the archive, checks its sha256 and cuts the deliveries from it |
| `run.py` | runs both days seven times: original, control, and one run per withdrawal |
| `sql/`, `dags/`, `dbt/` | the database, the Airflow step and the dbt models |
| `model.py` | the training and scoring steps, in exact arithmetic |
| `producer.py` | the OpenLineage events of the steps no integration reports |
| `manifest.py` | what each output was built from: content hashes, and the delivered rows used (an excluded tail number counts as used if it matches a flight that has an arrival delay) |
| `check_events.py` | checks that the records are the ones the design describes, with the digests of the manifest |
| `groundtruth.py` | compares the seven runs and writes which units each withdrawal truly affects; refuses runs that did not withdraw exactly one delivery |
| `records.py` | signs the training steps, with and without the uri of their input, and collects everything the analysis reads |
| `graph.py` | imports the records into one graph per arm and checks them with `verify`; runs no analysis |
| `analysis.py` | runs `impact` and `audit`, fills the gaps, and scores the result against the ground truth |
| `evaluate.py` | measures once, compares with the predictions and writes `docs/case-study-2.md`; `--check` repeats the analysis on the committed records |
| `tests/` | tests that need no database; CI runs them on every commit. The tool runs on `examples/` only, and the whole measurement runs against a stand-in that answers what the predictions say |

The workflow [case-study-2.yml](../.github/workflows/case-study-2.yml) runs the pipeline in a job without an origin-trace binary. A second job signs the records. What follows depends on the period:

- `dev` (every pull request that changes the study, and the default by hand): the development months, March and April. The second job imports and verifies the records and runs no analysis.
- `study` (by hand, on `main` only): January and February. **This is the measurement.** The second job runs `evaluate.py` and keeps the records, the results and the report as an artifact. They are committed in a pull request of their own. The first attempt that writes `results.json` is the measurement: the workflow is not started again after it, and its jobs are not run again, whatever the answers are.

To run the development months on your own machine, you need what the [end-to-end test](../e2e/README.md) needs, with its two virtualenvs, and the settings in the workflow's `env`:

```sh
python3 case-study-2/run.py dev cs2-out
python3 case-study-2/check_events.py cs2-out/original
python3 case-study-2/groundtruth.py cs2-out
go build -o bin/origin-trace ./cmd/origin-trace
python3 case-study-2/records.py bin/origin-trace cs2-out cs2-records
python3 case-study-2/graph.py bin/origin-trace cs2-records
```
