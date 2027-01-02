# Case study 2: how the code is laid out

The question, the rules and the limits are in [DESIGN.md](DESIGN.md), and the expected results in [PREDICTIONS.md](PREDICTIONS.md). Both were fixed before this code was written. **Nothing has been measured yet.** What is here is the pipeline and the ground truth; the import, the analysis and the report are not written.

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
| `tests/` | tests that need no database; CI runs them on every commit |

The workflow [case-study-2.yml](../.github/workflows/case-study-2.yml) runs the pipeline on the development months, March and April. It builds no origin-trace binary.

To run it by hand, you need what the [end-to-end test](../e2e/README.md) needs, with its two virtualenvs, and the settings in the workflow's `env`:

```sh
python3 case-study-2/run.py dev cs2-out
python3 case-study-2/check_events.py cs2-out/original
python3 case-study-2/groundtruth.py cs2-out
```
