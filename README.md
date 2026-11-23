# atde-detections

Detection-as-code repository of the ATDE course (Module 8). One repository holds the detection logic for both platforms, the tests that prove
they agree, and the Databricks Workflow that runs the lakehouse side and publishes into the Splunk risk index.

| Path | Content |
|---|---|
| detections/ | one folder per detection: detection.yml (metadata, ATT&CK, data sources, placement, validation) |
| sql/ | Databricks SQL of ATDE-DET-0001 (baselines and composite) |
| lib/atde_dbx/ | shared Python: Delta IO, landing and silver normalization, token replay scoring and SPL generation, diff, publish |
| notebooks/ | Databricks notebooks (source format) for the Workflow tasks |
| workflows/ | Jobs API 2.1 job settings for the Workflow |
| conf/atde_m8.json | every parameter, weight and window; the SPL scoring macro is generated from it |
| tests/ | run_ci.py (static, unit, regression) and golden Splunk-layout output |
| tools/ | local runners: run_pipeline.py, run_workflow.py, drills.py |
| sigma/ | Sigma pointer rule for SD1 and its pySigma Splunk conversion |
| seeds/ | Module 2 seed manifest |
| docs/field_mapping.md | Splunk to Databricks field and construct map, measured variance controls |

Local run (PySpark 4.0.1, delta-rs, Java 17 or 21):

    python3 tools/run_pipeline.py --raw <raw> --lookups <lookups> --lake /tmp/lake --out /tmp/out --tasks land,silver,lotl,tr,publish --run-id local
    ATDE_TEST_DATA=<dataset> python3 tests/run_ci.py

On Databricks: add the repository as a Git folder, create the volume `/Volumes/atde_lab/atde_m8/landing` with `raw/`, `lookups/` and
`splunk_exports/`, store the HEC token as secret `atde/splunk_hec_token`, and create the job from workflows/atde_m8_detections_job.json.
