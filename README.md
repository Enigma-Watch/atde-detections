# atde-detections

Detection-as-code repository of the ATDE course (Module 8). One repository holds the detection logic for both platforms, the tests that prove
they agree, and the Databricks Workflow that runs the lakehouse side and publishes into the Splunk risk index.

| Path | Content |
|---|---|
| detections/ | one folder per detection: ATDE-M1-SD1 to SD4 and ATDE-M1-CMP (Module 1 seed, with databricks.yml for the port), ATDE-M4-TR, ATDE-M7-LOTL-RBA_extension |
| sql/ | Databricks SQL: m1_composite.sql (ATDE-M1-CMP); lotl_*.sql (extension) |
| lib/atde_dbx/ | shared Python: Delta IO, landing and silver normalization, token replay scoring and SPL generation, diff, publish |
| notebooks/ | Databricks notebooks (source format) for the Workflow tasks |
| workflows/ | job settings: atde_m8_v11_job.json (Module 8 v1.1), atde_m8_extension_m7_job.json (extension) |
| conf/atde_m8.json | every parameter, weight and window; the SPL scoring macro is generated from it |
| tests/ | run_ci.py (static, unit, regression) and golden Splunk-layout output |
| tools/ | local runners: run_pipeline.py, run_workflow.py, drills.py |
| sigma/ | Sigma pointer rule for SD1 and its pySigma Splunk conversion |
| seeds/ | Module 2 seed manifest |
| docs/field_mapping.md | Splunk to Databricks field and construct map, measured variance controls |

Local run (PySpark 4.0.1, delta-rs, Java 17 or 21):

    python3 tools/run_v11.py --raw <data> --lookups <lookups> --lake /tmp/lake --out /tmp/out --run-id local
    ATDE_TEST_DATA_V11=<dir with data/ and lookups/> python3 tests/run_ci.py

On Databricks: add the repository as a Git folder, create the volume `/Volumes/atde_lab/atde_m8/landing` with `raw/`, `lookups/` and
`splunk_exports/`, store the HEC token as secret `atde/splunk_hec_token`, and create the job from workflows/atde_m8_detections_job.json.
