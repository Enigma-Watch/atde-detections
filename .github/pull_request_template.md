## Detection change

- Detection IDs:
- What changed and why:
- Splunk and Databricks diff (ATDE M8 - A4, A5, B7 or notebook 11): paste the status counts
- False positives and recall on the labelled cases before and after:
- Placement tier and wave unchanged? If not, why:

## Checklist
- [ ] tests/run_ci.py passes (static, unit, regression against golden output)
- [ ] Generated SPL (m8_tr_score) regenerated from conf/atde_m8.json, not edited by hand
- [ ] detection.yml version bumped
- [ ] No credentials, tokens or customer data in the diff
