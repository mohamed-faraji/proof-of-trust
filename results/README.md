# Results

* `sessions_main_cal.csv.gz`, `sessions_sel_cal.csv.gz`, `sessions_relay_cal.csv.gz`: one row per
  replayed session (calibrated policy) for the main, selection and relay experiments.
* `table_*.csv`, `tables_main.tex`: tables of the paper computed from those files.
* `calibration_choice.json`: thresholds chosen on development devices 0–19.
* `ahp_sensitivity.json`: Dirichlet and one-at-a-time weight sensitivity.
* `testbed/run_v71/`: deployed chaincode, single-VM run (latency, CLI vs gateway SDK, fault injection,
  endorser outage, falsified gateway); `summary.txt` is the script's own summary.
* `testbed/run_v72/`: batch timeout 250 ms; single-device latency and load generated from a separate
  host (`pc_load_*.csv`: device side, `remote.metrics.csv`: gateway side).

Licence: CC BY-NC 4.0.
