# Checkmate: code and data

Reproduces every table and figure of the paper. All control, trust, criticality and cost values in `code/reference_network.py` and `code/model.py` are assumed by the author; the CVSS, KEV and EPSS data are real.

## Run

Linux, gcc, Python 3.11+ with numpy, scipy, networkx and matplotlib.

    cd code
    gcc -O3 -march=native -shared -fPIC engine.c -o libengine.so -lm
    export PYTHONPATH=$PWD
    python run_case.py                                              # reference network, about 5 min
    for f in "toyctf 300" "reassign 500" "tieredA 400" "tieredB 400"; do
      set -- $f; python run_general.py $1 0 $2 ../results/gen_$1.json   # about 20 min in total
    done
    python run_extra.py     # proximity multiplier; noisy-OR on the privilege-state graph
    python run_scale.py
    python figures.py
    python build_tables.py                                          # prints the tables

## Files

- `engine.c`: exact frontier inference, bit-parallel sampling, campaign simulator
- `model.py`: scores, controls, pre- and post-condition rules, graph construction
- `reference_network.py`: hosts, connections, deployed controls, cost inputs
- `strategies.py`: baselines; `networks.py`: generated networks and the CyberBattleSim access graph
- `results/S1_transitions.csv`, `S2_cost_inputs.csv`, `S3_vulnerabilities.csv`: full inputs

## Data snapshots

- KEV: cisagov/kev-data commit 5665af188f94ef09be76e53630b5fc520777fa69 (catalogue 2026.08.27)
- EPSS: ARPSyndicate/cve-scores commit 2ca1b4bb05b70d2a386041d1ba4fad7bd24e54c9 (25 August 2026); other dates in `epss_snapshots.json`
- CVSS: fkie-cad/nvd-json-data-feeds, retrieved December 2026
- CyberBattleSim: commit aebf185ab0a7515f983ee696cb7b71d3fdcd107f
- `fetch_cves.py` downloads the CVSS records again and writes `data/cve_data_new.json` for comparison
- `fetch_pool.py` redraws `cve_pool.json`; it needs the full EPSS file of that commit saved as `data/epss_20260828_full.csv`

Seeds are fixed in the scripts, and results do not depend on Python's hash seed. Only the timing figures vary between machines.
