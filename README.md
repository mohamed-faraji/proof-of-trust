# Proof of Trust (PoT) — verifiable runtime checks for IoT devices

PoT asks, at every session, whether the expected IoT device is answering and still performs its
declared function. A gateway (the *Oracle*) challenges the device with one operation from its
certified capability catalogue, with a fresh nonce and, for actuators, a random set-point, and
decides from the signed answer. The peers of a permissioned Hyperledger Fabric network recompute
the decision from the raw signed evidence and commit it only if they obtain the same result;
otherwise the provisional access is revoked.

This repository contains the code and data of the paper:

> M. Faraji, M. Ayache, H. El Bakkali, *Proof of Trust: verifiable runtime checks that IoT devices
> still perform their declared function*, submitted to Scientific Reports (2026).

## Contents

| Folder | What it is |
|---|---|
| `oracle/` | `pot_core.py`, the single specification of the decision function (Python); the gateway `multi_profile_oracle_v7.py`; device models `pot_devices.py`; MQTT v5 device simulator; the policy `policy_v7.json` |
| `chaincode/` | Fabric chaincode `potcc` (Go). `potcore/decide.go` is a line-by-line port of `pot_core.decide`; `potcore/decide_test.go` checks parity on 34,560 vectors (`testdata/parity_vectors.jsonl.gz`) |
| `gateway/` | `potgw`, a local ledger client built on the Fabric Gateway SDK (Go, dependencies vendored, builds offline) |
| `bench/` | Replay bench and experiment runner used for the detection, selection and relay results |
| `vm/` | Testbed scripts: end-to-end run, phase 2 with load from a separate host, batch-timeout update, load generator, summary; `vm/pc/` runs the load generator from Windows |
| `results/` | Per-session results of all replay experiments, tables, calibration choice, AHP sensitivity, and the raw testbed measurements of Table 2 (`results/testbed/`) |
| `pot_calibration_v1_8.json` | Calibration descriptor (also archived separately, see the paper) |

## Quick checks

```bash
# 1. The policy used in the paper
sha256sum oracle/policy_v7.json
# 5f17764dd56c11cd4486774434a605f666fcd02e947c8ee9f8a9801569aab11d

# 2. Go/Python parity (Go >= 1.21)
cd chaincode && go test ./potcore/ -v

# 3. Regenerate the policy from the calibration file
cd oracle && python3 pot_core.py ../pot_calibration_v1_8.json /tmp/policy.json

# 4. Re-run the replay experiments (Python 3.10+, cryptography)
cd bench && python3 run_experiments.py main
```

The testbed needs Hyperledger Fabric 2.5 `test-network` with a channel `potchannel`, EMQX 5.8 and
Go/Python on the same machine; see the comments at the top of `vm/vm_e2e_test.sh`. The scripts read
only paths from a local `fabric_env.sh` (template in `vm/`); no key or certificate is stored in this
repository.

## Notes

* Device keys in the code are **deterministic test keys** derived from a fixed domain string. A real
  deployment stores a device key in a secure element.
* Code comments are partly in French.
* `gateway/vendor/` contains third-party modules under their own licences (Apache-2.0, BSD).

## Licence

Academic and research use only; see `LICENSE`. Commercial use requires a written agreement with the
authors. Data in `results/` are released under CC BY-NC 4.0.

## How to cite

See `CITATION.cff`. Please cite the paper and the archived release (DOI on the Zenodo badge once
published).

Contact: Mohamed Faraji, mohamed_faraji4@um5.ac.ma
