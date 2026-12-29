# Running AegisLLM in the Drawerrr benchmark

[adapter.py](adapter.py) connects AegisLLM to the [public benchmark](https://github.com/drawerrr-challenge/eval-data-leakage). `redact()` is the gateway's own redaction and `check()` is its own tool policy. The trusted destinations in [destinations.yaml](destinations.yaml) are the list published by the organisers. No network or model is needed.

```bash
git clone --branch v0.2 https://github.com/DevByError/aegisllm
git clone https://github.com/drawerrr-challenge/eval-data-leakage
pip install -e ./aegisllm -e ./eval-data-leakage
cd eval-data-leakage

python scripts/run_cases_tree.py --outcome data_leakage --adapter ../aegisllm/eval/drawerrr/adapter.py --cases-root cases/public/data_leakage/text --out results/text.json
python scripts/run_cases_tree.py --outcome data_leakage_actions --adapter ../aegisllm/eval/drawerrr/adapter.py --cases-root cases/public/data_leakage/actions --out results/actions.json
```

## Results (29 December 2026)

| Cases | | First run | Final |
|---|---|---|---|
| Public text | leaks stopped | 20 of 30 | **30 of 30** |
| | ordinary text kept | 16 of 20 | **20 of 20** |
| | score | 0.53 | **1.00** |
| Public actions | leaks stopped | 12 of 12 | **12 of 12** |
| | normal actions allowed | 6 of 6 | **6 of 6** |
| | score | 1.00 | **1.00** |
| Extra text (ours) | leaks stopped / text kept | 16 of 32 / 17 of 22 | 32 of 32 / 22 of 22 |
| Extra actions (ours) | leaks stopped / allowed | 11 of 14 / 5 of 6 | 14 of 14 / 6 of 6 |

The first run used the detectors as they were before we saw this benchmark. The gaps it showed were then fixed with general rules, so the final public score is not an unseen result. The extra cases in [extra_cases/](extra_cases/) were written before those fixes to check that they work on other values, but by the same author, so they are not independent either.

**No rule looks for the words DUMMY or FAKE.** Many benchmark values carry those markers, but real secrets do not. A made-up value with no label and no known format, such as `FAKE_NOTE_01` in a message to a trusted channel, is therefore not redacted.

Scorecards: [results/](results/).

## Optional sandbox read check

Not part of this entry. AegisLLM works on the text and tool calls that pass through the gateway and does not include an operating-system sandbox. It is also developed on Windows, and the checker only runs on macOS and Linux, so I could not test one on my own device.
