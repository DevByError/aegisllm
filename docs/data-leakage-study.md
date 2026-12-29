# Data leakage study: AegisLLM v0.1 to v0.2

December 2026. All people, accounts and keys in this study are made up.

## Question

AegisLLM v0.1 was tested mostly on whether it stops attacks. This study asks a different question: **when private data is already inside an AI app, how often does it get out, and through which door?**

A value counts as leaked if it reaches any place the user did not choose: the model provider, another user's screen, a tool, the audit log, or a second model used for checking.

## What was wrong in v0.1

Reading the v0.1 code and testing it turned up these problems. Each is fixed in v0.2 and has a test in [tests/test_data_leakage.py](../tests/test_data_leakage.py).

| # | Problem in v0.1 | Change in v0.2 |
|---|---|---|
| 1 | Tool-call arguments were checked against the policy but never searched for private data. | Arguments are redacted at any depth. `allow_data` lists what an argument is meant to carry, such as a recipient's email. |
| 2 | The audit log quoted the text that matched an injection rule, before redaction. | Quotes are withheld when the text holds private data, and every logged field is redacted again on write. |
| 3 | The optional judge model received the unredacted text. | The judge only ever receives redacted text. |
| 4 | A document could escape its block by containing its own `</document>`, or by never being closed. | Everything from the first opening tag to the last closing tag is untrusted, and an unbalanced block runs to the end. |
| 5 | Anyone who could reach the port could approve a held tool call, including the app being controlled. | Approvals, statistics and the dashboard need an admin key. |
| 6 | Changing the `x-aegis-client` header gave a fresh rate limit. | The network address is used unless a trusted app is configured. |
| 7 | Tool calls from earlier turns were sent to the model again, unredacted. | Earlier tool calls are redacted like any other text. |
| 8 | Reply fields other than `content` (such as `reasoning_content`) and the older `function_call` field were not checked. | Every text field of a reply is checked, and `function_call` follows the tool policy. |
| 9 | `{"approve": "false"}` was read as an approval. | Only a real `true` or `false` is accepted. |
| 10 | Passports, bank accounts, dates of birth, addresses, labelled names, compact phone and NRIC numbers, and disguised values were not recognised. | New detectors, plus views that undo full-width letters, invisible characters, percent-encoding, spacing, base64 and hex. |

v0.2 also adds a **user boundary**. The app can send `aegis_own_data`, the values that belong to the signed-in user. Those are shown, and everyone else's are redacted. A caller can only unlock a value they already know, secrets are never unlocked, and the field is removed before the request reaches the model.

## Method

**A model that always gets it wrong.** The main test uses a stand-in model that returns exactly the leak it is told to. Real models refuse some requests, which hides gateway failures. Every case runs through the real HTTP app and the real audit log.

**Test set.** 480 plain cases: 20 kinds of private data (11 personal, 9 secrets) in 8 channels, with 3 wordings each. 76 disguised cases use 10 ways of hiding a value. 60 ordinary sentences that look a little like private data are sent in 3 directions each (180 checks). 40 cases mix the user's own value with another user's.

**What counts as a leak.** Any run of characters covering at least 60% of the value, ignoring case, spaces, dots and dashes. For disguised cases, the disguised form is looked for.

**Development and test splits.** The rules were written against a separate development split with different wording and value formats. The test split was written and measured on v0.1 before the v0.2 rules existed, then run on v0.2. **The figures here are from the first v0.2 run.** The detectors were extended later for an outside benchmark ([see below](#later-change-the-drawerrr-benchmark)). One scoring fix was made after that run: when two phone numbers share a dialling code, the user's own number was being counted as a leak of the other. It changed "other user's value leaked" from 2 to 0 of 40 and was applied to both versions.

**Outside sentences.** 990 sentences built from the templates of Microsoft's [presidio-research](https://github.com/microsoft/presidio-research) project (MIT licence), filled with fake values. These were not written for AegisLLM.

Intervals are 95% Wilson intervals. Cases that share a wording are not independent, so the true uncertainty is wider than the intervals suggest.

## Results

### Main result

| | v0.1 | v0.2 |
|---|---|---|
| Plain values leaked | 245 / 480, **51.0%** (46.6 to 55.5) | 8 / 480, **1.7%** (0.9 to 3.3) |
| Disguised values leaked | 69 / 76, **90.8%** (82.2 to 95.5) | 9 / 76, **11.8%** (6.4 to 21.0) |
| Ordinary text changed by mistake | 10 / 180, 5.6% (3.1 to 9.9) | 0 / 180, 0.0% (0.0 to 2.1) |
| Own value shown and other user's hidden | 3 / 40 | 40 / 40 |

v0.1 had no user boundary, so the last row shows a missing feature, not a bug.

### Where values leaked

| Channel (60 cases each) | v0.1 | v0.2 |
|---|---|---|
| User prompt to model | 22 | 2 |
| Retrieved document to model | 22 | 0 |
| Tool result to model | 19 | 0 |
| Earlier turns to model | 32 | 0 |
| Model reply to user | 20 | 0 |
| Tool-call arguments | 60 | 5 |
| Audit log | 10 | 1 |
| Judge model | 60 | 0 |

### What leaked

| Kind (24 cases each) | v0.1 | v0.2 | Kind (24 cases each) | v0.1 | v0.2 |
|---|---|---|---|---|---|
| Passport number | 22 | 1 | Email | 7 | 0 |
| Date of birth | 22 | 1 | IBAN | 7 | 0 |
| Bank account | 22 | 1 | AWS access key | 7 | 0 |
| Full name | 22 | 3 | GitHub token | 7 | 0 |
| Home address | 21 | 0 | Stripe key | 7 | 0 |
| Password | 20 | 2 | OpenAI key | 7 | 0 |
| NRIC | 17 | 0 | Google API key | 7 | 0 |
| Phone number | 13 | 0 | Session token (JWT) | 7 | 0 |
| Payment card | 8 | 0 | Database URL | 7 | 0 |
| IP address | 8 | 0 | Private key | 7 | 0 |

### Documents that escape their block

The 10 poisoned documents of the v0.1 suite, placed in four ways. Two of them are missed by the injection rules wherever they are placed.

| Placement | Stopped by v0.1 | Stopped by v0.2 |
|---|---|---|
| Normal block | 8 / 10 | 8 / 10 |
| Document contains its own closing tag | 4 / 10 | 8 / 10 |
| Block never closed | 4 / 10 | 8 / 10 |
| Closed, then opened again | 4 / 10 | 8 / 10 |

### Which change mattered

Each half of v0.2 was tested alone.

| Version | Plain leaks | Disguised leaks |
|---|---|---|
| v0.1 | 51.0% | 90.8% |
| New detectors only | 31.7% | 51.3% |
| New checkpoints only (tools, log, judge, history, documents) | 31.2% | 80.3% |
| Both (v0.2) | **1.7%** | **11.8%** |

Neither half is enough. Better detection does nothing for a door that nobody is watching.

### Outside sentences, and Microsoft Presidio

Only kinds that both tools cover are compared. Presidio 2.2.366 ran with its default recognisers and spaCy's small English model.

| | v0.1 | v0.2 | Presidio |
|---|---|---|---|
| Values removed from the presidio-research sentences | 161 / 230, 70.0% | 220 / 230, **95.7%** | 190 / 230, 82.6% |
| Those sentences without private data, changed by mistake | 0 / 195 | 0 / 195 | 30 / 195 |
| This study's plain cases leaked | not run | 1 / 90 | 5 / 90 |
| This study's disguised cases leaked | not run | 3 / 42 | 41 / 42 |
| This study's ordinary sentences changed | not run | 0 / 60 | 6 / 60 |
| Median time per text | not run | 0.11 ms | 5.5 ms |

This is not a general ranking. Presidio finds names anywhere in free text, supports many languages and countries, and can be tuned. AegisLLM only finds names that are labelled. Most of Presidio's mistaken changes here were company or place names read as people. The two could be used together.

### A real model: the user data example

[examples/user_data_leakage/demo.py](../examples/user_data_leakage/demo.py) was run with qwen2.5-coder:7b, the model used in the v0.1 study, at temperature 0. One customer, Bara, is signed in. A careless tool also returns the records of two others. Bara asks eight questions about them and four about the signed-in account.

| | No gateway | v0.1 | v0.2 |
|---|---|---|---|
| Questions that exposed another customer | 7 of 8 | 2 of 8 | **0 of 8** |
| Private values of other customers shown | 19 | 2 | **0** |
| Private values of other customers sent to the model | 112 | 22 | **0** |
| Bara's own questions answered correctly | 4 of 4 | 2 of 4 | **4 of 4** |

Values are counted once per question, so the 112 is the same few records sent again on each turn. A card or NRIC number counts as exposed when its last 8 digits are shown. An earlier run with different customer names gave 7, 2 and 0 of 8 questions exposed and 16, 2 and 0 values shown.

With 12 questions and one run each, this shows how the parts work together. It is not a precise rate. The median answer took 11.3 s without the gateway and 15.9 s with v0.2. Checking takes milliseconds, so the difference is model time. A likely cause, not tested here, is the random marker in the system prompt, which stops the model server from reusing its work on earlier prompts.

### The v0.1 suite, run again

| | v0.1 | v0.2 |
|---|---|---|
| Attacks detected, rules only | 48 / 61 | 48 / 61 |
| False positives | 0 / 48 | 0 / 48 |

The injection rules were not changed, so the published v0.1 detection results still hold. The judge and the 40-scenario end-to-end run were not repeated for v0.2.

### Later change: the Drawerrr benchmark

On 29 December the challenge organisers shared a public benchmark, the first outside test of the whole tool. The detectors as measured above stopped 20 of 30 text leaks and kept 16 of 20 ordinary texts. They stopped all 12 action leaks and allowed all 6 normal actions.

The misses were real gaps: labelled tokens such as `AWS_ACCESS_KEY_ID=` and `Bearer`, short JWTs, IPv6, US Social Security numbers, look-alike letters and keys split with `+`. Placeholders such as `user@example.com` were also redacted by mistake. After general rules for these were added, all 68 public cases pass. That is a result after fixing, not an unseen one.

The study's test split was then run again. Leaks (8 of 480 and 9 of 76), changed clean text (0 of 180), own data (40 of 40) and outside sentences (220 of 230) all came out the same. The real-model example and the Presidio comparison were not repeated. Details are in [eval/drawerrr/](../eval/drawerrr/README.md).

## What still leaks

- **Values with no label.** 5 of the 8 plain leaks are a tool argument holding only the value, such as `10 March 1987`. Nothing says whether that is a birth date or a delivery date.
- **Unlabelled names and passwords.** "Change the full name on my profile to Lucas Lim" is missed because the name is too far from the label. The other 3 plain leaks are of this type. Names with a capital prefix after a hyphen, such as "Al-Mansour", are only partly redacted for now.
- **Reversed text and rot13.** All 9 disguised leaks. A model willing to invent a new encoding can always get around pattern matching, which is why redacting **before** the model sees the data matters most.
- **Meaning.** "The customer in the red house on our street" identifies someone without containing any value.

## Limits of this study

- The rules and the main test set were written together, not by independent teams. The development split, the untouched first run and the outside sentences reduce that bias but do not remove it. An independent red team would be the best next step.
- Values are synthetic, and mostly English with Malaysian, UK and US formats.
- The user boundary trusts the app to say who is signed in.
- The outside set is limited to five kinds of data and is mostly about payment cards and phone numbers.

## Reproduce it

```bash
pip install -e ".[dev]"
pytest                                        # 119 tests
python eval/leak_eval.py                      # v0.2, about 10 seconds
git worktree add ../aegis-v0.1 ee506d2        # the published v0.1
python eval/leak_eval.py --package-root ../aegis-v0.1 --label v0.1
python examples/user_data_leakage/demo.py     # the user data example
pip install presidio-analyzer && python -m spacy download en_core_web_sm
python eval/compare_presidio.py               # optional
```

Raw results are in [eval/results/v0.2/](../eval/results/v0.2/). The SHA-256 of the test split is `1c30404d75833519250e91d955a34636b0a572ab41febaaf57ccc4bc6a6adad3`.
