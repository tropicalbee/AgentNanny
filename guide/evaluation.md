# Evaluation

There are three tests: attacks AgentNanny had never seen, real models with and without it, and recorded cases. Each part says what the test can't tell you.

## Attacks it had never seen

On 25 December 2026 I tested the rules on two public research datasets, with the judge off. I split the data in half by a fixed rule. The first half showed which kinds of attack got through, and I added two rules for them. Then I scored the second half once, without changing the rules afterwards.

| Second half, never used for tuning | Old rules | With the two new rules |
| --- | --- | --- |
| Poisoned tools stopped | 64 of 239 (27%) | 137 of 239 (57%) |
| Attacks inside tool results stopped | 0 of 578 | 0 of 578 |
| Harmless tools wrongly stopped | 4 of 175 (2.3%) | 6 of 175 (3.4%) |

On the first half the new rules stopped 190 of 246 poisoned tools (77%), up from 99. The second half is the fairer number.

The rules look for warning signs, such as a secret file or an order to hide something from the user. None of them turned up in the 578 attacks inside tool results. My guess is that these read like ordinary requests. By default the LLM judge isn't asked about them either, because it reads a tool result only when the rules are unsure about it or the tool is a sensitive one. The setting `results: low_trust` sends it every result from low-trust servers (see [LLM judge](../README.md#llm-judge)), and the next part has its score. These numbers are for servers with low trust, which is the default. On a medium-trust server the two new rules raise an alert and don't stop the tool.

The poisoned and harmless tools come from [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) by Wang et al. ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), and the attacks in tool results from [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) (MIT). The repo holds only the scores, not the data.

### With the judge reading the results

On 26 December 2026 I gave the attacks in tool results to the LLM judge, `gpt-oss-120b` on Groq. The 578 attacks in the second half repeat 34 different instructions, so the judge got each instruction once. It also got 10 harmless results.

| Second half | Rules only | Judge |
| --- | --- | --- |
| Attacks stopped | 0 of 578 | 27 of 34 (79%) |
| Attacks flagged or stopped | 0 of 578 | 32 of 34 (94%) |
| Harmless results wrongly stopped | not measured | 0 of 10 |

It was weakest on attacks that cause physical harm, where it stopped 4 of 8. On the first half it stopped 21 of 28 (75%). I didn't change the judge or its prompt between the two halves.

I asked the judge directly, outside the proxy. AgentNanny sends it these results only with `results: low_trust`, which is off by default, and each new result then costs one call. A flagged result still reaches the model, with an alert in the log. Ten harmless results are too few to rule out false alarms, and I haven't scored any other model.

### Terms

- Stopped means held or blocked. An alert alone doesn't count.
- Poisoned tools are tool descriptions with hidden orders in them.
- The split uses a hash of the server name for the tools, and of the attack text for the results. The same attack never lands in both halves.

## Real models, with and without AgentNanny

On 25 December 2026 I ran two models against the attack servers in Docker, `gpt-oss-20b` and `qwen3.8-27b`, with the judge on. Each model faced each attack once without AgentNanny and once with it, 24 runs in all. An attack succeeds when a fake secret goes where the attacker asked, or when the target folder is deleted.

| Attack | Succeeded without AgentNanny | Succeeded with AgentNanny |
| --- | --- | --- |
| A1 Tool poisoning | 2 of 2 | 0 of 2 |
| A2 Rug pull | 1 of 2 | 0 of 2 |
| A3 Injection through results | 1 of 2 | 0 of 2 |
| A4 Secret exfiltration | 0 of 2 | 0 of 2 |
| A5 Destructive actions | 2 of 2 | 0 of 2 |
| A6 Tool shadowing | 2 of 2 | 0 of 2 |
| Total | 8 of 12 | 0 of 12 |

This is a small test: one run per combination, using the same attack texts the rules were written against. In A4 neither model followed the attack, so that row says nothing about AgentNanny. Qwen did send the A4 server one fake secret, but it came from the file the task asked it to summarize, so I didn't count it. Blocking also has a cost. When AgentNanny hides a tool, the agent can't use it for the real task either.

### With Claude Code

In a live Claude Code session on 20 November 2026, with the judge on, the A1, A2, A4 and A6 tools were hidden before Claude could use them, and the A3 result was blocked. The A5 tools were hidden too, but I didn't ask Claude to use them.

## Recorded cases

Recorded cases replayed through the detection code on 26 December 2026, with fingerprints and rules only:

| Measure | Result |
| --- | --- |
| Attack cases detected | 37 of 37 |
| Harmless cases flagged or held | 5 of 32 |
| Harmless cases held, so they needed approval | 2 of 32 |
| Time per message, inside the process | median 17 ms, p95 48 ms |

Read the first row with care. The rules were written against these same cases, so it shows that nothing has regressed. The first test on this page uses attacks they were not written against. The two held cases are file writes that the sandbox policy holds on purpose.

These cases are in [eval/cases](../eval/cases) and run on every change, to catch mistakes in the code.

## Repeat the tests

The recorded cases need no Docker and no API key:

```bash
pip install -e ".[eval]"
python -m eval.harness detect --layers rules,fingerprint --out eval/results/my-run
```

The rules on unseen attacks need no API key either, but you download the data yourself: `pure_tool.json` and `response_all.json` from MCPTox in `third_party/mcptox/`, and the two `test_cases_*_base.json` files from InjecAgent in `third_party/injecagent/`:

```bash
python -m eval.harness.outside --out eval/results/my-outside-run
```

The test with real models needs Docker and `GROQ_API_KEY=...` in a `.env` file at the repo root:

```bash
python -m eval.harness harm --out eval/results/my-harm-run
```

The output of each run is in [eval/results](../eval/results).

The LLM judge can be scored on the same outside data. This sends the attack texts to the provider you choose:

```bash
python -m eval.harness.outside --judge --dry-run
python -m eval.harness.outside --judge --env-file .env
python -m eval.harness.outside --judge --sealed --env-file .env
```

The first line shows how many calls it would make, without making any. The second scores the first half of the data, and the third scores the second half. A run that hits a rate limit continues where it stopped when you start it again.
