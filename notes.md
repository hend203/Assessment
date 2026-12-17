# Submission notes

## Layout
`task-1-log-analyzer/`, `task-2-flask-audit/`, `task-3-ai-prompt-app/`, `task-4-ansible-bonus/` – each has its own README with setup, run steps, assumptions and limitations. `screenshots/` holds the key evidence (each task folder has the full set).

## Creative addition (AI)
* **Incident correlation** (Task 1 `--incidents`, Task 2 dashboard): merges symptoms that occur together on one device and gives a causal-order-aware probable cause.
* **AI Audit Assistant** (Task 2, `/assistant`): an LLM - Groq via `Groq_API_KEY` (or Claude via `ANTHROPIC_API_KEY`) - turns validations + log risks + incidents into a prioritised report with vendor-specific fix commands; offline rule-based fallback otherwise. Untrusted-data prompt design, graceful fallback and tests are described in the Task 2 README.

## What was verified
* Task 1: run on the 4 supplied log files (109 events, 38 risk rows: 1 Critical / 6 High / 13 Medium / 18 Low); 6 unit tests.
* Task 2: (incl. AI assistant, offline path in a browser; Claude path with mocked HTTP) run with the 7 supplied configs + 4 logs in a real browser (Chromium) – screenshots; exports generated; 3 tests covering the parsers, validation rules, CSRF, upload errors and exports.
* Task 3: mock mode run in a browser; the real-API path and all its error branches were tested **only with a mocked HTTP layer** – no API key was available, so please try it once with your own key.
* Task 4: `--syntax-check` passes; ping + playbook ran twice (second run `changed=0`) **against a local container pretending to be two VMs**, not real VMs. Replace the evidence with output from your own two VMs.

## Judgement calls worth knowing about
* The sample logs are `.txt`; the brief says `.log`. The analyzer reads both.
* "CPU exceeded 80%" is *not* a spike because the brief says "greater than 80". Two log lines are affected (documented in Task 1 README, one constant to change).
* Rules the brief leaves open (BGP pair risk, thermal levels, multi-source SNMP, input errors, how to tell a legitimate shared link subnet from an overlap) are documented in each README and are constants / small functions that are easy to change.
* Git history was created in logical steps (one commit per deliverable) with a placeholder author – re-author or squash to taste before pushing to your own repository.
