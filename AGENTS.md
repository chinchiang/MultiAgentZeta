## Project documents

Before editing `docs/toolkit/`, `GLOSSARY.md`, or `docs/adr/`, read `docs/toolkit/README.md`: document roles, shared version rule, `TK-` requirement format, per-revision checklist. The version rule also covers `CODING_STANDARDS.md`, the agent instructions, `.github/workflows/`, `.githooks/` and the check tools CI runs (listed in the README's version rule): a change to any of them needs a bump. Terms follow `GLOSSARY.md`.

Before committing doc changes, run `python3 -I docs/toolkit/tools/build.py --check` and review the diff against `CODING_STANDARDS.md`. The pre-commit hook needs `git config core.hooksPath .githooks` once per clone.

## Toolkit prototype

Code lives in `toolkit/`, samples in `samples/`. Fast tests: `python3 -I -m unittest discover -s toolkit/tests -t .` (install from the hash-pinned `toolkit/requirements.lock`); one file: add `-p test_scan.py` (under `-I`, `-m unittest toolkit.tests.x` cannot import `toolkit`). Environment tests need Docker; start them with `toolkit/tools/run-env-tests.sh NAME [-p …] [-k …]`, which runs them detached from the session, and check with `--status NAME`. Live model tests send real requests and cost money, so ask first: `MAZ_LIVE_MODEL_TESTS=1` with the provider's key, `-k test_live_`; to keep a run's responses as fixtures, use `toolkit/tools/capture_live.py` (its docstring). CI: look at a commit's runs once with `python3 -I toolkit/tools/ci_status.py [COMMIT]`; while it exits 3, wait with one background `sleep` of the seconds its last line gives, then look again.

## Agent skills

- **Issue tracker**: GitHub Issues (`chinchiang/MultiAgentZeta`). See `docs/agents/issue-tracker.md`.
- **Triage labels**: canonical names, unchanged. See `docs/agents/triage-labels.md`.
- **Domain docs**: single-context (`GLOSSARY.md`, `docs/adr/` at the root). Before exploring or naming a domain concept, see `docs/agents/domain.md`.
