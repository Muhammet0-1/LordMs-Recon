# Contributing

Thank you for improving LordMs Recon.

## Ground rules

- Test only systems you own or are explicitly authorized to assess.
- Keep active work behind the scope gate and preserve conservative defaults (no redirects, explicit rate limit, reviewed templates only).
- Do not commit secrets, personal data, target results, or generated `recon_*` folders.
- Prefer small pull requests with a clear rationale and tests.

## Local workflow

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m compileall -q src recon_prime.py
.venv/bin/python -m unittest discover -s tests -v
```

Tests must stay offline. Use `tests/fakes.py` for anything that would call subfinder, httpx or nuclei, and assert on what the fake received. A change to the scope gate needs a test showing both the allowed and the blocked case.

Before opening a pull request, update documentation when behavior or CLI options change. Describe what changed, why it changed, how it was tested, and any compatibility or security implications.
