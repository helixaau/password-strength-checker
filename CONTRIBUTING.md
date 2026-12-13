# Contributing

Thanks for your interest in improving this project! It's a small learning tool, so contributions that keep it simple and well explained are most welcome.

## Getting started

```bash
git clone https://github.com/helixaau/password-strength-checker.git
cd password-strength-checker
python3 -m unittest discover -v
```

No third-party packages are needed to run or test the tool. `pytest` is optional (`pip install -r requirements-dev.txt`).

## Making a change

1. Open an issue first for anything bigger than a small fix, so we can agree on the approach.
2. Create a branch from `main` (for example `fix/leetspeak-detection`).
3. Keep changes focused, and add or update tests in `tests/`.
4. Make sure all tests pass: `python3 -m unittest discover -v`.
5. Open a pull request and fill in the template.

## Style

- Python 3.8+ and the standard library only.
- Follow [PEP 8](https://peps.python.org/pep-0008/) and keep functions small with clear names.
- Explain the *why* of any security reasoning in comments or the README.

## Ground rules

- Never commit real passwords or leaked credential dumps. Small, well-known sample lists only.
- Be respectful; see the [Code of Conduct](CODE_OF_CONDUCT.md).
