# Password Strength Checker

[![tests](https://github.com/helixaau/password-strength-checker/actions/workflows/tests.yml/badge.svg)](https://github.com/helixaau/password-strength-checker/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)

A small command-line tool that estimates how strong a password is and explains **why**.

## What it does

- Calculates **entropy** in bits from the password's length and character set.
- Flags passwords found in a **common leaked-password list** (including simple leetspeak like `P@ssw0rd`).
- Detects **patterns** that make passwords easier to guess: sequences (`1234`, `qwer`, `dcba`) and repeats (`aaa`).
- Gives a score from 0 (very weak) to 4 (very strong), a rough offline crack-time estimate, and concrete suggestions.
- Reads the password with a hidden prompt so it doesn't end up in your shell history.

## The concept behind it

Password strength is about how many guesses an attacker needs.

- **Entropy**: a random password from a set of `N` characters with length `L` has `L x log2(N)` bits of entropy. Each extra bit doubles the guesses needed. This is why **length beats complexity**.
- **Dictionary attacks**: attackers don't guess randomly. They try leaked passwords first, so a "complex-looking" password that appears in a breach is weak.
- **Patterns** shrink the real search space far below the naive entropy figure.
- The crack-time estimate assumes an offline attack at about 10^10 guesses per second against a fast, unsalted hash. That's why sites should store passwords with slow, salted hashes (bcrypt, scrypt, Argon2).

Further reading: [NIST SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html), section 5.1.1 (memorized secrets).

## Usage

Requires Python 3.8+. There are no third-party dependencies.

```bash
git clone https://github.com/helixaau/password-strength-checker.git
cd password-strength-checker
pip install .                          # optional: adds a `password-checker` command
```

```bash
python3 -m password_checker            # hidden prompt
python3 -m password_checker --json     # machine-readable output
printf 'password\nv7#Lq!9zR2@mXp4&Kd\n' | python3 -m password_checker --stdin
```

Example output:

```
Strength : [#----] very weak (10.0 bits)
Length   : 8   charset size: 26
Offline crack estimate: instantly
  ! This password appears in common leaked-password lists.
  - Use at least 12 characters - length matters most.
  ...
```

## Tests

```bash
python3 -m unittest discover -v
# or, with pytest installed (pip install -r requirements-dev.txt):
python3 -m pytest
```

## Project layout

```
password_checker/
  checker.py              # scoring logic
  cli.py                  # command-line interface
  common_passwords.txt    # small sample of leaked passwords
tests/
  test_checker.py
```

## Limitations

- The bundled common-password list is a short sample. A real tool would use a large list or the [Have I Been Pwned k-anonymity API](https://haveibeenpwned.com/API/v3#PwnedPasswords).
- Entropy is an estimate. Tools like `zxcvbn` model human patterns in much more detail.

## Ethical use

This tool is for checking **your own** passwords and for learning. Don't use it to process other people's passwords without their consent, and never paste a real password into a tool or website you don't trust.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and report security problems privately as described in [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
