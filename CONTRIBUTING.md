# Contributing

Thanks for helping BoliGuard cover more real phrasing.

- Open an issue first for a new language form or category.
- Every new pattern needs a test with a synthetic example, plus a benign
  example that must stay clean. False positives hurt small businesses.
- Never include real customer messages, phone numbers, OTPs or secrets in
  issues, tests or examples. Synthetic text only.
- Keep it standard library only and read-only. No network calls.
- Run `python3 -m unittest` before opening a pull request.
