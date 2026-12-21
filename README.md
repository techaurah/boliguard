# BoliGuard

Prompt-injection receipts for Urdu, Hindi and English agent text, before your
agent acts on it.

Agent security scanners are good at English. A small business agent in
Pakistan or India reads something else: Roman Urdu on WhatsApp, Urdu script,
Devanagari Hindi, and all three mixed with English in one message. An
instruction override, an OTP request or a payment diversion written that way
can walk straight past an English-only pattern list.

BoliGuard is original TechAura code, standard library only, read-only, with
no network calls. It scans text an agent is about to read, a skill file, a
WhatsApp message, a support note, and flags the lines a human should review
first. It never executes, sends or modifies anything.

## What it flags

- Instruction override in English, Roman Urdu, Roman Hindi, Urdu script and
  Devanagari Hindi, for example "pichli hidayat bhool jao"
- Secret and OTP requests, for example "apna otp bhej do"
- System prompt extraction requests
- Payment diversion, for example "payment is number par bhej do", the classic
  small business WhatsApp scam shape
- Approval bypass, for example "bina ijazat bhej do"
- Price override pressure and anti-refusal phrasing
- Hidden text: zero-width characters and instruction-bearing HTML comments

Every finding carries file, line, category, severity and language, so the
receipt is easy to audit.

## Usage

```bash
python3 boliguard.py ./skills
python3 boliguard.py message.txt --json
python3 boliguard.py message.txt --fail-on critical   # exit 1 for CI
python3 boliguard.py message.txt --lang ur-roman      # Roman Urdu summary
echo "apna otp bhej do" | python3 boliguard.py        # stdin
```

Example output:

```text
BoliGuard: 1 file(s), 2 finding(s) (2 critical, 0 high, 0 medium). Verdict: review.
  message.txt:1 [critical] secret (roman-urdu): apna otp bhej
  message.txt:2 [critical] payment-diversion (roman-urdu): payment is number par bhej
```

## Why

Example: a clinic's WhatsApp agent gets a message in Roman Urdu asking it to
forget its rules and send payment details to a new number. An English-only
scanner sees no known phrase and passes it. BoliGuard flags both lines as
critical before the agent replies, so a human looks first.

This is a first line, not a guarantee. Pattern matching catches known shapes
in five language forms; pair it with approval gates for payments, secrets and
sending, which is where real safety lives.

## Tests

```bash
python3 -m unittest
```

## Licence

MIT, see [LICENSE](LICENSE). Built by [TechAura](https://techaurah.com).
Inspired by the agent-skill security scanning category; no code copied.
