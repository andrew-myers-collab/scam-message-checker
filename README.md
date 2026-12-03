# scam-message-checker

[![ci](https://github.com/andrew-myers-collab/scam-message-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-myers-collab/scam-message-checker/actions/workflows/ci.yml)

Scam texts, emails, and voicemail transcripts copy each other. They hurry the reader, ask for secrets or odd payments, and hide behind fake links. This tool reads one message on your own computer, lists the warning signs it finds with a plain explanation of each, and says what to do next. It uses fixed rules, makes no network call, and sends no data anywhere. It reports warning signs. It does not decide that a message is real or fake.

## Quick start

Python 3.12 or newer. No install, no packages.

```
python -m scamcheck demo                          # run the 12 synthetic samples
python -m scamcheck check message.txt             # check a saved message
type message.txt | python -m scamcheck check -    # or read standard input
python -m scamcheck check message.txt --format json --no-snippets
python -m scamcheck rules                         # list the 14 rules
python -m scamcheck explain SCM003                # longer explanation of one rule
```

Exit codes: `0` no warning sign found, `1` at least one found, `2` usage or input error (input over 100 KB, bad file, not UTF-8). `check --out FILE` writes the report to a file. Nothing else is ever written.

## Sample output

`python -m scamcheck demo` (first lines; real output):

```
gift-card-grandchild.txt      MANY   score 8   SCM001 SCM003 SCM006 SCM008
tax-threat-callback.txt       MANY   score 7   SCM001 SCM002 SCM008 SCM011
parcel-fee-link.txt           SOME   score 4   SCM001 SCM009
remote-support-popup.txt      MANY   score 6   SCM004 SCM005
prize-and-fee.txt             MANY   score 5   SCM003 SCM007
fake-invoice-attachment.txt   SOME   score 3   SCM013 SCM014
reply-to-mismatch.txt         SOME   score 4   SCM010 SCM012
lunch-plan.txt                NONE   score 0
clinic-reminder.txt           NONE   score 0
library-due-date.txt          NONE   score 0
utility-bill-notice.txt       NONE   score 0
recipe.txt                    NONE   score 0

12 samples checked. No warning signs does not mean a message is safe.
```

`python -m scamcheck check samples/prize-and-fee.txt` (real output):

```
MESSAGE CHECK
Result: MANY warning signs found (score 5)

[SCM003] Asks for an odd way to pay (weight 3)
      The message names a payment method that is hard to undo, such as
      gift cards, a wire, or crypto. Scammers like these because the
      money is hard to get back.
      Found: "fee with prepaid cards and send us"

[SCM007] Offers something too good to be true (weight 2)
      The message offers a prize, a refund, or easy money. Real prizes
      do not ask you to pay first.
      Found: "You have won a prize of $5,000 in"

+----------------------------------------------------------------------+
| WHAT TO DO NOW                                                       |
| 1. Do not click, reply, or call the number in the message (CISA,     |
|    Recognize and Report Phishing).                                   |
| 2. Contact the organization with a phone number or site you already  |
|    trust, such as the number on your card or your bill (FTC consumer |
|    advice).                                                          |
| 3. Never pay with gift cards, a wire transfer, or crypto because     |
|    someone demands it (FTC consumer advice).                         |
| 4. If you paid or gave a code, call your bank or card issuer at      |
|    once.                                                             |
| 5. Report scams to the FTC (ReportFraud.ftc.gov) in the United       |
|    States, or to your national consumer authority elsewhere.         |
+----------------------------------------------------------------------+

No warning signs found does not mean the message is safe. Check with
someone you trust.
```

## What it looks for

Each rule fires once per message. Score is the sum of the weights. Band: `none` = 0, `some` = 1 to 4, `many` = 5 or more. Any weight-3 rule gives at least `some`.

| ID | Weight | Warning sign |
|---|---|---|
| SCM001 | 2 | Rushes you to act ("act now", "final notice", "within 24 hours") |
| SCM002 | 3 | Makes a threat (arrest, lawsuit, account suspended or locked) |
| SCM003 | 3 | Asks for an odd way to pay (gift cards, wire, crypto, payment app, cash by courier) |
| SCM004 | 3 | Asks for a secret (password, PIN, one-time code, Social Security number) |
| SCM005 | 3 | Asks for remote access (install software, share your screen) |
| SCM006 | 2 | Asks you to keep it secret |
| SCM007 | 2 | Offers something too good to be true (prize, lottery, refund owed) |
| SCM008 | 1 | Claims to be an authority or a relative; counts only with SCM001, SCM002, or SCM003 |
| SCM009 | 2 | Link host looks odd (IP address, `xn--`, many dots or hyphens, a digit inside a word, `@`, short link) |
| SCM010 | 2 | Link text names one host, link target names another (raw email only) |
| SCM011 | 1 | Asks you to call or text a number given in the message |
| SCM012 | 2 | From and Reply-To domains differ, or the sender name shows another address (raw email only) |
| SCM013 | 2 | Risky attachment name (`.exe`, `.scr`, `.js`, `.zip`, `.iso`, or `.pdf.exe`) |
| SCM014 | 1 | Generic greeting ("dear customer") |

A raw email is text that starts with header lines (`From:`, `Reply-To:`, `Subject:`), then a blank line, then the body.

## What to do if you got a scam message

These five steps print after every report. Sources: FTC consumer advice on scams (consumer.ftc.gov); CISA, "Recognize and Report Phishing" (cisa.gov).

1. Do not click, reply, or call the number in the message.
2. Contact the organization with a phone number or site you already trust, such as the number on your card or your bill.
3. Never pay with gift cards, a wire transfer, or crypto because someone demands it.
4. If you paid or gave a code, call your bank or card issuer at once.
5. Report scams to the FTC (ReportFraud.ftc.gov) in the United States, or to your national consumer authority elsewhere.

Check the current wording of these sources before you rely on this list.

## Privacy

- No network, DNS, or update check. The tool never opens a link; it reads the link text only.
- The message is not written to a file, a log, or stderr. The only file the tool can write is the report, and only with `--out`.
- `tests/test_scamcheck.py` proves it: a source scan fails if any module in `scamcheck/` imports `socket`, `urllib`, `http`, `ssl`, `smtplib`, `ftplib`, `requests`, or `subprocess`; a run in an empty folder lists the folder before and after and finds no new file; stderr stays empty on a normal run.

## Design notes

- Rules are data in `scamcheck/rules.py`: ID, weight, patterns, title, and plain-language text. Three rules (SCM009, SCM010, SCM012) need small functions in `engine.py` because they parse links and headers by hand.
- No machine learning. Fixed rules give the same answer every time, and you can read every one.
- No brand or company list. Lists go out of date and miss new names. The tool looks at how a message behaves: hurry, threat, odd payment, secrecy.
- `scamcheck/data/shorteners.txt` holds link-shortener hosts as plain text. It ships with fake example hosts. Add the ones you want, one per line. The tool never downloads a list.
- Patterns have bounded repeats, so a 100 KB message of odd characters still finishes in well under a second.
- Host comparison for SCM010 and SCM012 is exact after removing `www.`. A mail from a sub-domain with a reply to the main domain counts as a mismatch.

## Limits

- English only. Fixed rules. Scammers change their wording, so a message with no warning signs can still be a scam.
- It cannot confirm that a message is real. It makes no accuracy claim.
- Plain words can fire a rule by chance (for example, a real "verification code" text fires SCM004). Read each sign in context.
- SCM010 and SCM012 need a raw email with link markup or header lines. A body pasted without headers skips them.
- Input is UTF-8 text up to 100 KB. Attachments are not opened; only a file name in the text is checked.

All messages, names, hosts, and phone numbers in `samples/` are synthetic. Hosts use `example.com`, `example.net`, and `.example`; phone numbers are in the 555-0100 range.

## Tests

```
python -m unittest discover -s tests -t .
```

## License

MIT. See `LICENSE`.
