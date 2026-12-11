# Email-phishing-risk-analyzer

A small Python program that reads a list of emails, flags the ones that look like phishing, gives each a risk label (Low, Medium or High), and lists the reasons.

All sender names, brands and addresses are fictional. Every domain ends in `.example` and every IP address is from a documentation range (`203.0.113.0/24`), so no link leads anywhere real. Never open links from real suspicious emails.

## Files

| File | Purpose |
|---|---|
| `email_analyzer.py` | The analyzer. Reads a CSV of emails and prints a label and reasons for each. |
| `sample_emails.csv` | My 10 sample emails: 5 safe (`S1`–`S5`) and 5 suspicious (`X1`–`X5`), with the expected label. |
| `brands_and_shorteners.txt` | Fictional brands with their official domains, and a list of link-shortener domains. |
| `evaluate.py` | Compares my labels with the expected answers and lists false alarms and misses. |
| `results.csv` | Output of the analyzer on the sample emails. |

## How to run

```bash
python3 email_analyzer.py sample_emails.csv -o results.csv
python3 evaluate.py results.csv sample_emails.csv
```

Requires Python 3.8 or newer. No extra libraries.

## My rules

Each email gets points for every warning sign it contains. The points add up to a score.

1. **Urgent wording** (+2 per phrase, capped at +4): "immediately", "urgent", "suspended", "today", "will be locked", and similar.
2. **Asks for sensitive data** (+4): any mention of a password, OTP or one-time code, PIN, bank details, card details, CVV or social security number. Matched as whole words.
3. **Attachments**: a risky file type such as `.exe`, `.scr`, `.zip`, `.js` or a macro document adds +4. Any other attachment adds +1.
4. **Links** (found with a regular expression, trailing punctuation removed):
   - link to a raw IP address (+4)
   - link through a known shortener such as `bit.ly` (+3)
   - domain that imitates a known brand (+5). The check removes common character swaps (`1`→`l`, `0`→`o`, and so on), then compares each part of the domain with the brand name. A match of 80% or more counts as a lookalike. For example, `acmebnak.example` is flagged as imitating `acmebank.example`.

**Labels:**
- **High**: score of 7 or more **and** at least 2 reasons.
- **Medium**: score of 3 or more.
- **Low**: anything below 3.

## Results

| id | Expected | Got | Score | Reasons |
|---|---|---|---|---|
| S1 | Low | Low | 0 | No warning signs |
| S2 | Low | Low | 0 | No warning signs |
| S3 | Low | Low | 0 | No warning signs |
| S4 | Low | **Medium** | 4 | Asks for sensitive data: "password" |
| S5 | Low | Low | 1 | Attachment: route_map.pdf |
| X1 | High | High | 13 | Urgent wording (3 words); "password"; domain imitates Acme Bank (`acmebnak.example`) |
| X2 | High | High | 7 | "card details"; shortened link (`bit.ly`) |
| X3 | High | High | 8 | Urgent wording ("today", "will be locked"); risky attachment `Invoice_2041.scr` |
| X4 | High | High | 8 | "OTP"; link to raw IP address `203.0.113.45` |
| X5 | High | **Low** | 0 | No warning signs found |

**Exact matches: 8 of 10.** Checks passed: every High lists at least two reasons, safe emails are not all flagged (only S4 is), and the sample emails contain no real personal data.

## One false alarm: S4 (Password policy reminder)

S4 is a genuine IT notice that tells people never to share their password. The analyzer found the word "password" and gave +4, which made it Medium. It cannot tell "asks for your password" from "warns you never to share your password". Fixing this would need checks for phrases like "enter your password" or "send us your password", or for negation such as "never share". That would make the rules more complex, and the risk of missing real attacks would go up. I kept the simple rule and accepted the false alarm, since a Medium label on a password email is a reasonable thing to review.

## One miss: X5 (Your mailbox is almost full)

X5 is phishing, but it scored 0. It has no urgent words, no request for passwords or bank details, no attachment, and no shortener or raw IP. Its link goes to `mailbox-check.example`, which does not imitate any brand on my list. The analyzer only knows the brands in `brands_and_shorteners.txt`, so it cannot spot a lookalike of a brand it has never heard of.

Ways to fix this would be to:
- add a rule for links to new or unfamiliar domains, which is weak on its own,
- add a rule for "your mailbox / account / quota is almost full" style lures,
- check the sender's domain against the link's domain.

I did not add these because the most reliable fix is a longer brand list, and that does not scale. Real phishing detection also relies on reputation databases that this project does not include.

## Limitations

- Only links that start with `http://` or `https://` are checked. Bare domains such as `paypa1.com` written without a scheme are not.
- Keyword rules can be fooled by rewording and can fire on harmless text (see S4).
- The brand list is small and manual.
