# Email Risk Analyzer

A Python tool that labels emails Low, Medium or High risk and explains why.

## How to run

    python3 analyzer.py practice_emails.csv results.csv
    python3 evaluate.py results.csv
    python3 analyzer.py my_emails.csv my_results.csv

## Scoring

- Lookalike domain, raw IP link: 4 points each
- Asks for secrets, risky attachment, shortened link: 3 points each
- Urgency or threat, too good to be true: 2 points each

High is 4 or more, Medium is 2 or 3, Low is under 2.

## Results on the 30 practice emails

| Expected   | Low | Medium | High |
|------------|-----|--------|------|
| safe       | 13  | 1      | 1    |
| suspicious | 1   | 2      | 12   |

## False alarm: email 12

A real password-change notice was marked High because it says
"password" and "today". The rules read words, not meaning.

## Miss: email 23

A gift card scam was marked Low. It has no link, attachment or
keyword that the rules look for.

## My 10 emails

5 safe were Low, 3 suspicious were High, 1 was Medium and the
gift card scam was missed (Low).

## Safety

All emails are fictional. Never open links in real suspicious emails.
