# Gmail Unsubscribe Audit

Find Gmail records of marketing opt-outs and review mail that arrived afterward. The audit links each result to the sent request, the original campaign message when available, and the later email. The repository uses fictional test messages. Live Gmail results and credentials stay on your machine.

## Run the demo

Requires Python 3.10 or later.

```sh
python3 audit.py --demo --output private/demo
python3 -m unittest -v
```

Open `private/demo/audit.json` for request history and `private/demo/later-messages.csv` for the review queue.

## Scan your Gmail account

1. Enable the Gmail API in a Google Cloud project and create a **Desktop app** OAuth client. If the OAuth app is in testing, add your Gmail account as a test user. Download the client credentials to `private/credentials.json`. [Google's Gmail API quickstart](https://developers.google.com/workspace/gmail/api/quickstart/python)
2. Install the optional Gmail dependencies and run the scanner. The first run opens Google's consent screen for `gmail.readonly`. Search through the Gmail API requires this scope. [Gmail list messages](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/list)

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python gmail_scan.py
```

The default scan searches Sent, likely acknowledgments and delivery failures, likely bulk mail, and identified senders and lists. Use `python gmail_scan.py --all-mail` to inspect all accessible inbound message metadata, including Spam and Trash. This can take substantially longer on a large mailbox. For dates, the default timezone is `America/New_York`. Set `--timezone` to your IANA timezone if needed.

To rerun the analysis locally after collecting a snapshot:

```sh
python3 audit.py --input private/report/snapshot.json --output private/review
```

## Read the evidence

- **Sent request.** A Gmail-generated mailto message or a direct request in Sent records what you sent. A sender's acknowledgment, delivery receipt or bounce has a separate meaning. Gmail's Manage subscriptions UI shows active subscriptions. Website-only or one-click requests may have no durable mailbox record available to the scan. [Gmail Manage subscriptions](https://support.google.com/mail/answer/15621070)
- **Original mailing list.** The scanner matches a mailto address in `List-Unsubscribe` to the sent recipient. It uses the original message's `List-ID` when available. A manual reply can link to the original via `In-Reply-To`. The sending platform's domain alone is insufficient to identify the company or the list. Different list IDs and absent list IDs call for a manual scope check.
- **Later messages.** Each row pairs one later message with one earlier request. A message can appear in several rows after repeated requests. Labels, subjects and snippets help prioritize review. Confirm the sender, opted-out address, mailing-list scope, primary purpose, and any later re-subscription against the original messages.

  For addresses you have verified as belonging to the same organization, add an optional top-level mapping to a local snapshot, for example `"related_senders": {"updates@shop.example": ["offers@shop.example"]}`. Run the local audit on that snapshot to include the second address for requests associated with the first. These rows require a separate scope check.
- **Timing.** The report counts weekdays after the request date, excluding observed U.S. federal holidays. It shows Gmail's receipt timestamp alongside the sender's Date header when parseable. Under U.S. CAN-SPAM, the relevant comparison is when the sender received the opt-out versus when the sender initiated an in-scope commercial email. The report's count is a screening estimate. The law's enforcement provisions generally do not give individual email recipients a private CAN-SPAM claim. [FTC compliance guide](https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business) · [15 U.S.C. §§ 7704 and 7706](https://uscode.house.gov/us/usc/t15/chapter103.html)

Use the [notice template](notice-template.md) for a reviewed opt-out follow-up by email and Certified Mail. The software reads messages and writes local reports. It has no email-sending, mailing, or complaint-filing functions.

The private snapshot contains email addresses, subjects, snippets, message identifiers and headers, including unsubscribe tokens. Keep it and the OAuth files out of Git. The repository's ignore file allows only the named project files.
