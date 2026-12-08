"""Collect a Gmail snapshot through the read-only API, then run the local audit."""

import argparse
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import local
from zoneinfo import ZoneInfo

from audit import ACK_QUERY, HEADERS, SENT_QUERY, addresses, audit, find_request, private_open, write_reports

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
API = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
BULK_QUERY = '{unsubscribe "email preferences" "view in browser" category:promotions}'
FAILURE_QUERY = '{from:mailer-daemon from:postmaster subject:"delivery status notification"}'


def retryable(response):
    if response.status_code in {429, 500, 502, 503, 504}:
        return True
    if response.status_code != 403:
        return False
    try:
        error = response.json().get("error", {})
    except ValueError:
        return False
    return any(item.get("reason") in {"rateLimitExceeded", "userRateLimitExceeded"}
               for item in error.get("errors", []))


def connect(client_file, token_file):
    try:
        from google.auth.transport.requests import AuthorizedSession, Request
        from google.oauth2.credentials import Credentials
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError as error:
        raise SystemExit("Install the Gmail dependencies with pip install -r requirements.txt.") from error

    credentials = None
    if token_file.exists():
        credentials = Credentials.from_authorized_user_file(str(token_file))
        if set(credentials.scopes or ()) != {SCOPE}:
            raise SystemExit("Use a Gmail token created for this audit's read-only scope.")
        if credentials.expired and credentials.refresh_token:
            credentials.refresh(Request())
    if not credentials or not credentials.valid:
        flow = InstalledAppFlow.from_client_secrets_file(str(client_file), [SCOPE])
        credentials = flow.run_local_server(port=0)
    token_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with private_open(token_file) as output:
        output.write(credentials.to_json())

    thread = local()

    def get(url, params):
        if not hasattr(thread, "session"):
            thread.session = AuthorizedSession(credentials)
        for attempt in range(6):
            response = thread.session.get(url, params=params, timeout=35)
            if not retryable(response) or attempt == 5:
                break
            retry_after = response.headers.get("Retry-After", "")
            time.sleep(min(60, int(retry_after)) if retry_after.isdecimal() else 2 ** attempt)
        response.raise_for_status()
        return response.json()

    return get


def search(get, query):
    page = None
    while True:
        data = get(API, {
            "q": query, "maxResults": 500, "includeSpamTrash": "true", "pageToken": page,
        })
        yield from (row["id"] for row in data.get("messages", []))
        page = data.get("nextPageToken")
        if not page:
            break


def fetch_message(get, identifier):
    msg = get(f"{API}/{identifier}", [
        ("format", "metadata"), *(("metadataHeaders", header) for header in HEADERS)
    ])
    return {
        "id": msg["id"], "ms": int(msg["internalDate"]), "labels": msg.get("labelIds", []),
        "snippet": msg.get("snippet", ""),
        "headers": {header["name"].lower(): header["value"]
                    for header in msg.get("payload", {}).get("headers", [])},
    }


def collect(get, exhaustive):
    # The broad search covers historical originals, which can predate the first request by months.
    initial_queries = [SENT_QUERY, ACK_QUERY, FAILURE_QUERY]
    initial_queries.append("-in:sent -in:drafts" if exhaustive else "-in:sent " + BULK_QUERY)
    messages = {}
    with ThreadPoolExecutor(max_workers=8) as executor:
        def fetch_queries(queries):
            ids = dict.fromkeys(identifier for query in queries for identifier in search(get, query))
            missing = [identifier for identifier in ids if identifier not in messages]
            for msg in executor.map(lambda identifier: fetch_message(get, identifier), missing):
                messages[msg["id"]] = msg

        fetch_queries(initial_queries)
        if not exhaustive:
            provisional, _ = audit(messages.values(), ZoneInfo("UTC"))
            targets = {request["sender"] for request in provisional if request["sender"]}
            references = set()
            for msg in messages.values():
                if find_request(msg) == "direct_request":
                    targets.update(addresses(msg["headers"].get("to", "")))
                    references.update(msg["headers"].get("in-reply-to", "").split())
            valid_targets = sorted(target for target in targets
                                   if all(ch.isalnum() or ch in ".@_+-" for ch in target))
            followups = [f"from:{target}" for target in valid_targets]
            followups.extend(f"rfc822msgid:{reference.strip('<>')}" for reference in sorted(references)
                             if reference.startswith("<") and reference.endswith(">"))
            queries = ["-in:sent {" + " ".join(followups[i:i + 20]) + "}"
                       for i in range(0, len(followups), 20)]
            list_ids = sorted({r["list_id"] for r in provisional if r["list_id"]})
            queries.extend("-in:sent {" + " ".join(f"list:{item}" for item in list_ids[i:i + 20]) + "}"
                           for i in range(0, len(list_ids), 20))
            fetch_queries(queries)
    return list(messages.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials", type=Path, default=Path("private/credentials.json"))
    parser.add_argument("--token", type=Path, default=Path("private/token.json"))
    parser.add_argument("--output", type=Path, default=Path("private/report"))
    parser.add_argument("--timezone", default="America/New_York")
    parser.add_argument("--all-mail", action="store_true", help="Inspect all accessible inbound metadata")
    args = parser.parse_args()
    zone = ZoneInfo(args.timezone)
    messages = collect(connect(args.credentials, args.token), args.all_mail)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    with private_open(args.output / "snapshot.json") as output:
        json.dump({"messages": messages}, output, ensure_ascii=False)
    requests, rows = audit(messages, zone)
    write_reports(args.output, requests, rows)
    print(f"Scanned {len(messages)} messages and found {len(requests)} requests.")
    print(f"Review {len({row['message_id'] for row in rows})} distinct later messages in {args.output.resolve()}.")


if __name__ == "__main__":
    main()
