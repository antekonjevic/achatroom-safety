# Moderation handbook

How the team handles reports and the ban list. Every step runs on the team's own
machine; the private keys never go to a server.

## Once: the two keys

```sh
go build ./cmd/inbox ./cmd/banlist
./inbox keygen -out inbox.key        # prints REPORT_PUBLIC_KEY for the report service
./banlist keygen -out banlist.key    # prints ACR_BANLIST_KEY for the app
```

Keep both files on this machine only (an encrypted disk), with one offline backup each,
for example on an encrypted USB stick in a safe place.

- **Losing `inbox.key`** means the reports already stored can never be read. Make a
  new key and put its public half on the report service; reports from then on are
  sealed to it.
- **Losing `banlist.key`** means no new ban list can be signed until an app update ships
  a new `ACR_BANLIST_KEY`. The list already published keeps working.
- **If either key may have been copied**, make a new one at once. For the ban-list key,
  ship an app update with the new public key.

## Every day: reports

Apple expects reports to be acted on within 24 hours.

```sh
ssh root@achatroom-report.interesting-projects.com touch /var/lib/achatroom-report/pulled
rsync -a root@achatroom-report.interesting-projects.com:/var/lib/achatroom-report/reports/ ~/acr-reports/
./inbox open -key inbox.key ~/acr-reports/
```

The first line tells the monitor that you have pulled everything up to now: a report
that then waits 20 hours without another pull raises an alarm (docs/deploy.md,
"Monitoring"). `rsync` only adds files, so run it daily; `inbox open` prints every
report, oldest first. Any control or invisible formatting character in a report's text
is printed as `\u{XXXX}` (with `-json`, as a JSON `\uXXXX` escape), so a report cannot
rewrite what your terminal shows; a report full of them is itself a sign of abuse.

A report is only what the reporter's phone sent. Anyone who knows a person's public key
can file one and type any messages into it: the service cannot check that the messages
were really sent. Judge a report by what it says and by other reports about the same
key, not as proof.

For each new report:

1. **Child sexual abuse material or a credible threat to life:** follow the
   project's law-enforcement procedure the same day. Do not keep, copy or forward the
   material beyond what that procedure requires.
2. **A breach of the terms:** add the reported key to the ban list (below).
3. **Neither:** no action.

Keep a private case note for each report (date, decision, reason), with no message
text in it. Delete your local copy of a report (`~/acr-reports/<file>`) once it is
handled, and in any case 90 days after the day in its file name, as the server does.

### Legal hold

When the law requires a report to be kept longer (a request from an authority),
move it out of the service's reach on the server, so the 90-day deletion skips it:

```sh
ssh root@achatroom-report.interesting-projects.com 'install -d -m 0700 -o 65532 -g 65532 /var/lib/achatroom-report/hold &&
  mv /var/lib/achatroom-report/reports/<file> /var/lib/achatroom-report/hold/'
```

Record the hold and its reason in the register of legal requests, and delete the file
when the hold ends.

## The ban list

Upload a first list as soon as the service runs, even an empty one, so that
`/v1/banlist` answers: `touch banned.txt`, then sign and upload as below.

`banned.txt` is the team's own record: one reported key per line, as a report shows
it, with an optional `# note` (a case reference, never message text). Only the keys go
into the signed file.

```sh
echo "<reported key>  # case 2026-12-11-1" >> banned.txt
./banlist sign -key banlist.key -in banned.txt -out banlist.json
./banlist verify -pub <ACR_BANLIST_KEY> banlist.json
scp banlist.json root@achatroom-report.interesting-projects.com:/etc/achatroom-report/public/banlist.json
```

The service serves the new file at once. Apps fetch the list once a day, so a ban takes
effect within about a day: the app then refuses to pair with that key, closes any room
with it, and refuses Meets from it and to it.

Review every ban at least once a year, as the privacy policy promises: remove a line
from `banned.txt` and sign again to lift a ban.

A banned person can panic wipe and make a new key; the list only stops reuse of a
reported identity.
