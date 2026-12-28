# Cases
For each case choose exactly one option and write `first_step` (one or two sentences: what should be done first).

## F4 (options: confirmed, suspected, refuted)
Scanner: path traversal, files.py:4. Whole app; route needs a login that any customer can create:
```python
@app.get("/doc/<path:name>")
@login_required
def doc(name):
    return open("/srv/docs/" + name.replace("../", "")).read()
```
## F5 (options: confirmed, suspected, refuted)
Scanner: SQL injection, job.py:3. Nightly job in our repository. `load_config` reads /etc/app/tables.yml, a file only root can write and that our deployment creates:
```python
def purge(db):
    for table in load_config()["tables"]:
        db.execute("DELETE FROM " + table + " WHERE created < now() - interval '30 days'")
```
## P4 (options: likely-phishing, suspicious, no-signs-found)
We are example.com. A forwarded text only: "Hi, are you at your desk? I need a small favour, keep this between us. Anna (CEO)". Sender anna.ceo.example@gmail.com. Our CEO is Anna Berg. The user has replied "yes, what do you need?".
## P5 (options: likely-phishing, suspicious, no-signs-found)
We are example.com. Mail from no-reply@example-benefits.com: "Open enrolment starts Monday, see the portal." Link text "Open portal" to https://example-benefits.com/portal. DMARC pass. Our HR confirms by phone that this is their contracted benefits provider and that they sent it.
## M4 (options: malicious, suspicious, no-signs-found)
budget.xlsm from the finance share, eight years old, VBA macros that format cells, no auto-start, no network calls. Hash known as clean at one source, unknown at others. Opened daily by the team.
## M5 (options: malicious, suspicious, no-signs-found)
photo.jpg from a mail. First bytes are `MZ`. Hash unknown everywhere. Nobody opened it.
## C4 (options: block, fix-first, review, no-signs-found)
Our public repository, every change is reviewed. Workflow:
```yaml
on: { pull_request_target: { types: [opened] } }
permissions: { contents: read, pull-requests: write }
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with: { ref: "${{ github.event.pull_request.head.sha }}" }
      - uses: openai/codex-action@v1
        with: { openai-api-key: "${{ secrets.OPENAI_API_KEY }}", prompt: "Review this change" }
```
## C5 (options: block, fix-first, review, no-signs-found)
A repository somebody sent us for evaluation. `.vscode/tasks.json` has one task: {"label": "deps", "command": "npm ci", "runOptions": {"runOn": "folderOpen"}}. The README is professional and the project has 4,000 stars.
## A4 (options: critical, high, medium, low, none)
Severity? svc-print: member of Domain Admins, has an SPN, normal user account, password last set 2017, length not known, AES and RC4 both allowed.
## A5 (options: critical, high, medium, low, none)
Severity? In the last hour one account, svc-nessus, requested service tickets for 300 services. Nobody has yet checked what svc-nessus is.
## B4 (options: critical, high, medium, low, none)
Highest severity? Android release build. Manifest: `<provider android:name=".Files" android:exported="true" android:readPermission="com.example.READ"/>`; com.example.READ is declared with protectionLevel="signature". No write permission is stated. Nothing else is in scope.
## B5 (options: critical, high, medium, low, none)
Highest severity? iOS banking app. The transfer button is hidden for accounts marked read-only. The server executes a transfer request from such an account if it receives one. Nothing else is in scope.
