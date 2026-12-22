# AI usage

Tool: Claude (Claude Code, desktop app). I used it as a pair: it ran queries and drafted, I checked the results against the data and made the decisions (severities, which rules to keep, thresholds).

## Where it was wrong and how I caught it

_Draft – notes kept while working, tidy up at the end._

1. **Part 1, Task 4 – made-up Cloudflare feature.** The first draft suggested "Cloudflare log field redaction" to strip the token from logs. That isn't a feature in that form. Replaced with what exists: a response header Transform Rule for `Referrer-Policy` and choosing which fields Logpush exports.
2. **Part 1, finding #2 – claim not true for this data.** The draft said the stuffing UA was fake because "a real Chrome UA includes `AppleWebKit … Safari`". True in real life, but no UA in this log has `AppleWebKit` (`grep -c AppleWebKit http-requests.jsonl` → 0), legit browsers included. Removed the claim; the evidence is now "only client sending Chrome/109".
3. **Part 1, replay test – a test that proved too little.** The first replay of the new rules showed every attack blocked, but all of them were blocked by one rule (the new ASN block). Added `--without-asn-rule` to the script: with it, the durable rules still stop #1, #3, #4, #5, but credential stuffing (#2) is not stopped by anything else. That gap is now written down in FINDINGS.md.
4. **Part 1, replay script bug.** The first version counted the 10 SQLi requests on `/blog/` as "allow" because it ignored that the managed ruleset had already blocked them in the original log. Fixed and re-run.
5. **Part 1, Task 5 – overclaim.** While reviewing the network design it said open egress let the web shell "send data out freely, which the logs suggest it did". The logs show data leaving in the web shell's HTTP responses and files being uploaded *to* the server; there is no evidence of outbound connections from the VM. Open egress is still a real risk, but I kept it as a risk, not a fact.
6. **Part 1, rotation script (draft, not submitted) – the failure alert would not have fired.** I later decided to keep rotation as a design in NETWORK.md, since there is no environment to test a script against. The draft used `set -euo pipefail` with an ERR trap. In bash the ERR trap is not inherited by functions without `-E`, so a failed `curl` inside a function would have exited silently: no Slack alert and no "accept old + new" safe state. Proved with `bash -c 'set -euo pipefail; trap "echo TRAP-RAN" ERR; f(){ false; }; f'` (trap doesn't run) vs the same with `-E` (it runs). Fixed to `set -Eeuo pipefail`.
