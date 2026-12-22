# PhishTrace for Kali Linux

Use **Check a link** for a single address or **Email & SMS** for messages and individual links. **Protection** brings all five Set 1 features together.

## Start here

Run your existing PhishTrace app from the project folder. The [README](README.md) covers the first installation.

    source venv/bin/activate
    python3 webapp.py

Open [Protection](http://127.0.0.1:8090/protection). Keep the terminal running and use Ctrl+C to stop it. No new Python packages are required for the protection features. The optional Kali system package whois supplies registration fields for live scans. Missing or redacted records reduce campaign matches. If your old environment and scans are in this same checkout, no import is necessary.

## Try the demo in one minute

1. In **Protection** click **Load demo**. The queue adds one HIGH case for verify.riverbank.test and two MEDIUM cases for login.riverbank.test and help.riverbank.test. Try the risk filters, then choose **HIGH** to find verify.riverbank.test.
2. Click **Test demo DNS**. The local resolver returns the reserved demonstration address 192.0.2.25.
3. Select **Confirm & block** on verify.riverbank.test and confirm. Click **Test demo DNS** again. The UDP query now returns **REFUSED**. Each refusal adds one to the case and the dashboard total. You can also paste verify.riverbank.test in **Check a link** to see the local rule alongside the ML score.
4. Download **Evidence** to see the case, initial scan snapshot, latest observations and timeline. Select **Revoke block**, then **Test demo DNS**. The address resolves again.
5. **Clear demo** removes synthetic cases, events and sample observations. It also withdraws any active demo rule. Use .test only for these examples. No candidate website is opened.

## Review HIGH and MEDIUM findings

PhishTrace opens a case for each distinct HIGH or MEDIUM hostname unless the scan marks it as brand-owned. This includes saved findings when you start the updated app. Repeated scans preserve decisions, report counts and the original evidence. Only **Confirm & block** publishes a rule.

Use the status menu and risk buttons together. For example, choose **Review** and **MEDIUM** to see only pending MEDIUM cases. The numbers on the buttons count cases with the selected status. **Other** appears for cases with a different risk or no scan rating, such as manual reports.

The risk badge shows the latest scan rating. If several brands' latest scans contain the same hostname, the queue shows the highest rating and the matching scan details. **Evidence** keeps the original findings alongside current observations. A rating alone does not prove phishing.

## Pair Firefox on Kali

1. In Firefox 128 or newer, open `about:debugging#/runtime/this-firefox`. Choose **Load Temporary Add-on** and select `extension/firefox/manifest.json` from the updated checkout. Load it again after restarting Firefox.
2. In PhishTrace open **Protection → Pair a browser → Copy pairing key**.
3. In the browser extensions menu open **PhishTrace Protection**, paste the key, and click **Pair this browser**. If prompted, grant its local 127.0.0.1 permission. Keep the key private.
4. The extension refreshes approximately every minute while active. Use **Sync now** after a decision for an immediate check. The dashboard shows clients that acknowledged the current rule revision within the last 150 seconds. After confirming a demo case and syncing, its exact hostname is blocked for HTTP and HTTPS page or frame navigation.
5. **Unpair and remove rules** clears that browser's local rules. Disconnecting a device, stopping the server or resetting the pairing key leaves its last rules installed until it syncs again or is unpaired.

If Firefox reports a minimum version of 133, you selected an older copy. In the Kali setup with a separate checkout, run `git -C ~/phishtrace/repo-v71 pull --ff-only origin main` and select `~/phishtrace/repo-v71/extension/firefox/manifest.json`. Keep the whole extension folder together. Its empty `rules.json` file implements [Mozilla's workaround for Firefox 132 and earlier](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/declarativeNetRequest/updateDynamicRules). All blocking rules still come from your reviewed cases.

The Chromium build uses the same rules. In chrome://extensions enable Developer mode, select **Load unpacked**, select extension/chromium, and pair it the same way.

### Firefox warnings

After pulling the update, open `about:debugging#/runtime/this-firefox`, select **Reload** on PhishTrace Protection and click **Sync now** in the extension. Check that the extension version is 1.1.0 or later. If the extension was loaded from a separate copy, load the manifest from the updated checkout.

Firefox uses two additional permissions for the warning. The `webNavigation` permission lets the extension see navigation URLs. It compares the hostname of a top-level HTTP or HTTPS visit with the installed rules locally. The `notifications` permission lets it request a desktop alert without displaying the hostname on your lock screen. The extension never sends a browsing log to the server. Only a domain you explicitly submit for review is reported.

To try it, confirm the fictional demo case, sync the browser and open `http://verify.riverbank.test/` in a normal tab. Look for **Website blocked** and the demo hostname. Desktop alerts depend on your notification settings. Embedded frames are blocked silently. The original network rules work independently of the warning page. Revoke the rule and sync when done. A DNS lookup failure for an unblocked .test address is normal.

### Who needs to connect?

| Feature | Extension needed? | Connection needed |
|---|---|---|
| Scans, link checks, Email & SMS, incident review, campaign groups, learning and exports | No | The local dashboard runs on Kali. Live scans use public DNS and WHOIS services. |
| Browser blocking and Firefox warnings | Yes, per protected profile | Installed rules work locally. Each profile needs the feed for pairing, updates and revocations. |
| Reports from the extension and shared decisions | Yes, for each participating browser | Each browser needs the same paired feed. The reviewer can use the dashboard without the extension. |
| DNS filtering | No | Only DNS queries sent to the PhishTrace resolver are filtered. |
| Exported hosts file | No | A static copy works offline after installation. Replace it after rule changes. |

Connected clients are shown as **Synced** (acknowledged the current revision), **Sync pending** (paired but behind) or **Offline** (no sync for over 150 seconds). A wrong or rotated pairing key is rejected with 401 and receives no rules.

Sharing Wi-Fi does not connect the devices automatically. With the default settings all three services listen only on the Kali machine. For a one-laptop demonstration, pair two separate Firefox profiles with the same local feed.

## How the five features work together

| Feature | Behaviour |
|---|---|
| Collective response | A paired browser can submit a hostname. The local reviewer decides. Each paired client downloads the same revision, applies it locally, and acknowledges it. |
| Browser protection | Manifest V3 declarative rules block page and frame requests to confirmed exact hostnames. No browsing history is sent. The lab build supports up to 500 active hosts. |
| DNS protection | The local DNS proxy applies decisions immediately to queries sent to its port. Allowed requests go to the configured upstream. The demo names are served locally. |
| Campaign correlation | Two signals: (1) latest-scan groups share a brand, IP, registrar and registration date, excluding unresolved and brand-owned records; (2) suspicious Email & SMS messages (risk points 30+) store only a privacy-safe lure fingerprint - normalised template words hashed, URLs/numbers removed, never the message body or sender - and domains seen in the same lure template are grouped with the lure words shown. Genuine/low-scoring messages are not recorded. Similarity is an investigation lead, not proof; the reviewer decides. |
| Automated incident response | HIGH and MEDIUM findings open cases with local alerts and evidence. Manual and browser reports join the queue. Confirmation publishes a rule, updates the API and exports, and records the decision. Revocation withdraws the rule. |

**Human review matters.** The queue cannot confirm cases by vote count or ML score. Review evidence before blocking. Dismiss a false alarm or reopen it for a new review. A repeated report on an already closed case adds an event without automatically overriding the reviewer. Takedown drafts are available in Results. Nothing is sent to a registrar automatically. A local block cannot take a site offline.

## Continuous ML

Keep your trusted `phishtrace_model.pkl` and the original `Phishing_Legitimate_full.csv` next to `webapp.py`. The existing Python dependencies are sufficient. If the CSV is missing, you can still score links with the existing model and save verified labels.

1. Open **Protection** and review a case in the incident queue. You can also submit a hostname from **Check a link** or **Email & SMS** using **Request review** and then **Report domain**.
2. For a confirmed phishing site, choose **Confirm & block** and then **Verify phishing for ML**. For a verified false positive, choose **Dismiss** and then **Verify genuine for ML**. Leave uncertain cases unlabelled. A block or dismissal alone adds no training data.
3. The **Continuous ML** panel counts one label per hostname. Training runs in the background after 10 new verified hosts. To compare sooner, select **Compare now** after at least one new label. Keep the app running during the comparison.
4. Read the last comparison in the panel. A candidate replaces the active model only if F1 increases, accuracy, precision and recall hold or rise, and the false positive rate holds or falls. Changes apply to new web requests and CLI scans. An ongoing scan keeps the model it started with.
5. To correct feedback, use **Remove label**. Reopening a dismissed case or revoking a block also removes its label. If the active forest used that label, PhishTrace switches back to the original. **Restore original** switches back manually and keeps the verified labels.

The local database stores labels for exact hosts. Training uses an HTTPS address built from each hostname. It excludes message bodies, senders, paths, query strings, demo cases and unverified reports. A hostname label can be misleading on shared hosting. Leave it unlabelled if only a specific page was compromised. The paired browser API cannot set labels or select a model. Model changes never add block rules.

Each comparison replicates the original stratified 80/20 split with seed 42, adds verified examples to the 8,000 training rows and fits a 100-tree Random Forest on the same 26 features. Both classifiers use the same validation rows. Rows whose feature values match training examples are excluded. The panel shows the remaining count. The original 91.05% benchmark used the full 2,000-row test split. The panel reuses a validation set for model selection, so its scores cannot establish future accuracy. Use a fresh independent dataset to measure performance before making new accuracy claims.

The original CSV and model are never overwritten. The app saves selected models under `state/` and records the active version in SQLite. Keep the entire state folder private. Use only a trusted local model trained with the original split.

## Use two devices in an authorised lab

The dashboard listens only on 127.0.0.1 port 8090. The paired-client service has its own loopback port 8091 and key. Test two independent browser profiles on the Kali machine first. To use a second machine with an existing authorised SSH connection to Kali, forward only the client port from that machine. Replace username and kali-host with your own details.

    ssh -N -L 127.0.0.1:8091:127.0.0.1:8091 username@kali-host

Leave the tunnel open and pair the second extension with the same key. Only use trusted accounts. The local dashboard assumes a trusted single-user machine and has no separate admin login. Never expose the dashboard or the client service to the public network. The client key allows reports and feed downloads. Protect the state folder and do not distribute an already used project folder.

## DNS scope

**Blocked hosts** counts active rules. **DNS refusals** counts DNS queries denied by those rules, including tests. Publishing a rule or blocking a page in the extension alone leaves this count unchanged. Clearing the demo removes its sample counts.

Use **Test DNS** on a **Contained** case to query that exact hostname. The test sends one local, non-recursive A query and displays the saved count before and after. It never opens the site or forwards the query. **Test demo DNS** in the banner always tests verify.riverbank.test.

The default DNS proxy accepts TCP and UDP on 127.0.0.1 port 15353. Test it independently with this optional command if dig is installed.

    dig @127.0.0.1 -p 15353 verify.riverbank.test. A +tries=1

Return to **Protection** after running the command. The page refreshes on focus and every five seconds. Check **Connected protection → DNS filter** for the latest query time and outcome, and the last hostname counted by a local rule. An upstream refusal leaves the local counters unchanged. If the query time did not change, check that the listening address and port match the server shown by dig. A connection error means the client did not receive a DNS response.

For a controlled lab network, the following example assumes the Kali machine already owns 192.168.50.10 on that /24. Replace this example with your private lab interface. The service limits clients to that subnet. Do not use it on a shared network without the administrator's permission.

    python3 webapp.py --dns-interface 192.168.50.10/24 --dns-port 15353

**Host-only lab test (authorised lab only):** enable VirtualBox Adapter 2 (Host-only) only for this test, start PhishTrace with `--dns-interface <kali-host-only-ip>/24`, point one lab VM's DNS at that address and port 15353, confirm a blocked host returns REFUSED and an allowed host resolves, then revoke and confirm resolution returns. Rollback: stop PhishTrace (Ctrl+C), restore the lab VM's original DNS setting, and turn Adapter 2 OFF again so normal Kali networking returns to NAT-only. Never use this on a PG, college or shared network without the administrator's permission; clients outside the lab /24 are rejected.

A managed lab resolver that supports a custom upstream port can forward queries to that address and port. Set --upstream to a separate approved resolver IP if the default OS resolver would point back to this proxy. Prevent forwarding loops. No router or system settings are changed by these commands. Clients using different resolvers, cached answers or direct IP addresses can bypass this layer. The proxy checks exact question names only. It does not inspect paths or all CNAME targets. This is a teaching implementation for small labs.

**Export hosts** downloads a static snapshot of confirmed exact names for IPv4 and IPv6. Replace a previously deployed export after revocation. Per-scan PDF and hosts exports also use confirmed names only.

## Data and verification

- The app stores incidents and the pairing key in state/protection.sqlite3. Local scan CSVs and text reports remain in the project directory. Only reviewed hosts, rule revisions and sync metadata are exchanged with paired clients. Members can explicitly submit hostnames.
- Check a link and Email & SMS send pasted links and messages to the local app. The message rules focus on English. A low score cannot establish safety. The original JSON endpoint /api/check?domain=example.test includes the new blocked and protection fields alongside the ML score.
- Keep your local phishtrace_model.pkl in the project folder. The dashboard, demo and client rules also work before training. The next scoring request picks up the model once it is present.
- The repository excludes the training dataset and local results. Reported benchmark accuracy measures the supplied dataset, not live coverage.
- Run the offline tests from the project directory with the command below. The two JavaScript tests use Node 20+ when installed. In a clean checkout without the private model file, the model check is skipped and HTTP tests use a fixed score. The JavaScript tests exercise dashboard logic and extension rules with simulated browser interfaces and a real local Python server. They do not require installing an extension.

    python3 -B -m unittest discover -s tests -v

For manual browser verification, use the demo, pair a profile, confirm and sync, then check the extension's active rule count. Revoke and sync to check that the count returns to its initial value. Review local DNS results separately. Testing in this package used synthetic scan data and local sockets. Live WHOIS availability and browser behaviour depend on your Kali setup.
