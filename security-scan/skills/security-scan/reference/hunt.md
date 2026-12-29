# Hunt: rules first, then the sweep

**Read when:** every default run, before reading the code. The full step
catalog behind the sweep is `reference/perspectives.md`; the worked method for
large code bases is `reference/invariants.md`.

The findings that matter most break rules that exist only in this app. Write
the rules down, then look for the path that does not keep them.

## 1. Rules

Collect them from the schema (owner and tenant keys, unique and check
constraints, status enums, soft-delete flags), declared guards, docs, tests
named "cannot" or "only", UI that hides an action, and from what most handlers
do: when nine filter by tenant and one does not, the nine state the rule.

| Family | Rule to write for this app | How it usually breaks |
|---|---|---|
| Ownership | A record is reached only by members of its owning tenant | Bare ID from path, body, header or a nested list; parent checked but not the child, or not that they belong together; a second ID in the body (assign, attach, move, share) never checked |
| Role | Who may do what; nobody grants above their own level | Guard on the page, list or sibling but not on this route; role taken from the client or from a session or token that outlives a demotion; unknown role allowed |
| Properties | Which fields a caller may set and see | Whole body, or a nested object, bound to the model; a field hidden by one serializer and returned by an export, include or error |
| State | Which transitions exist, by whom, how often; what each state freezes | No check of the current state; replayed step; child rows edited after the parent is final; archived or deleted records still served by search, export or restore |
| Quantity | Amounts computed on the server, limits held, once means once | Client-supplied price or quantity; negative or zero; read-check-write without a lock, condition or unique key |
| Identity | Every way in applies the same checks; losing access ends it | Second login, invite, reset, API key or refresh path skipping status, role or tenant; token not bound to its user, purpose, tenant or expiry; removal that nothing reads |
| Trust | Outside data never becomes code, query structure, path, URL or markup | A sink fed through a helper; a check on a different form of the value than the one used |

## 2. Every path to each protected record

- Compare siblings side by side: list, detail, search, count, export, bulk,
  nested include; create, update, import, admin; v1 and v2; HTTP, webhook,
  queue consumer, scheduled job, CLI. "Enforced on N of M" names the candidates.
- Walk each path down to the statement. A check counts only if it runs before
  that statement on every branch of *this* path. Middleware counts only where
  this route is registered behind it: check order and mounting.
- Then go backwards: search every statement that reads or writes each protected
  table, cache key, storage key or search index, and trace its callers to an
  entry point. A caller missing from your map is a path you have not reviewed.
- A control missing everywhere shows no asymmetry; judge it against the rule.
- For each confirmed finding, search for the same shape elsewhere.
- Look for pairs: a leaked ID plus a path trusting it; open sign-up plus a
  settable role; a skipped step plus a limit enforced only there; an
  unauthenticated webhook plus a privileged write; a URL from input plus a
  token sent to it.

## 3. Sweep

Go through every perspective once; the hits not covered by a rule above are
what this pass is for. Record each perspective, including those with nothing
found, `N/A` (with the reason) and `Not checked` (with what is missing).

| Perspective | Look for |
|---|---|
| Actor and tenant | §2 on every record-naming input; tenant chosen by the client; tenant context kept in a global, pool or cache between requests |
| Role and privilege | Routes with no guard; inverted or default-allow comparisons; a check after the side effect; error handlers that let the request continue; delegated access (keys, share links) wider than its scope |
| Identity and session | Rotation on login, revocation on logout, password change, removal; CSRF on cookie-authenticated writes and its exclusions; reset and invite tokens; token algorithm, audience, expiry; guessing limits; links built from the request host |
| Input handling | SQL built from strings, including `ORDER BY` and column names; shell, `eval`, templates, dynamic import; file paths joined before the check; unsafe deserializers and XML; mass assignment; prototype keys |
| Data exposure | Over-wide responses and includes; stack traces; secrets or personal data in logs; spreadsheet formulas in exports |
| Business rules | State, amount and once-only rules; races; automation of sensitive flows |
| Files and content | Name, type and size of uploads; how they are served and to whom; converters that fetch what the content asks for |
| Availability | Unbounded page, batch, upload or regular-expression work; a limit key the client chooses; locking someone else out |
| Configuration and deployment | Debug, default credentials and fallback secrets; checks skipped when a setting is empty; trusted proxy headers; CORS, cookie flags, security headers; infrastructure files in the repository (public storage, open ports, wildcard roles); shared caches of private responses |
| Secrets | Committed credentials (whole tree and client bundle); weak hashing, randomness or comparison; TLS verification turned off |
| Dependencies and platform | What `deps_scan.py` reports; unknown or unused packages; end-of-life runtimes |
| Build and delivery | Workflow token permissions; secrets reachable from fork builds; unpinned or altered sources |
| Integrations | Webhook signature, replay and the tenant it names; server-side requests to URLs a user influences, redirects and internal addresses included; third-party responses trusted as input |
| Client side | Unescaped stored data, unsafe URLs in links and redirects, `postMessage` without an origin check |
| Privacy | Personal data sent, shown or kept against the app's own statements (a quick check only) |

## 4. Before keeping a candidate

Ask what would make it safe and look there: an outer guard, a default scope, a
database constraint, an allow-list upstream, a framework default (count it only
with the line or locked version that turns it on), a route that is never
registered. Safe for a stated reason goes to `checked_ok` with its `path:line`.
Keep a real one even when it is small, and grade it by the severity table.
