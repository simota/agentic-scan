# Surfaces: screens, APIs, jobs, tables, services, settings

**Read when:** CATALOG; REVIEW, when a record cites a surface.

`surfaces.py scan` proposes candidates from conventions. Everything it writes is `inferred`:

| Kind | ID | Found through |
|---|---|---|
| `screen` | `SC-*` | File routes (`app/**/page.*`, `pages/**`, `routes/**/+page.svelte`), `<Route path=…>` |
| `api` | `API-*` | Flask and FastAPI decorators, Express-style `app.get`, Django `path()` |
| `job` | `JOB-*` | Celery tasks, `new Worker(…)`, `ActiveJob`, `cron.schedule` |
| `db` | `DB-*` | `CREATE TABLE`, `create_table`, `__tablename__`, Prisma `model`, Django `Model` |
| `ext` | `EXT-*` | Hosts in absolute URLs |
| `cfg` | `CFG-*` | `os.environ`, `os.getenv`, `process.env` |

An `api` is one method and path on one router in one file. Its name is the path as written there, without the
prefix the router is mounted under, so two entries can both be `GET /`: tell them apart by `location`. A Flask
route is named by its literal `methods=[…]`, and is `ANY` without one.

`unread` lists the source files that could not be opened or are not UTF-8. Their surfaces are missing: read each
file and add them with `merge`, or name it in `limitations`.

It stores names and locations, never source text, and proposes links when a file defining one surface
names another. A proposal is not a trace.

## Confirm what the records cite

Do not try to confirm every surface. For each one a record cites, read the path the record depends on and
set its `basis`:

| `basis` | Meaning |
|---|---|
| `traced` | Read on the path |
| `inferred` | Proposed by the script, not read |
| `UNKNOWN` | Should exist but cannot be read statically (string-built routes, dynamic dispatch) |

Then send a fragment:

```json
{"surfaces": [{"id": "API-09", "kind": "api", "name": "POST /refunds", "location": "api/refunds.py:20", "basis": "traced"}],
 "links": [{"from": "SC-03", "to": "API-09", "basis": "traced"}],
 "remove_links": [["SC-03", "API-02"]]}
```

```
python3 scripts/surfaces.py merge <out>/surfaces.json <fragment>
```

Only `traced` links are drawn solid in D8. Say in `limitations` where dynamic routing makes the map
incomplete.
