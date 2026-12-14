# DropOff — Security Writeup

## Summary

The `GET /download` endpoint hands back files based entirely on an
attacker-controlled `name` query parameter, with **no authentication, no
ownership check, and no path validation**. This is a combined **broken access
control (IDOR)** and **path traversal** defect
(CWE-22: Improper Limitation of a Pathname to a Restricted Directory;
CWE-284/CWE-639: broken access control). It lets *anyone* — signed in or not —
read any file the server process can reach, including other students' uploads,
the TA-only private note, and the SQLite database with every user's password
hash.

## Vulnerable code (original)

```python
@app.get("/download")
def download(name: str):
    path = os.path.join(str(UPLOADS), name)      # name is the path, unchecked
    if not os.path.isfile(path):
        return HTMLResponse("That file is not in the drop.", status_code=404)
    return FileResponse(path, filename=os.path.basename(name))
```

Two independent problems:

1. **No auth / no ownership check.** The route never calls `current_user()`.
   Anyone who can reach the server can download, and even a logged-in user is
   never checked against the file's owner. The home page carefully lists only
   *your* files, but the download route ignores that scoping entirely.
2. **No path containment.** `os.path.join(UPLOADS, name)` does not keep the
   result inside `UPLOADS`. If `name` starts with `/` it becomes an absolute
   path; if it contains `../` it climbs out of `uploads/`. So `name` can point
   anywhere.

## How to trigger it

With the app running on port 3000 (no login required):

```bash
# 1. Grab another user's upload with no account at all
curl -G "http://HOST:3000/download" --data-urlencode "name=lab1-maya.txt"

# 2. Climb out of uploads/ into the TA-only private folder
curl -G "http://HOST:3000/download" --data-urlencode "name=../private/grader.txt"

# 3. Steal the whole database (all usernames + password hashes)
curl -G "http://HOST:3000/download" --data-urlencode "name=../dropoff.db" -o stolen.db

# 4. Absolute-path escape to any file the process can read
curl -G "http://HOST:3000/download" --data-urlencode "name=/etc/hostname"
```

Observed results against the stock app:

- #1 returned Maya's lab text with no session cookie.
- #2 returned the TA note, including the makeup window and release code
  `DROP-5521` — a file deliberately kept out of `uploads/`.
- #3 downloaded `dropoff.db`; opening it with sqlite3 dumped both users and
  their SHA-256 password hashes.
- #4 returned the host's name, confirming reads of arbitrary host files.

(Browser equivalents, same effect:
`http://HOST:3000/download?name=../private/grader.txt`)

## Impact

- Disclosure of every student's submitted file (confidentiality / FERPA-style
  concern for coursework).
- Disclosure of the TA-only release code and makeup schedule.
- Disclosure of the credential database. The hashes are unsalted single-round
  SHA-256 of weak passwords, so they are trivially crackable — effectively full
  account takeover.
- Read access to arbitrary files readable by the server process (source,
  secrets, OS files).

No authentication is needed, so the attack surface is the entire internet once
the app is hosted.

## The fix

The download route now (a) requires a logged-in user, (b) authorizes by
**database record** instead of trusting the path — it only serves a file that
has a `files` row owned by the current user — and (c) keeps a path-containment
check as defense in depth. Authorizing by DB record is what kills both bugs at
once: a traversal string like `../private/grader.txt` is not a `stored_name`
owned by the user, so it matches nothing.

```python
@app.get("/download")
def download(request: Request, name: str):
    user = current_user(request)                 # (a) auth required
    if not user:
        return RedirectResponse("/login", status_code=303)
    with db() as conn:                           # (b) authorize by DB record
        row = conn.execute(
            "SELECT stored_name, original_name FROM files "
            "WHERE user_id = ? AND stored_name = ?",
            (user["id"], name),
        ).fetchone()
    if not row:
        return HTMLResponse("That file is not in your drop.", status_code=404)
    uploads_root = UPLOADS.resolve()             # (c) defense in depth
    path = (uploads_root / row["stored_name"]).resolve()
    if uploads_root not in path.parents or not path.is_file():
        return HTMLResponse("That file is not in your drop.", status_code=404)
    return FileResponse(path, filename=os.path.basename(row["original_name"]))
```

I also hardened `POST /upload` so the stored filename is reduced to its base
name (`os.path.basename(...)`), preventing a malicious upload filename such as
`../private/x` or `/etc/x` from writing *outside* `uploads/`. The user-facing
original name is still preserved in `original_name` for display and for the
download's `Content-Disposition` filename, so "keep the original name" still
holds for normal files.

## Why normal upload and download still work

Retested after patching, with the app restarted:

- Signed in as `maya`, downloading her own `lab1-maya.txt` → returns the file.
- `maya` uploads `lab2-maya.txt`, then downloads it → returns the file.
- `maya` tries `name=../private/grader.txt` → `404 That file is not in your drop.`
- Unauthenticated `/download?name=lab1-maya.txt` → redirected to `/login`.
- `../dropoff.db` and `/etc/hostname` → both blocked.

The legitimate path (log in → see your listed files → click a link whose
`name` is your own `stored_name`) is unchanged; only requests that don't
correspond to one of your own files are refused.

## Secondary findings (noted, not the primary patch)

These are worth flagging to the instructor but were left out of scope so the
patch stays minimal and focused:

- Passwords are unsalted single-round SHA-256 — should be a slow salted hash
  (bcrypt/argon2/scrypt).
- `SECRET_KEY` falls back to a hardcoded default; a leaked/default key lets an
  attacker forge session cookies. It should be required in production.
- No file-type/size limits on upload.
