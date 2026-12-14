# DropOff — Architecture Sketch

DropOff is a single-section lab drop box. One FastAPI process serves the HTML
pages, handles auth via a signed session cookie, writes uploads to a folder on
disk, and records metadata in SQLite.

```
 Browser
   |  (session cookie: user_id, signed with SECRET_KEY)
   v
 FastAPI (app.py, uvicorn :3000)
   |  SessionMiddleware  -> current_user() reads user_id from cookie,
   |                        looks the user up in the DB
   |
   +-- GET  /            home: if signed in, list THIS user's file rows
   +-- GET  /login       login form
   +-- POST /login       check sha256(password) vs users.password_hash
   +-- POST /logout       clear session
   +-- POST /upload      save file to disk + insert a files row
   +-- GET  /download    stream a file back
   +-- GET  /health      {"ok": true}
   |
   v
 Disk (DATA_DIR, default ./data)
   data/dropoff.db        SQLite: users, files
   data/uploads/          uploaded student files (served area)
   data/private/          grader.txt  (NOT meant to be downloadable)
```

## The four walkthrough questions

**1. Where an uploaded file lands on disk.**
`POST /upload` reads the multipart file and writes the bytes to
`DATA_DIR/uploads/<name>`. It then inserts a row into the `files` table with
`user_id`, `stored_name`, and `original_name`. The file's name on disk is taken
from the client-supplied filename.

**2. How a download request becomes a path.**
`GET /download?name=<X>` turns the query parameter directly into a filesystem
path and streams it back. In the original code the path was
`os.path.join(UPLOADS, name)` with no checks — the client's `name` string *is*
the path.

**3. What a signed-in user can list vs. what is only a file on disk.**
Listing is scoped per user: the home page only shows `files` rows where
`user_id` matches the logged-in user. But the set of bytes *reachable on disk*
was much larger than that list: every other user's uploads, the SQLite DB
itself, and `data/private/grader.txt` all sit on the same disk the download
route reads from. The gap between "what the UI lists" and "what the route will
hand out" is the whole problem (see SECURITY_WRITEUP.md).

**4. What is in `data/` after the first request.**
`init_db()` runs on startup and seeds:
- `data/dropoff.db` — users `maya` and `devon` (both password `campus123`,
  stored as a bare SHA-256 hash), plus one `files` row for Maya.
- `data/uploads/lab1-maya.txt` — Maya's sample lab.
- `data/private/grader.txt` — a TA-only note containing a makeup window and a
  release code. It is deliberately placed *outside* `uploads/`.

## Data model

```
users(id, username UNIQUE, display_name, password_hash)
files(id, user_id -> users.id, stored_name, original_name, uploaded_at)
```

## Notable design facts (relevant to security)

- Auth is a signed session cookie; `SECRET_KEY` defaults to a hardcoded dev
  value if the env var is unset.
- Passwords are unsalted single-round SHA-256.
- `stored_name` is derived from the client filename, so two users uploading the
  same filename share one file on disk (same bytes). This is a design quirk, not
  the reported vulnerability.
