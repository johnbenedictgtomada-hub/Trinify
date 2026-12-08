# Trinify — deployment files

This package keeps the supplied Trinify HTML interface and changes its PHP API to use Supabase PostgreSQL through `DATABASE_URL`.

## Files

- `index.html` — supplied Trinify interface (unchanged)
- `api.php` — PHP API for login, profile/password, and the six tables used by the interface
- `Dockerfile` — Apache + PHP with the PostgreSQL PDO extension
- `render.yaml` — Render Docker web service configuration
- `.gitignore` — excludes local environment files and logs
- `create_admin.php` — one-time command-line admin account creator

## Before deploying

1. Confirm the Supabase PostgreSQL schema has already been run successfully.
2. In Supabase, open **Connect** and copy the PostgreSQL connection URI for the **Session Pooler** (port 5432, as selected in your setup).
3. Keep the URI private. Do not paste it into GitHub, `index.html`, or a public message. If its password contains special characters, the URI must URL-encode them.

## Deploy to Render

1. Upload all files in this folder to the root of a GitHub repository.
2. In Render, choose **New + → Web Service**, connect the repository, and select Docker as the runtime if asked. The included `render.yaml` can also be used when creating a Blueprint.
3. Add an environment variable named `DATABASE_URL`. Its value is the complete Supabase Session Pooler connection URI. Do not add quotation marks around it.
4. Deploy and wait for the service to finish building.

## Create the first administrator

The database schema intentionally does not contain a default password. Create your own admin account using Render's **Shell** after the first successful deployment:

1. In the Render service, open **Shell**.
2. Set these environment variables in the service's Environment page, then save/redeploy if prompted:
   - `ADMIN_USERNAME` — the username you want
   - `ADMIN_EMAIL` — a valid `@tua.edu.ph` address
   - `ADMIN_PASSWORD` — a strong password of at least 8 characters
3. In the Shell, run:

   `php create_admin.php`

4. After it reports success, remove `ADMIN_USERNAME`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` from the Render Environment page. Keep only `DATABASE_URL`.
5. Sign in at your Render site using the admin email and password you chose.

Do not run `php create_admin.php` again unless you intentionally need a different account; it will stop if the email or username already exists.

## Notes

- The interface restricts sign-in and student email entry to `@tua.edu.ph` addresses.
- Only Admin, Registrar, and Finance roles can sign in. The setup script creates an Admin role account.
- `api.php` does not expose password hashes in user-list responses and does not return raw database errors to visitors.
- The current interface manages six tables: `users`, `academic_terms`, `courses`, `sections`, `students`, and `enrollments`. It does not yet provide screens for the other finance/scheduling tables in the larger database schema.
- Do not commit a `.env` file or the Supabase connection string to GitHub.
