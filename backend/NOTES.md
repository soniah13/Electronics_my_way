# Backend notes: things to do later

## Before going live (production)

- [ ] **Set the production values in `.env`.** `backend/.env.example` lists them all:
  - `DJANGO_DEBUG=False`
  - `CSRF_TRUSTED_ORIGINS`: your website's address
  - `DJANGO_ADMIN_URL`: a hard-to-guess path for the admin page, ending in `/`
  - `NUM_PROXIES`: usually `1` when hosted
  - `FRONTEND_URL`: the website address used in email links
- [ ] **Set up a shared Redis cache.** Install it with `pip install redis`, then set `CACHE_URL`. Without it, each server worker keeps its own rate-limit count, so the limits are weaker.
- [ ] **Set up real email sending.** Set `EMAIL_HOST`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` and `DEFAULT_FROM_EMAIL`. Until then, password-reset emails only print in the server console.
- [ ] **Schedule a daily clean-up of expired sign-in tokens.** They pile up in the database otherwise:

  ```bash
  .venv/bin/python backend/manage.py flushexpiredtokens
  ```
- [ ] **Run Django's security check with production settings.** It should report no issues:

  ```bash
  .venv/bin/python backend/manage.py check --deploy
  ```

## Known trade-offs

- **Sign-up says when an email already has an account.** That's normal for sign-up forms. The per-IP and per-email rate limits stop anyone checking addresses in bulk.
- **Access tokens last 15 minutes after sign-out.** Signing out cancels the refresh token straight away, but an access token already handed out keeps working until it expires. Changing the password kills access tokens immediately.

## Not built yet

- Email verification. The `email_verified` field is ready, but nothing sets it yet.
- Instructor and admin features beyond the `IsInstructor` permission check.
