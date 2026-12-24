# Deploying the header-digest echo

**TEST VALUES ONLY.** Never point a real or customer credential at this
service. Its reply gives the caller an unsalted SHA-256 of each value it
received. Through Secrets the caller is the agent, and for a real or
low-entropy value (a password, say) that digest is an offline guessing aid.

- What it is: `echo.py` in this folder. It uses only the standard library and
  needs no build step and no settings except `PORT`.
- Start command: `python3 echo.py`. It listens on `$PORT`, on every interface.
- Optional: `ECHO_TIMEOUT_S`, the seconds an idle connection is kept (default
  15).
- It makes no outbound call, logs nothing about requests and keeps no state
  but a counter. Its own host serves HTTPS with a publicly trusted
  certificate, so Secrets needs no extra CA to reach it.
- A free host sleeps when idle. Callers send a `GET` and wait for `200`
  before the call under test.
- Deploy it at the exact commit named for the deployment, with automatic
  deploys off.
