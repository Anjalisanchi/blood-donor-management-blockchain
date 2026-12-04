# BloodChain - Blood Donor Management System using Blockchain

Django website backed by a hash-linked, proof-of-work ledger (single-node, permissioned).

## Screenshots
| Home | Dashboard |
|---|---|
| ![Home](screenshots/home.png) | ![Dashboard](screenshots/dashboard.png) |

| Ledger explorer | My Records |
|---|---|
| ![Ledger](screenshots/ledger.png) | ![My Records](screenshots/my-records.png) |

**Tamper detection:** editing one saved record turns the ledger status red.

![Tamper alert](screenshots/tamper.png)

## Who can use it
| Role | What they can do |
|---|---|
| Visitor | See public stock levels and whether the ledger is intact |
| Donor / patient (registered user) | Submit a donation, request blood, view their own records |
| Blood bank admin (staff) | Approve or reject donations and requests, use the dashboard and ledger |

This is a prototype that runs locally. Create an admin with `python manage.py createsuperuser` and load demo data with `python manage.py seed_demo`.

## Run
    python -m venv venv
    venv\Scripts\activate
    pip install -r requirements.txt
    python manage.py migrate
    python manage.py createsuperuser
    python manage.py seed_demo
    python manage.py runserver

Open http://127.0.0.1:8000/. Log in as the superuser to use Dashboard and Ledger.
Normal users can Donate, Request Blood and see **My Records**.

## Test
    python -m unittest discover -s bloodbank/tests -v

## Privacy and security design
- Donor, patient and requester identities are stored on the ledger only as keyed hashes (HMAC-SHA256).
- No age, disease or free-text medical reason is written to the ledger (an immutable ledger cannot honour
  erasure requests). Requests carry a coarse reason category only.
- The ledger signing key and Django secret key are generated randomly on first run and kept in git-ignored
  files (`blockchain_data.json.key`, `.django_secret`). Override with `LEDGER_SECRET` / `DJANGO_SECRET_KEY`.
- Every user can view their own records with the block number each is recorded in; the home page and
  `/api/ledger/verify/` publicly show whether the ledger is intact.
- Login is throttled (5 failed attempts -> 5-minute lock). Passwords are hashed by Django; forms use CSRF
  protection; templates escape output.
- Deploying: set `DJANGO_DEBUG=0` and `DJANGO_ALLOWED_HOSTS`, and serve over HTTPS.

## Limitations (be upfront about these)
Single-node, permissioned ledger: it makes tampering detectable but is not a distributed network like
Ethereum, and whoever runs the server holds the signing key. Signatures are HMAC, not public-key.
Publish the latest block hash (`/api/ledger/verify/`) somewhere outside the server regularly to detect
a full rebuild. Files are not encrypted at rest.

## Resetting the demo ledger
Stop the server, delete `bloodbank/blockchain_data.json` (and `blockchain_data.json.key` if you want a new
key), then run `python manage.py seed_demo`.
