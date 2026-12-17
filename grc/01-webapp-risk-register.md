# Web Application Security & ISO/IEC 27001 Risk Register

**System Assessed:** Subscription Web Platform ([atelier-zero-one](https://github.com) - Django 6.0, PostgreSQL, Stripe)
**Assessment Framework:** ISO/IEC 27001:2022 Annex A, OWASP Top 10 & GDPR  
**Scoring Methodology:** Likelihood (1–5) × Impact (1–5) = Inherent / Residual Risk Score (Low: 1-5 | Medium: 6–12 | High: 15–25)

---

## 1. Risk Register

| Risk ID | Asset / Component | Threat / Vulnerability | Inherent Risk (L×I) | ISO 27001:2022 Control | Recommended Mitigation | Residual Risk (L×I) | Status |
| :--- | :--- | :--- | :---: | :--- | :--- | :---: | :--- |
| **RSK-01** | Source Code Repo (`db.sqlite3`) | Local SQLite database file committed to public repository root, risking exposure of test records or schema metadata. | **High (15)** *(3×5)* | **A.8.4** Access to source code; **A.8.9** Configuration management | Remove `db.sqlite3` from git tracking, add to `.gitignore`, and use JSON fixtures for non-sensitive seed data. | **Low (3)** *(1×3)* | Open |
| **RSK-02** | Premium Content (`Article.is_premium`) | Broken Object Level Authorization (IDOR) allowing unauthenticated or free users to bypass `Subscription` status checks. | **High (16)** *(4×4)* | **A.5.15** Access control; **A.8.3** Information access restriction | Enforce server-side subscription checks on all premium views and add negative authorization unit tests. | **Low (4)** *(1×4)* | Open |
| **RSK-03** | Stripe Webhook Endpoint | Unresolved webhook edge cases and payload validation gaps risking unauthorized or inconsistent `Subscription` state updates. | **High (15)** *(3×5)* | **A.8.26** Application security requirements; **A.8.24** Use of cryptography | Enforce strict `Stripe-Signature` verification (`STRIPE_WEBHOOK_SECRET`), log rejected payloads, and resolve event state-sync edge cases. | **Low (3)** *(1×3)* | Open |
| **RSK-04** | HTTP / Cookie Transport (`settings.py`) | `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, and `SECURE_HSTS_SECONDS` not explicitly enabled, risking cookie exposure over non-HTTPS connections. | **Medium (12)** *(3×4)* | **A.8.24** Use of cryptography; **A.8.20** Networks security | Set `SESSION_COOKIE_SECURE = True`, `CSRF_COOKIE_SECURE = True`, `SECURE_SSL_REDIRECT = True`, and configure HSTS headers for production. | **Low (3)** *(1×3)* | Open |
| **RSK-05** | Host Header Validation (`ALLOWED_HOSTS`) | Overly broad `.herokuapp.com` wildcard in `ALLOWED_HOSTS` (overriding strict domain rule), weakening HTTP Host header protection. | **Medium (9)** *(3×3)* | **A.8.9** Configuration management; **A.8.26** Application security requirements | Restrict production `ALLOWED_HOSTS` strictly to the specific custom/Heroku application domain via environment variables. | **Low (3)** *(1×3)* | Open |
| **RSK-06** | Account Registration (`allauth`) | `ACCOUNT_EMAIL_VERIFICATION = 'none'` allows unverified email signups, increasing spam and account impersonation risk. | **Medium (10)** *(2×5)* | **A.5.16** Identity management; **A.8.5** Secure authentication | Configure SMTP email backend and set `ACCOUNT_EMAIL_VERIFICATION = 'mandatory'` for new registrations. | **Low (4)** *(1×4)* | Planned |
| **RSK-07** | Application Secrets & API Keys (`settings.py`) | Accidental exposure of `SECRET_KEY`, `DATABASE_URL`, `STRIPE_SECRET_KEY`, or `CLOUDINARY_API_SECRET` in source control. | **High (15)** *(3×5)* | **A.5.17** Authentication information; **A.8.9** Configuration management | Verified: All production secrets are loaded via `os.environ.get()` with local `env.py` excluded from source control. | **Low (3)** *(1×3)* | Mitigated |
| **RSK-08** | Audit Trail (`AuditLog` Model) | Unauthorized alteration or deletion of `AuditLog` records by privileged admin users, impacting non-repudiation. | **Medium (12)** *(3×4)* | **A.8.15** Logging; **A.8.2** Privileged access rights | Disable delete/change permissions on `AuditLog` in Django Admin (`has_delete_permission = False`) and export logs to immutable storage. | **Low (4)** *(1×4)* | Open |
| **RSK-09** | User Telemetry (`AuditLog.ip_address`) | Indefinite storage of user IP addresses and identifiers conflicting with GDPR storage limitation and data minimization principles. | **Medium (12)** *(4×3)* | **A.5.34** Privacy and protection of PII; **A.8.10** Information deletion | Implement a scheduled management command to anonymize or purge `AuditLog` IP addresses older than 90 days. | **Low (4)** *(1×4)* | Open |
| **RSK-10** | Payment Processor Reliability (Stripe) | Webhook delivery failures or API downtime causing delayed subscription provisioning and customer disruption. | **Medium (9)** *(3×3)* | **A.5.19** Information security in supplier relationships; **A.5.30** ICT readiness | Log processed Stripe event IDs to prevent duplicate updates, and run a daily sync check against the Stripe API to catch missed webhooks.| **Low (3)** *(1×3)* | Open |

---

## 2. Executive Summary & Priority Actions
* **Verified Controls (`Mitigated`):** Production secrets management (`RSK-07`), `DEBUG` default-false posture, and password complexity validators were verified directly in `settings.py`.
* **Immediate Remediation Priorities (`Open`):** Remove `db.sqlite3` from public version control (`RSK-01`), harden production HTTPS/cookie flags and `ALLOWED_HOSTS` in `settings.py` (`RSK-04`, `RSK-05`), and resolve Stripe webhook validation/sync edge cases (`RSK-03`, `RSK-10`).
* **Privacy & Audit Integrity (GDPR / ISO 27001):** Enforce append-only protections on `AuditLog` (`RSK-08`) and define a 90-day retention window for logged IP addresses (`RSK-09`).

---

## 3. GRC Assessment & Verification Methodology
To ensure every risk rating and control status reflects actual system evidence, the following assurance steps were executed against the `atelier-zero-one` repository:
1. **Architecture & Data Flow Scoping:** Reviewed the database schema (`AuditLog`, `Subscription`, `Article`, and `User` models) to map PII, IP telemetry, and payment state transitions.
2. **Configuration & Code Inspection (`settings.py`):** Inspected `atelier_01/settings.py` against the Django Production Deployment Checklist and ISO/IEC 27001:2022 Annex A, verifying environment variable isolation (`os.environ.get`) while identifying unhardened HTTPS cookie flags, wildcard `ALLOWED_HOSTS`, and disabled email verification.
3. **Repository & Operational Review:** Verified repository contents (`db.sqlite3` presence) and development issue logs (unresolved Stripe webhook handling) to accurately classify control statuses as `Open` rather than assuming theoretical compliance.
4. **Privacy & Governance Mapping:** Evaluated `AuditLog` retention and access controls against GDPR Article 5 (data minimization/storage limitation) and ISO/IEC 27001:2022 A.8.15.
