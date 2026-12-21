# Aegis AWS Baseline

Aegis is a secure AWS account baseline written in Terraform, a posture engine that checks Terraform plans against 59 security controls, and a web console for reviewing the results.

**Status: not deployed.** This project has not been deployed to a live AWS account, and Terraform has never been applied. Every account ID, ARN and certificate value in `envs/` is a placeholder. The code was checked with the tools listed under Quickstart and Tests. Terraform's own `fmt` and `validate` commands did not run (see Limitations).

## What it does

Three parts work together:

1. **Terraform modules** (`modules/`, `envs/`) describe a baseline for one AWS account: a three-AZ network, customer managed KMS keys, multi-region CloudTrail, GuardDuty, AWS Config, IAM roles with a permissions boundary, and an application stack with an HTTPS load balancer, a web application firewall, a private Auto Scaling group and a PostgreSQL database.
2. **Posture engine** (`aegis/`, `controls/`, `policy/`) reads the output of `terraform show -json`, evaluates each control, writes JSON and HTML reports, computes a risk score, and compares two plans. `aegis scan` exits with code 1 when a critical control fails or a waiver has expired.
3. **Web console** (`aegis/web/`) keeps scan results in SQLite and shows them with three roles: viewer, auditor and admin.

## Why it matters

Many cloud security problems come from a short list of configuration mistakes: public storage, unencrypted data, missing logs and broad IAM permissions. Teams often find these late, by hand, or not at all. This project sets secure defaults in Terraform, writes the checks as data that a reviewer can read, runs those checks against every plan before a change is accepted, and tracks what is left, including the exceptions someone has accepted and the date each one expires. The baseline, the controls and the tests are in one repository, so each claim can be traced to a file and a test.

## Feature list

- Network: three-AZ VPC with public, app and data subnets, VPC flow logs to an encrypted log group, and a default security group with no rules.
- Data tier: a network ACL that allows PostgreSQL traffic only from the app subnets.
- KMS: four customer managed keys (logs, S3, RDS, EBS) with annual rotation and scoped key policies.
- Audit trail: multi-region CloudTrail with log file validation, encrypted with a KMS key, delivered to a versioned bucket with a public access block.
- Detection: GuardDuty detector and an AWS Config recorder that evaluates 10 AWS managed rules.
- Account guardrails: default EBS encryption with the EBS key, S3 account-level public access block, and an IAM password policy with a 14-character minimum.
- IAM: a permissions boundary on every role, a break-glass role that requires MFA and has a one-hour session, a read-only auditor role, and a task role for the application.
- Load balancer: HTTPS-only ALB with the TLS 1.3 security policy, HTTP redirected to HTTPS, and access logs.
- Web application firewall: four AWS managed rule groups and request logs in CloudWatch Logs.
- Compute: private Auto Scaling group with IMDSv2 required and encrypted root volumes.
- Database: PostgreSQL in isolated subnets, master password held in Secrets Manager with 30-day rotation, TLS required, and connection and DDL logging.
- Environments: dev (one shared NAT, single-AZ database) and prod (NAT per AZ, Multi-AZ database, deletion protection).
- Controls: 59 controls in `controls/controls.yaml`, each with a resource type, attribute, condition, severity and remediation text.
- Operators: equals, in, present, not_present, cidr_not_open (with port lists), contains, not_contains, gte and lte.
- `aegis scan`: a terminal table, a JSON report and a self-contained HTML report.
- Risk score: a weighted score from 0 to 100, with low, medium and high levels.
- `aegis diff`: new, resolved and changed findings, plus attribute changes marked better, worse or neutral.
- Exceptions: YAML waivers with resource patterns and expiry dates; an expired waiver fails the scan.
- Sign-in: PBKDF2-HMAC-SHA256 password hashes, a 15-minute lock after 5 failed sign-ins, and 8-hour sessions.
- Roles: viewer reads everything; auditor also uploads plans, suppresses findings and reads the audit log; admin also manages users.
- Web pages: Overview, Scans, Findings, Plan diff, Exceptions, Reports, Audit log, Settings and Users.
- Web interface: sidebar that becomes a top menu on phones, dark and light themes, `/` to focus search, and charts drawn as inline SVG with no external scripts.
- Audit log: sign-ins, failed and refused sign-ins, lockouts, password changes, user changes, scan uploads and waivers created in the console.
- Container image: a Dockerfile that runs as a non-root user (not built in this environment, see Limitations).

## Architecture

```mermaid
flowchart LR
    operator(["Operator"]) -->|HTTPS| console["Web console (FastAPI)"]
    console --> sqlite[("SQLite: users, sessions, scans, waivers, audit")]
    plan["terraform show -json output"] --> engine["Posture engine (aegis)"]
    controls["controls/controls.yaml"] --> engine
    waivers["policy/exceptions.yaml"] --> engine
    engine --> reports["JSON and HTML reports"]
    engine --> console

    subgraph account["AWS account (Terraform, never applied)"]
        direction TB
        waf["WAFv2, 4 managed rule groups"] --> alb
        subgraph vpc["VPC, 3 AZs"]
            alb["ALB, HTTPS only"] --> asg["Private Auto Scaling group, IMDSv2"]
            asg --> rds[("RDS PostgreSQL, data subnets")]
        end
        kms["KMS keys: logs, S3, RDS, EBS"]
        trail["CloudTrail, multi-region"] --> logbucket[("S3 log bucket, KMS, versioned")]
        config["AWS Config, 10 managed rules"] --> logbucket
        guard["GuardDuty"]
        flow["VPC flow logs"] --> cwl[("CloudWatch Logs, KMS")]
    end
```

The diagram shows the resources the Terraform modules create and the path a plan takes through the posture engine. It was written by hand and was not rendered in a Mermaid viewer in this environment.

**Trade-offs**

- Modules keep each area small and reviewable. The cost is some cross-module wiring: the IAM module reads the database secret ARN from the app-platform module.
- Dev uses one shared NAT gateway and prod uses one per AZ. This saves money in dev and removes a single point of failure in prod.
- Controls are YAML data, so a reviewer can read and change them without code. The operator set is fixed, so a control that needs a new kind of check needs a code change.
- The engine reads plan JSON and does not call AWS. It needs no credentials and runs in CI, but it cannot see drift in the live account. `aegis diff` is the closest substitute for drift, and it compares two plans.
- SQLite keeps the console to one file that is easy to back up and needs no database server. The cost is one process and one writer.
- Pages are rendered on the server with Jinja2 and use one small script for the charts. There is no build step and no client framework to maintain.
- Waivers in `policy/exceptions.yaml` go through code review. Waivers created in the console are stored in SQLite and have an expiry and an audit entry, but no approval step.
- AWS managed Config rules are maintained by AWS. Custom Config rules would need Lambda functions, which this project does not include.
- The permissions boundary allows S3 and Secrets Manager actions on `Resource "*"` because the AWS Config role needs `s3:PutObject` under the boundary. Role policies do the resource scoping. The skipped check and its reason are in `.checkov.yaml`.

## Quickstart

The commands below were run in this order from the project root. The virtual environment lives outside the project directory, so the project holds only source files. Settings come from environment variables listed in `.env.example`. This run used the defaults.

```bash
make VENV=/home/claude/venvs/aws-secure-infrastructure install-dev   # dependencies and the aegis package, exit 0
make VENV=/home/claude/venvs/aws-secure-infrastructure test          # 178 passed
make VENV=/home/claude/venvs/aws-secure-infrastructure lint          # All checks passed!
make VENV=/home/claude/venvs/aws-secure-infrastructure fmt-check     # 40 files already formatted
make VENV=/home/claude/venvs/aws-secure-infrastructure checkov       # exit 0, zero failed checks
make VENV=/home/claude/venvs/aws-secure-infrastructure scan-example  # exit 1, expected for the insecure sample
make VENV=/home/claude/venvs/aws-secure-infrastructure run           # started, checked, then stopped (see below)
docker info                                                          # exit 1, the Docker daemon is not running
```

`make run` was checked with `curl`. `GET /login` returned 200. `GET /api/overview` returned 401 without a session. The response headers included `Content-Security-Policy`, `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`.

The screenshot script was run from the project root:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. /home/claude/venvs/aws-secure-infrastructure/bin/python scripts/screenshots.py
```

Terraform commands were not run. See Limitations.

## Usage

The sample plans are in `tests/fixtures/`. They are Terraform-shaped JSON produced by `scripts/make_fixtures.py`. `plan_secure.json` is a baseline that passes. `plan_insecure.json` has many deliberate mistakes. `plan_drift.json` is the secure plan with a few deliberate changes, which the diff reports.

Scan the insecure plan. The output below is the captured run, with 37 table rows shortened:

```text
Aegis scan: plan_insecure.json
resources=56 controls=59

SEVERITY  CONTROL  RESOURCE                                                     CHECK
--------------------------------------------------------------------------------------------------------------
critical  APP-009  module.app_platform.aws_launch_template.app                  Instances require IMDSv2
critical  DB-001   module.app_platform.aws_db_instance.this                     Database is not publicly accessible
critical  DB-002   module.app_platform.aws_db_instance.this                     Database storage is encrypted
critical  IAM-009  module.iam.aws_iam_role_policy.legacy_admin                  Inline role policies do not grant all actions
critical  LOG-001  module.security_baseline.aws_cloudtrail.this                 CloudTrail is multi-region
critical  NET-005  module.app_platform.aws_security_group.bastion               No security group opens SSH or RDP to the internet
critical  NET-005  module.app_platform.aws_security_group.legacy_web            No security group opens SSH or RDP to the internet
critical  NET-010  module.app_platform.aws_vpc_security_group_ingress_rule.b... No standalone ingress rule opens SSH or RDP to the internet
... 37 more rows omitted ...

failed=45 passed=50 excepted=3 risk_score=47/100
verdict=fail exit_code=1
wrote data/reports/plan_insecure.report.json
wrote data/reports/plan_insecure.report.html
```

Scan the secure plan:

```bash
aegis scan tests/fixtures/plan_secure.json --out data/reports
```

```text
Aegis scan: plan_secure.json
resources=51 controls=59

SEVERITY  CONTROL  RESOURCE                                                     CHECK
--------------------------------------------------------------------------------------------------------------
no failing controls

failed=0 passed=87 excepted=3 risk_score=0/100
verdict=pass exit_code=0
wrote data/reports/plan_secure.report.json
wrote data/reports/plan_secure.report.html
```

Compare the secure plan with the drifted plan:

```bash
aegis diff tests/fixtures/plan_secure.json tests/fixtures/plan_drift.json
```

```text
Security diff
risk score 0 -> 3 (delta +3)

NEW FINDINGS (3)
  + medium   NET-002  module.network.aws_flow_log.this
  + critical NET-010  module.app_platform.aws_vpc_security_group_ingress_rule.bastion_ssh
  + medium   S3-006   module.security_baseline.aws_s3_bucket_versioning.trail
RESOLVED (0)
CHANGED (0)
ATTRIBUTE CHANGES (3)
  better   module.app_platform.aws_db_instance.this :: deletion_protection
      False -> True (controls: DB-004)
  worse    module.network.aws_flow_log.this :: traffic_type
      ALL -> ACCEPT (controls: NET-002)
  worse    module.security_baseline.aws_s3_bucket_versioning.trail :: versioning_configuration.0.status
      Enabled -> Suspended (controls: S3-006)
```

The scan writes `plan_<name>.report.json` and `plan_<name>.report.html` to the `--out` directory. The HTML report has inline CSS and no scripts. Uploads on the Scans page are limited to 5 MB and must be valid plan JSON.

## Screenshots

The web console on a 1440 by 900 desktop viewport, captured at device scale factor 2:

![Overview page on desktop](docs/screenshots/overview-desktop.png)

The Findings page, filtered to failing checks:

![Findings page on desktop](docs/screenshots/findings-desktop.png)

The Overview page on a 390 by 844 phone viewport. The sidebar becomes a top menu:

![Overview page on a phone](docs/screenshots/overview-phone.png)

The script `scripts/screenshots.py` seeds a temporary database with three scans, starts the console, and takes these images with Playwright. It printed these checks:

```json
{
  "screenshots": [
    "findings-desktop.png",
    "overview-desktop.png",
    "overview-phone.png"
  ],
  "checks": {
    "slash_focuses": "search-input",
    "theme_after_toggle": "dark",
    "theme_after_reload": "dark",
    "phone_overflow_overview": false,
    "phone_overflow_findings": false
  }
}
```

`slash_focuses` is the element that receives focus after pressing `/`. `theme_after_toggle` and `theme_after_reload` show that the dark theme is saved in `localStorage` and restored after a reload. The two overflow checks are `false`, which means no horizontal scroll at phone width.

## Tests

Command:

```bash
make VENV=/home/claude/venvs/aws-secure-infrastructure test
```

Result: `178 passed in 9.80s`.

The suite is in `tests/`:

- `test_operators.py` covers each condition operator, wildcard paths and CIDR checks.
- `test_controls.py` checks that the control catalogue loads and every control has the required fields.
- `test_engine.py` scans the three sample plans, checks the score and risk levels, and checks that an expired waiver fails the scan.
- `test_diff.py` covers new, resolved and changed findings and the better, worse and neutral effects.
- `test_exceptions.py` covers waiver matching and expiry dates.
- `test_auth.py` covers password hashes and salts, lockout, sessions, disabled accounts and the permission matrix.
- `test_web_access.py` covers cookie flags, lockout over HTTP, security headers, role checks (a viewer cannot upload), refused posts without a CSRF token, and password storage.
- `test_web_pages.py` covers redirects and 401 for signed-out requests, every page for an authorised user, empty-state guidance, uploads and the size limit, report downloads, suppression, settings, the audit log, and a check that no template loads anything from a CDN.
- `test_policies.py` parses every `.tf` file with python-hcl2 and asserts the security settings (public access blocks, encryption, TLS policy, IMDSv2, MFA and session limits, and the permissions boundary).
- `test_cli.py` covers the subcommands, exit codes, usage errors and the `create-user` command.

No test calls AWS or any third-party service. The web tests run the application in process with Starlette's TestClient. The browser checks are in `scripts/screenshots.py`, which is not part of `make test`.

Lint and format:

```text
make lint       -> All checks passed!
make fmt-check  -> 40 files already formatted
```

Checkov, one directory at a time, with the project configuration in `.checkov.yaml`. `make checkov` runs both and exits 0 with zero failed checks:

```text
checkov -d modules --framework terraform --skip-download --config-file .checkov.yaml -o cli --compact   -> Passed checks: 364, Failed checks: 0, Skipped checks: 0
checkov -d envs --framework terraform --skip-download --config-file .checkov.yaml -o cli --compact      -> Passed checks: 368, Failed checks: 0, Skipped checks: 0
```

Before the skip list was added, Checkov reported 18 distinct check IDs. Five were fixed in the Terraform code: query logging and the RDS parameter group (CKV2_AWS_30), WAF logging (CKV2_AWS_31), the Anonymous IP managed rule group (CKV2_AWS_76), Multi-AZ as the default (CKV_AWS_157), and abort rules for incomplete multipart uploads (CKV_AWS_300). A sixth check, CKV2_AWS_69 for RDS TLS, appeared when the parameter group was added and was fixed by setting `rds.force_ssl`. The other 13 IDs are skipped in `.checkov.yaml`, and each skip has a reason next to it. Checkov does not count skipped IDs in its summary, so the summary shows zero skipped.

## Security design

- Passwords are hashed with PBKDF2-HMAC-SHA256 at 310,000 iterations, with a random 16-byte salt for each password. The stored value includes the algorithm name, the iteration count and the salt.
- Five failed sign-ins lock the account for 15 minutes. Each failure and each lock is written to the audit log.
- Session tokens are random. The database stores only the SHA-256 digest of each token. Sessions expire after 8 hours.
- The session cookie is `HttpOnly` and `SameSite=Lax`. The `Secure` flag comes from `AEGIS_COOKIE_SECURE`. It is off for local runs and on in the container image.
- Every session has a CSRF token. A form post without a matching token gets a 403.
- Every response has a Content-Security-Policy of `default-src 'self'`, with `frame-ancestors 'none'`. It also has `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`.
- Anonymous requests for HTML pages get a 303 redirect to `/login`. Anonymous API requests get a 401.
- Permissions: `view` for all roles; `upload`, `suppress` and `audit` for auditor and admin; `manage_users` for admin only.
- Uploads are limited to 5 MB and must be a plan JSON file. A report file is rejected.
- The Terraform baseline sets these defaults: TLS 1.3 policy on the ALB, HTTP only as a redirect, IMDSv2 with a hop limit of 1, encrypted volumes and databases, a database that is not publicly accessible, KMS key rotation, log file validation, a permissions boundary on every role that the module creates, a break-glass role with MFA and a one-hour session, and explicit denies in the boundary for audit tampering and privilege escalation.
- Python dependencies have pinned major versions in `requirements.txt` and `requirements-dev.txt`.

## Scaling notes

These notes describe design limits. None of them was measured.

- The console is one process with SQLite. SQLite allows one writer at a time, which is enough for a small team. Several workers would need PostgreSQL. Sessions are already stored in the database, so they would keep working across workers.
- A scan reads the plan once and checks each control against the resources of its type. The work grows with controls times resources. The largest sample plan has 56 resources.
- Each scan keeps its full JSON report in SQLite. The project has no retention policy for old scans.
- The baseline is written for one AWS account per Terraform root. A second account needs a copy of an `envs/` directory with its own backend. The skip list in `.checkov.yaml` applies to every root.
- The upload limit is 5 MB. A large plan should be reduced before upload.

## Limitations

What did not run, and what the results do not prove:

1. **Not deployed.** Nothing has been applied to an AWS account. `terraform plan` and `terraform apply` were never run against AWS. The plan fixtures in `tests/fixtures/` are Terraform-shaped JSON written by `scripts/make_fixtures.py`. They are not output from `terraform show -json` for this code. The engine has not been run on a real plan, including plans with unknown values.
2. **Terraform fmt and validate did not run.** The `terraform` binary is not installed here. The download host (`releases.hashicorp.com`) returned a 403 through the agent proxy. `make tf-fmt` and `make tf-validate` are in the Makefile, but they have not been run. The `.tf` files were written by hand in `terraform fmt` style. The python-hcl2 tests in `tests/test_policies.py` parse every file and check specific settings. That is a syntax and value check. It does not check provider schemas, types or argument names against the AWS provider.
3. **Checkov skips 13 check IDs.** The reasons are in `.checkov.yaml`. A skip applies to the whole run, so a future resource that triggers one of these IDs would not be reported. Some of the skipped checks point to real gaps: no CloudTrail delivery to CloudWatch Logs, no S3 server access logging, no cross-region replication, no RDS enhanced monitoring, and wildcard resources in the permissions boundary and the break-glass policy.
4. **The Docker image was not built.** `docker info` exits 1 because the Docker daemon is not running. The Dockerfile base image is `python:3.13-slim-bookworm` and is not pinned by digest. The container was not started, so the non-root user, the health check and the volume were not tested.
5. **The Mermaid diagram was not rendered.** It was written by hand and checked only as text.
6. **The control IDs are not CIS IDs.** Each control has a `cis` field. The mapping was done by hand, and the file says so. It is not an official CIS Benchmark control ID.
7. **ALB access logs use SSE-S3.** ALB access logs do not support SSE-KMS, so the bucket uses AES256. Waiver EXC-003 in `policy/exceptions.yaml` records this, and the bucket has no server access logging and no replication.
8. **RDS settings were not checked against AWS.** The 30-day rotation of the RDS-managed master secret, the TLS requirement, and the parameter group were not tested in an account. The RDS PostgreSQL log group that RDS creates uses the default AWS key, not the logs key.
9. **The WAF log group uses the logs key.** WAF logging was not tested against a live web ACL.
10. **The console has no SSO, MFA or password reset.** It runs as one process with SQLite and has no rate limit beyond the account lockout. Console waivers have no approval step.
11. **The Secure cookie flag is off for local runs.** `AEGIS_COOKIE_SECURE` defaults to off. The container sets it on, so a browser over plain HTTP will not keep the session cookie. Put TLS in front of the container.
12. **Screenshots were taken in one browser.** The script used Chrome for Testing 158 from `/usr/bin/google-chrome` with `--no-sandbox`. `playwright install` was not run, and the Playwright-managed browser was not used. Only one mobile size (390 by 844) was captured. Firefox and Safari were not tested.
13. **The risk weights are a judgement.** The weights are critical 10, high 6, medium 3 and low 1. They were not calibrated against incident data.
14. **The captured outputs come from one run in this environment.** The numbers change when the controls, the modules or the Checkov version change. Rerun the Quickstart commands to refresh them.

## Roadmap

- Send CloudTrail to CloudWatch Logs with metric filters and alarms for the common account-level events.
- Scope the permissions boundary to specific bucket and key ARNs, and remove the wildcard skips from `.checkov.yaml`.
- Add S3 server access logging to a dedicated logging bucket and enable RDS enhanced monitoring with its own boundary-bound role.
- Run `terraform fmt -check`, `terraform validate` and Checkov in CI, and keep their output as build artifacts.
- Move the console database to PostgreSQL so that several workers can share it.
- Add an approval step for waivers created in the console.
- Run the engine on a real plan from a sandbox account, kept outside this repository.
