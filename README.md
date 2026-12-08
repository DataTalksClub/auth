# DataTalksClub shared authentication

Application-level policy and deployment verification for the shared Cognito
browser login at `https://auth.dtcdev.click`.

This repository owns:

- the federated-domain guard Lambda code;
- the public client/callback contract for protected services;
- unit and contract tests;
- live post-deployment verification;
- CI/CD for deploying the policy code through GitHub Actions OIDC.

AWS resources remain declarative in
[`DataTalksClub/aws-infra`](https://github.com/DataTalksClub/aws-infra/tree/main/sandbox/auth):
the Cognito pool and clients, custom domain, certificate, DNS, Lambda resource,
and GitHub/CloudFormation IAM roles.

## Policy

- Google is the only supported identity provider. Every app client offers
  Google sign-in only; username/password authentication is not reachable.
- Google identities must have a verified `@datatalks.club` email address.
- The restriction is enforced on both first federated signup and every later
  Google authentication. A Google `hd` hint is not an authorization boundary.
- Other Cognito trigger types pass through unchanged.

Each relying service performs authorization-code + S256 PKCE, validates the ID
token and nonce, and creates its own secure server-side session.

CLI device login for those services is `dtc_device_login` (Python) and
`dtc_device_login/login.mjs` (Node). Cognito does not issue an RFC 8628 device
grant, so each app still approves the code in its own signed-in browser session
and mints its own credential. The start, prompt, and poll loop lives here, and
every app uses it. The default routes are `POST /api/auth/device` and
`POST /api/auth/device/token`. Poll errors are `authorization_pending`,
`slow_down`, `access_denied`, and `expired_token`. A 200 response with no
`error` is that app's credential, which the caller stores.

A terminal poll error may carry an `error_description` (for example who denied
the code); the loop surfaces it as `DeviceLoginError.description` and in the
message. Callers pass `transient` (exception classes; Node also takes an
`isTransient` predicate such as the exported `isNetworkError`) so a dropped
connection or TLS timeout is retried instead of ending the login; 5xx answers
without an RFC error code are retried too. After `max_transient_failures`
consecutive failures (default 20) the login fails with code `network_error`
and the cause chain in the message.

Python apps install the module as the `dtc-shared-auth` package
(`dtc-shared-auth @ git+https://github.com/DataTalksClub/auth@<ref>`); only
`dtc_device_login` ships in the wheel. DataTalksClub/community-base depends on
it, so the DTC website (`dtc`) and AI Shipping Labs (`asl`) CLIs run this loop
through `community_base.device_login`.

The domain guard's rejection names the refused account
(`... Workspace domain (@datatalks.club); someone@gmail.com is not allowed`).
Cognito passes that text to the app's callback as `error_description`, so a
relying app can tell the person which Google account was refused. Apps must
show only the validated email address from it, never the raw text.

## CLI human sign-in (shared issuer)

Every DTC CLI signs a person in the same way: the RFC 8628 device grant on
the shared issuer `https://oauth.dtcdev.click` (`POST /oauth/device`, poll
`POST /oauth/token`, client `dtc-cli`). The approval page is the issuer's
`/device`, behind the same Google SSO and `@datatalks.club` rule as every
browser login, so the error pages are the same for every app. The CLI gets an
access token bound to its API (`aud` = the app's registered resource, e.g.
`https://ops.dtcdev.click` or `https://dapier.dtcdev.click`) and a single-use
rotating refresh token. Apps must not run their own human device-pairing page.

The client lives here, once: `dtc_device_login.issuer` (Python:
`device_grant`, `refresh`, `revoke`, `refresh_lock`) and
`dtc_device_login/issuer.mjs` (Node: `deviceGrant`, `refreshGrant`,
`revokeGrant`, `serviceGrant`). Python CLIs depend on this repository as a
package (`dtc-shared-auth @ git+https://github.com/DataTalksClub/auth.git`);
Node CLIs import the module from a checkout (`DTC_AUTH_HOME` or a sibling
`auth/` directory). Adding an app means registering its resource in
`src/oauth_server.py` (`CANONICAL_RESOURCES`, `RESOURCE_ALIASES`) and
`config/clients.json`, then verifying the issuer's tokens in the app's API
(issuer `https://oauth.dtcdev.click`, JWKS `/.well-known/jwks.json`, audience
= the resource, `token_use` = `access`).

## Development

Before pushing, run the local lint and test gate:

```bash
make check
make test-node
```

To verify a deployment with authorized AWS credentials:

```bash
uv run --with boto3 python scripts/verify_deployment.py --live
```

The live verifier checks the deployed Cognito clients, direct Google redirects,
both allow/deny branches of the Lambda policy, and absence of disposable test
users. It does not sign in to a real Google account.

## Deployment

Pushes to `main` run tests and deploy `src/index.py` to the existing
`DomainGuardFunction` in the `dtcdev-shared-auth` stack. GitHub authenticates to
AWS with OIDC; no long-lived AWS key or Google OAuth secret is stored here.

Infrastructure changes continue through the `aws-infra` shared-auth workflow.
That workflow also reapplies the latest policy code from this repository after
CloudFormation completes, preventing the inline bootstrap implementation from
replacing the maintained runtime code.

Google OAuth credential rotation is performed in Google Cloud and AWS Secrets
Manager. GitHub stores neither the client ID nor the client secret; the
CloudFormation service role resolves them entirely within AWS.

See [Google authentication setup](docs/google-auth-setup.md) for the complete
initial setup, rotation, deployment, and verification procedure.
