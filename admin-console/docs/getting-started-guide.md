# Getting started with the Admin Console, Community Edition

Running the console from source against a Control Plane on the same machine,
signing in, and where to go first. To run the whole product from its images
instead, use the Community package: its own guide covers that.

## What you need

- Node.js 26 (`package.json` `engines`: `^26.13.1`). `.nvmrc` pins 26.13.1
  (`nvm use` picks it up).
- A Control Plane you can reach from the browser, by default at
  `http://localhost:5050`. Starting one from source is described in the
  Control Plane's README (`python main.py`; it needs PostgreSQL and Redis, and
  on its first start the variable `BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD`).
- The Control Plane must accept the console's origin. `BRUTOR_CORS_ORIGINS`
  holds `http://localhost:3002` by default (the Control Plane's
  `.env.example`).

The console is useful with the Control Plane alone. A few screens also call
the Core Gateway directly (by default `http://localhost:8100`): health probes
and the proxy routes.

## Start the console

```bash
npm install
npm run dev
```

The development server listens on <http://localhost:3002>.

With no configuration the console calls the Control Plane at
`http://localhost:5050` and the Core Gateway at `http://localhost:8100`. To
point it elsewhere, copy the example file and edit the two addresses:

```bash
cp .env.example .env
```

| Key | Default | What it is |
|---|---|---|
| `VITE_CONTROL_PLANE_PUBLIC_URL` | `http://localhost:5050` | The Control Plane, as the browser reaches it. |
| `VITE_GATEWAY_PUBLIC_URL` | `http://localhost:8100` | The Core Gateway, as the browser reaches it. |

Both values end up in the bundle the browser downloads: put no secret in them.
Restart `npm run dev` after changing `.env`. No other key of `.env` is read.

## Sign in

Open <http://localhost:3002>. The form asks for a user name and a password;
the Community console has no tenant field.

- **User name:** the Control Plane's `BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME`
  (`admin` in its `.env.example`).
- **Password:** the value of `BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD` the
  Control Plane had on its first start, when it created the administrator.

There is no stock password and the console prints none. If you run the
Community package rather than a Control Plane from source, the password was
generated for your download and is in the package's `.env`, under the same
name.

Things to know about the form:

- A wrong password and a locked account are refused in the same words
  ("Authentication failed"). See
  [Administrator sign-in lock](#administrator-sign-in-lock).
- If the administrator has two-factor authentication, the form asks for the
  six-digit code (or a recovery code) after the password. If the installation
  requires two-factor authentication and the administrator has none yet, the
  form leads through setting it up before it signs in.

## Wrong passwords

Wrong passwords never lock an administrator's account, so nobody who can reach
the sign-in form can keep an administrator out. Two things protect it instead.

- **A wait.** From the third wrong password in a row sent from one address for
  one account, that address waits before its next try: 1 second, then 2, 4
  and so on, up to 15 minutes. The console says how long. The administrator
  signing in from anywhere else does not wait.
- **A proof of work.** From the fifth wrong answer in a row for an account,
  from any address, every sign-in of that account first solves a small
  challenge. The console does it by itself; the button reads **Checking...**
  for a second or two.

A completed sign-in forgets the count, and so does a day without a wrong
answer.

- **Clear failed sign-ins in the console.** Administration → Users → Admin
  Users & Roles. An administrator with failed sign-ins has a **Clear failed
  sign-ins** button in its row. It asks for confirmation, then forgets the
  count, so the next sign-in needs no proof of work. The button is shown to
  administrators whose role has the `admin:user:update` permission.
- **Deactivation is the one state that stops an account.** A deactivated
  account cannot sign in and its open sessions are refused; Reactivate brings
  it back.
- **A lost second factor.** Another administrator approves a reset in the
  console. When nobody is left who could, the operator's break glass runs in
  the Control Plane (`brutor-gateway-control`), against the same database:

  ```bash
  python main.py admin-2fa-reset USERNAME [--tenant default] --reason TEXT --witness NAME
  ```

  It removes the second factor and every recovery code and ends the
  administrator's sessions; the password stays as it is. It records the
  operator, the witness and the reason, and prints no secret.
- **Portal users (Enterprise Edition).** Administration → Users → End-Users →
  **View Details** has a **Sign-in security** section: the user's two-factor
  state and failed Portal sign-ins, with **Reset two-factor authentication**
  (`enduser:mfa:reset`; a tenant administrator's request waits for a second
  administrator's **Approve**, listed above the End-Users list) and **Clear
  failed sign-ins** (`enduser:update`). Both ask for a reason of at least 10
  characters. A reset ends every Portal session of the user.

## First steps

The console opens on **Mission Control → Overview**.

1. **Change the password.** Administration → Users → Tenant Admin Profile.
   The Profile tab has the change-password form (it asks for the current
   password; wrong ones count as wrong passwords at sign-in do, see above). The Security
   tab sets up two-factor authentication.
2. **Add a model.** AI Estate → Resources → AI Models: a provider under
   Providers, then a model under Configuration. Browse and Search add a model
   from the catalog. An entry marked **Needs API URL** (an Azure resource, a
   self-hosted server: a model the gateway knows no address for) asks for the
   address of your own endpoint before it is added. A model typed in by hand
   is asked for it on the form's API tab; when the catalog has no entry of
   that provider, the Control Plane refuses a save without one and the form
   shows its reason next to the API URL field.
3. **Create a resource group and an API key.** AI Estate → Resource Groups.
   A group's API Keys tab issues the keys agents and applications call the
   Core Gateway with; its Resources tab says which models, MCP servers,
   skills and agents the group may use. Every resource is denied by
   default: a new group reaches no model, MCP server, skill or agent until
   one is bound to it or to a parent it inherits from.
4. **Watch a call arrive.** Operations → Logs & Audit → Proxy Logs lists the
   calls the Core Gateway served. Actions held for a person to decide are
   under Mission Control → Approvals.
5. **Judge a run by its history (optional).** On an AI System, Contract → Run
   policies holds rules such as "no loan approval before the identity check
   passed", and the fact extractors they read. A new policy starts in audit:
   it records what it would have refused. A run's history, with the verdict
   of each rule, is in Run details. A source's facts count only once it is
   marked a trusted fact source (the MCP server's Policies tab, a skill's
   Basic Info, an agent card's General tab; in the Enterprise Edition also a
   declared host tool's Fact source column on the Runtime hooks tab).

What each screen does, and how to call the Core Gateway with the key, is in
the product documentation: <https://docs.brutor.ai>.

## Checks before you change the code

```bash
npm run type-check
npm run lint
npm run test:run
npm run build
npm run scan:bundle
```

The README says what each one holds.
