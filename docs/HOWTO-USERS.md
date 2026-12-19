# Managing accounts, passkeys and SSH keys: a how-to

This guide is in three parts. The first is for **administrators**: how to
create, change, disable and delete accounts with `loginproxyctl`, and how
to help people who are locked out. The second explains how **services**
(accounts for scripts, servers and AI agents) differ from people, and how
to give a machine access with an access token or an SSH key. The third is
for **users**: how to set up and use a passkey.

If any of the words here are unfamiliar (realm, session, passkey, service
account), [TUTORIAL.md](TUTORIAL.md) explains them from the beginning.
The exact behaviour of each command is in `loginproxyctl help`, and the
operational details are in [OPERATIONS.md](OPERATIONS.md).

---

# Part 1: for administrators

## Before you start

All account administration is done with `loginproxyctl`, a command-line
tool that talks to the running LoginProxy server through a private
socket. It never opens the databases itself, so the server must be
running, and you need permission to open that socket. On a typical
installation that means running the commands as root or as the
`loginproxy` user:

```sh
export LOGINPROXY_ADMIN_SOCKET=/run/loginproxy/admin.sock   # the default; set it if yours differs
loginproxyctl status        # is the server answering? which realms does it have?
loginproxyctl realm list    # realms and how many accounts each holds
```

Two habits make everything else easier.

**Always name the realm.** Every account lives in a realm, and the same
username can exist in two realms as two unrelated people. So every
account command takes `--realm`, and there is no default. It is a little
more typing, and it means you never change the wrong `alex`.

**Passwords never go on the command line.** Anything typed as an argument
ends up in your shell history and is visible to other users in the
process list. When a command needs a password, it asks for it twice
without showing it on screen. In a script, pipe it in as a single line
with `--password-stdin`.

Add `--json` to any command when you want output a program can read.

## Looking around

```sh
loginproxyctl user list --realm internal
loginproxyctl user show --realm internal alex
```

`user show` gives you the account's UUID, its kind (person or service),
whether it is active, and when it was created, last changed and last used.
The UUID is the account's permanent number. Applications know people only
by it, so it is what to quote when an application's logs mention a user.
Every command that takes a username also accepts `--id UUID` instead.

## Creating an account

For a person in an ordinary password realm:

```sh
loginproxyctl user create --realm internal alex
```

You are asked for the password twice. It must meet the realm's rules
(by default at least 12 characters). Tell the person their password by a
safe route, and suggest they change it after first signing in.

If the realm requires a code from an authenticator app
(`authentication: password+totp`), you do nothing more: the first time
Alex signs in with the password, LoginProxy walks them through scanning a
QR code. If the realm has an enrollment deadline, Alex must do that
within it.

In a **code-only realm** (`authentication: totp`) accounts have no
password. Create the account without one and give the person an
enrollment invitation, which is how they connect their authenticator app
(or create a passkey) for the first time:

```sh
loginproxyctl user create --realm kiosk carol --no-password
loginproxyctl user mfa invite --realm kiosk carol --expires 3d
```

The second command prints a token once. Send Carol a link to the
application's enrollment page with the token after a `#`, for example
`https://kiosk.example.org/enroll#lpi1_…`. The part after `#` never leaves
her browser, so it does not appear in any server's logs.

For a **program**, such as a backup job, a monitoring script or an AI
agent, do not create a person account: create a service account, as
described in [Part 2](#part-2-services-and-machines).

### Letting people sign themselves up

If you would rather not create every account yourself, a realm configured
with `registration: invitation` lets people create their own accounts
from an invitation link:

```sh
loginproxyctl invitation create --realm community --app forum --uses 1 --expires 7d
```

This prints a token once; send the invitee
`https://forum.example/register#<token>`. Use `--uses 30` for a whole
group. `invitation list` shows what is outstanding and `invitation revoke`
cancels one. Applications that have been granted the capability can
create invitations themselves.

## Changing an account

**Reset a password**, for someone who has forgotten theirs:

```sh
loginproxyctl user passwd --realm internal alex
```

This ends all of Alex's sessions, so anyone who was signed in as Alex,
including Alex, must sign in again with the new password. (People who
know their current password can change it themselves from the
application's account page; that ends their *other* sessions and keeps
the one they are using.)

**Rename an account:**

```sh
loginproxyctl user rename --realm internal alex alex.r
```

Only the name used to sign in changes. The UUID stays the same, so
nothing in any application breaks, and Alex stays signed in. Remember to
tell Alex the new username.

**Disable and re-enable** an account, for someone on leave or under
investigation:

```sh
loginproxyctl user disable --realm internal alex
loginproxyctl user enable  --realm internal alex
```

Disabling takes effect immediately: every session and access token of
the account stops working. Nothing is lost; enabling brings the account
back as it was, although its sessions and tokens stay revoked and the
person signs in again. When you are not sure whether an account should be
deleted, disable it.

## Deleting an account

```sh
loginproxyctl user delete --realm internal alex.r
```

You are asked to type the username again to confirm. In a script, add
`--yes`. Deletion is permanent: the account, its sessions, tokens,
authenticator and passkeys are gone, and its UUID is retired so that it
can never be given to anyone else. That last point matters: an
application that still holds data for that UUID can never confuse it with
a newcomer.

LoginProxy does not tell applications that an account was deleted. If an
application keeps a profile or data for the person, remove that through
the application.

## Sessions

To see where someone is signed in, and to sign them out:

```sh
loginproxyctl session list --realm internal alex
loginproxyctl session revoke SESSION-UUID          # one browser
loginproxyctl session revoke-all --realm internal alex   # everywhere
```

This is the first thing to do when someone says "I left myself signed in
on a shared computer" or "I think someone else is using my account"
(followed, in the second case, by a password reset).

Resetting a password does not revoke access tokens, because they are
separate credentials (see Part 2). If an account may be compromised,
also run `loginproxyctl token revoke-all --realm R NAME`.

## Helping people with authenticators and passkeys

You never see anyone's authenticator secret, recovery codes or passkeys.
What you can do is look at what an account has, and clear it so the
person can set things up again.

```sh
loginproxyctl user mfa status --realm internal alex
```

shows whether Alex has an authenticator app, which passkeys, how many
recovery codes are left, and whether the account is locked out after
wrong codes.

| The person says… | What to do |
|---|---|
| "I lost my phone, but I have my recovery codes." | Nothing. A recovery code at sign-in lets them set up a new phone. |
| "I lost my phone and my recovery codes." (password realm with codes) | `loginproxyctl user mfa reset --realm R NAME`. At their next sign-in with the password they set up a new authenticator. |
| Same, but in a code-only realm, or the password might be known to someone else | `loginproxyctl user mfa reset --realm R NAME --invitation`, and send them the printed token as an enrollment link. |
| "I lost the laptop with one of my passkeys." | `loginproxyctl user passkey list --realm R NAME`, then `user passkey remove --realm R NAME PASSKEY_ID`. This also ends their sessions. They can do it themselves from the account page, too. |
| "It says I'm locked out." | `loginproxyctl user mfa unlock --realm R NAME`, after making sure it really was them getting the codes wrong. |
| "I missed the deadline to set up my authenticator." | `loginproxyctl user mfa open --realm R NAME --within 3d` |

A reset removes everything at once: the authenticator, every passkey and
the recovery codes, and it ends the account's sessions. Before resetting,
make sure you are talking to the real account holder: "I lost my phone"
is the oldest trick for taking over someone else's account.

---

# Part 2: services and machines

## People and services

Every account is one of two kinds: a **person** or a **service**. You
choose when you create it, and it cannot be changed afterwards.

A person account belongs to a human who signs in through a web page,
with a password, a code from an authenticator app or a passkey,
depending on the realm. A service account belongs to a program: a
nightly backup, a monitoring check, a deployment pipeline, an AI agent, a
command-line tool that runs unattended. Programs cannot type passwords
into forms or read codes off a phone, so service accounts sign in
differently.

| | Person | Service |
|---|---|---|
| Who uses it | a human, in a browser | a program, script or agent |
| Created with | `user create` | `user create --service` |
| Password | yes (except in code-only realms) | never: one cannot be set |
| Authenticator app, passkeys, recovery codes | as the realm requires | never |
| Signs in at the login page | yes | no: any attempt fails |
| Access tokens | possible, but rarely a good idea (below) | the normal way in |
| SSH keys | not allowed | yes, for key login |
| What applications see | `X-Auth-User-Kind: person` | `X-Auth-User-Kind: service` |

Why not simply give a script someone's username and password? Because:

- **The script would be that person.** Everything it did would look as
  though they did it, and applications could not apply different rules
  to automation, such as tighter rate limits or a separate audit trail.
- **It could not get past the second step.** In a realm with codes or
  passkeys, a password alone does not sign in.
- **It would break when the person leaves,** changes their password or
  has their account disabled, and the password would be sitting in a
  configuration file where anyone with access to the machine could read
  it and sign in to the web pages as that person.

A service account avoids all of that. It has no password to leak, it
cannot be used in a browser, and disabling it affects only the program.

**One service account per job or machine** is a good rule. Name it after
what it does (`backup-agent`, `ci-deploy`, `research-agent`). Then an
application's logs say which job did what, and when one machine is
retired or compromised you can cut it off without touching the others.

Applications see a service account's requests with the same identity
headers as a person's, including its permanent UUID, so they can grant it
permissions like any other user. What a service account may do *inside*
an application is that application's decision, just as for people.

## Two ways for a machine to sign in

| | Access token | SSH key login |
|---|---|---|
| What the machine holds | a long random token, `lpt1_…` | an SSH private key |
| How long its credential lasts | until it expires (90 days by default) or is revoked | the key lasts until removed; each token it obtains lasts an hour |
| What the machine needs | any HTTP client | `ssh-keygen` (OpenSSH 8.1 or later) and an HTTP client |
| If the machine's disk is copied | the token works until it expires or you revoke it | the key works until you remove it; a token copied with it expires within the hour |
| Best for | quick set-ups, clients that cannot run `ssh-keygen`, short-lived jobs | servers and long-running jobs |

Both end up the same way: the program sends
`Authorization: Bearer lpt1_…` with each request, LoginProxy checks it,
removes it, and passes the request on with the service account's
identity. The application never sees the token.

Prefer SSH key login wherever the machine can run `ssh-keygen`. Use a
plain access token when it cannot, and give the token the shortest
expiry the job can live with.

## Step 1: let the application accept machines

An application only accepts access tokens if its configuration says so.
In `loginproxy.yaml`, an administrator adds to the application:

```yaml
applications:
  demo:
    session_scope: main
    access_tokens: true                     # accept Authorization: Bearer lpt1_...
    endpoints:
      login: "POST /login"
      key_login: "POST /.auth/key"          # only needed for SSH key login
```

The `key_login` path can be anything that does not clash with the
application's own pages; LoginProxy answers it itself and never passes it
to the application. If tokens obtained by key login should last other
than an hour, set it on the session scope, between one minute and 30 days:

```yaml
session_scopes:
  main:
    realm: internal
    key_token_lifetime: 1h
```

Check the file and restart LoginProxy to apply the change:

```sh
loginproxyctl config check --config /etc/loginproxy/loginproxy.yaml
sudo systemctl restart loginproxy
```

A restart does not sign anyone out: sessions are kept in the database.

An application with `authentication: required` lets a request with a
valid token through just as it does a signed-in browser.

## Step 2: create the service account

```sh
loginproxyctl user create --realm internal --service backup-agent
```

It goes in the same realm as the people whose application it needs to
use. `user list` shows its kind, and `user disable`, `user enable` and
`user delete` work exactly as for people: disabling it stops every token
and key login at once.

## Step 3a: give it an access token

```sh
loginproxyctl token create --realm internal --scope main \
    --name "nightly backup" --app demo --expires 90d backup-agent
```

- `--scope` is the session scope of the applications it will call. A
  token works only in that scope.
- `--app` limits it to one application; repeat it for several. Without
  it, the token works in every application of the scope that accepts
  tokens. Limit it.
- `--expires` takes a duration such as `30d`, or `never`. `never` is
  allowed for service accounts but is a standing risk: prefer an expiry
  and a calendar reminder to replace it.
- `--name` is a label for you, shown in `token list`.

The token is printed once, alone, so it can be captured straight into a
file:

```sh
loginproxyctl token create ... backup-agent > /etc/backup/loginproxy.token
chmod 600 /etc/backup/loginproxy.token
```

LoginProxy keeps only a fingerprint of it, so if it is lost, revoke it
and issue another. The program uses it like this:

```sh
curl -H "Authorization: Bearer $(cat /etc/backup/loginproxy.token)" \
     https://app.example.org/api/status
```

To see and withdraw tokens:

```sh
loginproxyctl token list --realm internal backup-agent
loginproxyctl token revoke TOKEN-UUID
loginproxyctl token revoke-all --realm internal backup-agent
```

Tokens start with `lpt1_`, which makes a leaked one easy to spot in a
repository or a log; secret scanners can be taught the pattern. If one
leaks, revoke it first.

## Step 3b: or register an SSH key

SSH key login is the passkey idea applied to machines: the machine keeps
a private key, LoginProxy keeps the matching public key, and each sign-in
is a fresh challenge signed by the machine. No long-lived secret is
stored by LoginProxy or sent over the network.

**On the machine**, as the user that runs the job, make a key:

```sh
ssh-keygen -t ed25519 -N '' -C backup-agent -f /etc/backup/id_ed25519
```

This creates the private key `/etc/backup/id_ed25519`, which never leaves
the machine, and the public key `/etc/backup/id_ed25519.pub`, which is not
secret. Keep the private key readable only by the job's user. Ed25519 is
recommended; ECDSA keys, RSA keys of 3072 bits or more, and hardware
security keys (`ssh-keygen -t ed25519-sk`) also work. SSH certificates do
not.

**On the LoginProxy server**, register the public key with the service
account:

```sh
loginproxyctl key add --realm internal --name "backup server" backup-agent id_ed25519.pub
loginproxyctl key list --realm internal backup-agent
```

A key can belong to only one account in a realm. If you are not the
administrator, send them the `.pub` file and the name of the application
the job needs; they will do this and tell you the address of the
application's key login endpoint.

**In the job**, signing in is a short exchange: ask for a challenge, sign
it, send it back, receive a token.

```sh
url=https://app.example.org/.auth/key
c=$(curl -fsS "$url" | jq -r .challenge)
printf %s "$c" | ssh-keygen -Y sign -n loginproxy -f /etc/backup/id_ed25519 -q > /tmp/sig
TOKEN=$(curl -fsS "$url" --data-urlencode "challenge=$c" \
             --data-urlencode "signature@/tmp/sig" | jq -r .access_token)

curl -H "Authorization: Bearer $TOKEN" https://app.example.org/api/status
```

The challenge is valid for two minutes and only once, so sign it straight
away. The token works in every application of the scope that accepts
tokens. When it expires, requests start failing with `401` and
`invalid_token`: run the three sign-in lines again and retry. The job
does not need to track the expiry, or even have an accurate clock.

To rotate a key, make a new one, add it, switch the job over, then remove
the old one:

```sh
loginproxyctl key remove --realm internal backup-agent KEY-ID-OR-FINGERPRINT
```

Removing a key immediately cancels every token obtained with it. If a
machine is lost or compromised, remove its key (or disable its service
account) first and ask questions after.

## AI agents

An AI agent that calls applications on someone's behalf is a program, so
it gets a service account like any other. Give each agent, or each
deployment of one, its own account, and a token limited with `--app` to
the applications it is meant to use and with a short expiry; or key
login if it runs on a server you control. The application sees the
agent as a `service` and can give it narrower permissions than the
people it works for. If the application needs to know *which* person an
agent is acting for, that is something the application records; it is
not part of LoginProxy.

## Tokens for people

An administrator can also issue an access token to a person's account,
for example for a command-line tool that person runs themselves. Use
this sparingly. A token skips the realm's second step entirely, so it is
worth exactly as much as a fully signed-in session, and it is not ended
by a password change or by "sign out everywhere". If you do issue one,
limit it to one application with `--app`, give it a short expiry, and
revoke it when it is no longer needed. People cannot have SSH keys: a
key would let them sign in without the password and second factor the
realm requires.

---

# Part 3: for users

## Passkeys

A passkey lets you sign in with your fingerprint, your face, your
device's PIN or a USB security key, instead of typing a code. It cannot
be stolen by a fake login page, which makes it the safest way to sign in
that LoginProxy offers. [TUTORIAL.md](TUTORIAL.md#9-passkeys) explains why.

Passkeys are only available if your administrator has turned them on for
your realm, and only in applications that offer them. The page names
below are those of LoginProxy's reference application; your
application's may differ slightly, but the steps are the same.

### What you need

Any recent browser and device will do: a phone (iPhone or Android), a
Mac or Windows computer with a fingerprint reader, face recognition or a
PIN, or a USB or NFC security key. Password managers such as 1Password
and Bitwarden can also hold passkeys.

### Creating your first passkey

There are two moments when you can create one.

**When you first set up your second factor.** If your realm asks for a
second step after the password and you have not set one up yet, the
setup page offers a choice: scan a QR code with an authenticator app, or
**Create a passkey**. Choose the passkey, and your browser or device
asks how you want to save it: on this device, in your phone (by scanning
a code shown on screen), on a security key, or in your password manager.
Confirm with your fingerprint, face or PIN. You are then shown your
**recovery codes**. Save them somewhere safe that is not this device:
printed in a drawer, or in your password manager. They are your way back
in if you lose every device.

**Later, from your account page.** Sign in, open **Account**, and under
**Passkeys** choose **Add a passkey**. Give it a name you will recognise
("work laptop", "my phone"), and confirm with your device as above.

If the account page says you need to sign in again first, that is
deliberate: adding or removing a passkey requires a sign-in within the
last ten minutes, so someone who finds your computer still signed in
cannot quietly add a passkey of their own. Sign out, sign in, and try
again.

**Add a passkey on each device you use**, or keep them in a password
manager or phone that syncs them. Then losing one device is an
inconvenience, not a lock-out.

### Signing in with a passkey

Depending on how your realm is set up, you will use your passkey in one
of two ways.

- **Instead of a code.** Enter your username and password as usual. On
  the next page, where you would type the six-digit code, choose
  **Sign in with a passkey** and confirm with your device.
- **Instead of everything** (passwordless). On the sign-in page, choose
  **Sign in with a passkey** without typing anything. On many browsers,
  simply clicking into the username box shows your saved passkeys in a
  drop-down: pick yours and confirm. You are signed in without a password
  or a code.

If your passkey is on your phone and you are at a computer, choose the
option to use a phone or another device; the computer shows a QR code,
you scan it with your phone, and the phone does the rest over Bluetooth.

### Managing your passkeys

The **Passkeys** section of your account page lists each passkey with its
name, when it was created and last used, and whether it is synced. From
there you can rename one or remove one. Removing a passkey signs you out
everywhere else, in case whoever has the lost device also had a session.
If your realm requires a second factor, you cannot remove your last one;
add a new one first.

If you change your password in a realm with a second step, the password
page can ask you to confirm with a passkey instead of a code.

### When something goes wrong

- **Lost a device that had a passkey:** sign in another way and remove
  that passkey from your account page, or ask your administrator to.
- **Lost every passkey and authenticator:** sign in with your password
  and a recovery code; you will then set up a new passkey or
  authenticator, which replaces all the old ones and gives you new
  recovery codes. Without recovery codes, contact your administrator.
- **The passkey isn't offered:** passkeys only work on the website
  address they were created for. If you are on an unfamiliar address,
  check you are on the real site. If you are, your passkey may be on a
  different device or password manager than the one you are using.

## Running a script or agent of your own

If you want a script, a scheduled job or an AI agent to use an
application for you, don't give it your password. Ask your administrator
for a service account for it, and follow
[Part 2](#part-2-services-and-machines): you make an SSH key on the
machine and send them the public half, or they give you an access token
limited to the application the job needs.
