# Signing in, explained: a tutorial on the ideas behind LoginProxy

You have used usernames and passwords all your life. You type them into a
box, press a button, and you are "logged in". This tutorial explains what
actually happens behind that button, and then walks through every other
option LoginProxy offers: authenticator apps, recovery codes, passkeys,
access tokens, SSH keys, invitations and single sign-on. No prior security
knowledge is assumed. Where a word has a precise meaning, it is explained
the first time it appears, and there is a glossary at the end.

If you are looking for exact configuration keys or header names, those are
in [PROTOCOL.md](PROTOCOL.md), [INTEGRATION.md](INTEGRATION.md) and the
annotated [loginproxy.example.yaml](../loginproxy.example.yaml). This
document is about *why* and *what*, not *exactly how*.

---

## 1. The problem LoginProxy solves

Imagine an office building where every room has its own lock, its own
keys, and its own list of who is allowed in. Each room's owner has to cut
keys, keep the list up to date, notice when a key is lost and change the
lock. Some owners are careful. Some are not. And a visitor needs a
different key for every room.

That is how most web applications handle sign-in. Each one stores its own
passwords, writes its own login page, invents its own way of remembering
who you are, and gets some of it wrong.

LoginProxy is the receptionist at the front door. It checks who you are
once, gives you a visitor badge, and tells every room behind it: "this
person is visitor number 7f3c…". The rooms (the applications) no longer
handle keys at all. They just read the badge number and decide what that
person may do inside.

Three pieces work together:

```
your browser ──HTTPS──> NGINX ──> LoginProxy ──> the application
```

- **NGINX** is the building's street entrance. It handles the encrypted
  connection (the padlock in your browser) and decides which application
  you are trying to reach.
- **LoginProxy** is the receptionist. It knows the accounts, checks
  passwords and other proofs, hands out and checks badges, and passes
  each request on with a note saying who sent it.
- **The application** is the room. It does the actual work: your notes,
  your chat, your files. It trusts LoginProxy's note and nothing else.

Two ideas follow from this arrangement and are worth keeping in mind
throughout:

- **Authentication is not authorisation.** *Authentication* answers "who
  are you?". *Authorisation* answers "what may you do?". LoginProxy does
  the first. Each application does the second, because only it knows
  whether you are an editor, a reader or an administrator of *its* data.
- **The application never sees your secrets.** It never receives your
  password, your codes or your badge. It receives only a number that
  identifies you. If an application is ever broken into, your password is
  not there to steal.

---

## 2. Accounts, usernames and the permanent number

### What an account is

An **account** is LoginProxy's record of one person or one machine that
can sign in. It has:

- a **username**, which you type to sign in;
- one or more ways of proving it is you (a password, an authenticator
  app, a passkey, and so on);
- a **status**: active or disabled;
- and, behind the scenes, a **UUID**.

### The UUID: your employee number

A UUID ("universally unique identifier") is a long random number written
like `7f3c9a2e-41b8-4c0d-9e5f-3a1b2c4d5e6f`. Every account gets one when it
is created. It never changes, even if your username changes, and it is
never given to anyone else, even after your account is deleted.

Think of your username as the name on your door and the UUID as your
employee number. You might change your name; the payroll system still
knows you by your number. Applications behind LoginProxy key everything
they store about you on this number, which is why renaming an account
breaks nothing.

### Why applications don't get your username

This surprises people. LoginProxy deliberately does **not** tell
applications your username. A username is a *credential*, half of what
you type to get in. It is not your display name and it is not your email
address, even if it looks like one. If an application wants to show your
name, it asks you for one and stores it against your UUID. This keeps the
sign-in secret separate from the things an application shows to other
people.

### Realms: separate populations

A **realm** is a separate set of accounts, like two companies sharing a
building. One realm might be "internal" for staff and another "community"
for members of a public forum. Each realm has its own accounts, its own
rules for passwords, and its own rules for how people sign in. The
username `alex` in one realm has nothing to do with `alex` in another.

### People and services

An account is either a **person** or a **service**. A service account
belongs to a program: a backup job, a monitoring script, an AI agent. It
never has a password and never signs in through a web page. It uses
access tokens or SSH keys instead (section 9). Applications are told which
kind of account sent each request, so they can treat automated callers
differently.

---

## 3. Passwords, done properly

You already know passwords. Here is what LoginProxy does with yours.

### It never stores it

When you set a password, LoginProxy runs it through a **password hashing
function** called **Argon2id** and stores only the result, the *hash*. A
hash is like a fingerprint of the password: easy to compute from the
password, practically impossible to turn back into it. When you sign in,
LoginProxy hashes what you typed and compares fingerprints.

Argon2id is deliberately slow and memory-hungry. One check takes a
fraction of a second for LoginProxy, but someone who steals the database
and wants to try billions of guesses finds each guess expensive.

Before hashing, your password is **normalised**, so that the same
password typed on a phone and on a laptop, which may encode some accented
characters differently, is treated as the same password.

### Password rules

Each realm sets a minimum and maximum length. Length matters far more
than mixing symbols: a long phrase like `correct horse battery staple` is
much stronger than `P@ss1!`. Where a password is the *only* thing protecting
an account, 15 characters or more is a sensible minimum.

### Guessing is slowed down

If someone tries many wrong passwords, LoginProxy starts answering "too
many attempts, try again later", both for the address they are coming
from and for the account they are trying. The pause grows with each
round of failures. This is called **rate limiting**.

### It doesn't say which part was wrong

A failed sign-in always says the same thing: "incorrect username or
password". LoginProxy never reveals whether the username exists or the
account is disabled. Otherwise an attacker could first discover which
usernames are real and then concentrate on those. This is called
preventing **account enumeration**.

---

## 4. Sessions: the visitor badge

### Why you don't type your password on every page

After you sign in, you click around for an hour without typing your
password again. That works because LoginProxy gives your browser a
**session**: a badge that says "this browser signed in as account
7f3c… at 9:14".

The badge is stored in a **cookie**, a small piece of data the browser
keeps for a website and sends back with every request to it. LoginProxy's
session cookie is a long random secret. LoginProxy keeps only a
fingerprint of it, so even a copy of its session database cannot be used
to impersonate anyone.

The cookie is set up so that:

- scripts on the page cannot read it (`HttpOnly`);
- it is only sent over encrypted connections (`Secure`);
- it belongs to exactly one website host, not its neighbours
  (the `__Host-` prefix);
- the application behind LoginProxy never sees it at all.

### How long a session lasts

Badges expire. Each session has two clocks:

- an **idle timeout**: if you do nothing for, say, two hours, the session
  ends;
- an **absolute timeout**: however active you are, after, say, 24 hours
  you sign in again.

### "Remember me"

If the realm allows it, ticking "remember me" gives you a longer-lived
session (for example 30 days) that survives closing the browser. Without
it, the session ends when the browser is closed or the timeouts run out,
whichever comes first. Remember-me is convenient on your own computer and
a bad idea on a shared one.

### Ending sessions

- **Log out** ends the session in this browser.
- **Log out everywhere** ends every session of your account: the laptop
  you left at work, the phone you lost.
- **Changing your password** ends every *other* session and keeps the one
  you are using, so if someone had your old password, they are thrown out.
- An administrator can end any session, and disabling or deleting an
  account ends all of its sessions at once.

### Applications get a session number too

Each request carries the session's own UUID, separate from your account's.
An application can use it to remember things for this sign-in only, such
as the contents of a half-finished form. Applications can also ask
LoginProxy to keep a few small values for them with each session, such as
your preferred language: these are called **session variables**.

---

## 5. Single sign-on and session scopes

**Single sign-on** means signing in once and being signed in to several
applications. In LoginProxy this is controlled by **session scopes**.

A session scope is a group of applications that share badges. Sign in to
any of them and you are signed in to all of them. Log out of one and you
are logged out of all. Applications in different scopes keep separate
sessions, even if they use the same realm, so you might be signed in to
the wiki but still need to sign in to the payroll application.

Why would anyone *not* want single sign-on? Because a badge stolen from a
low-value application would then open a high-value one too. Scopes let an
administrator decide which applications are close enough in trust to
share a badge.

There is one practical limit: cookies belong to a single website host. Two
applications on different hostnames (`wiki.example.org` and
`chat.example.org`) cannot share a browser session, even in one scope.
Single sign-on works between applications served from the same host,
for example at different paths.

---

## 6. Who may reach an application at all

Each application chooses one of three **authentication policies**:

| Policy | What happens |
|---|---|
| `none` | LoginProxy forwards requests without any identity. Fine for a public website. |
| `optional` | Signed-in visitors arrive with their identity; anonymous ones arrive without. The application decides what each may see. A blog where anyone can read and members can comment. |
| `required` | Anonymous visitors never reach the application. Browsers are sent to the sign-in page; other clients get "401 Unauthorised". A few chosen paths (stylesheets, a health check) can stay public. |

`required` is the strongest: even if the application has a bug that
forgets to check who you are, LoginProxy has already turned anonymous
visitors away.

---

## 7. Why a password alone isn't enough

Passwords have three well-known weaknesses:

1. **They get reused.** If you use the same password on a site that is
   later breached, attackers will try it everywhere else. This is called
   **credential stuffing**.
2. **They get guessed.** Short or common passwords fall to patient
   guessing, despite rate limiting.
3. **They get phished.** A convincing fake login page, reached from an
   email link, simply asks you for it. **Phishing** is the most common way
   accounts are taken over.

The fix is **multi-factor authentication (MFA)**: requiring more than one
kind of proof. Security people sort proofs into three kinds, called
**factors**:

- **something you know**: a password, a PIN;
- **something you have**: your phone, a security key;
- **something you are**: a fingerprint, your face.

Two proofs of the *same* kind (two passwords) are not much better than
one. Two of *different* kinds are much stronger: a thief needs to steal
your password *and* your phone.

LoginProxy offers two "something you have" options: **authenticator
codes** and **passkeys**. Each realm chooses its own policy.

---

## 8. Authenticator apps and six-digit codes (TOTP)

### What you see

You install an **authenticator app** on your phone: Microsoft
Authenticator, Google Authenticator, Synology Secure SignIn, 1Password, or
any other that supports the standard. You scan a QR code once. From then
on the app shows a six-digit code for your account that changes every 30
seconds. When you sign in, LoginProxy asks for the current code.

### How it works

The QR code contains a **shared secret**: a random number that only your
phone and LoginProxy know. Every 30 seconds, both sides combine the secret
with the current time and compute the same six digits. Nothing is sent
over the network to your phone; it just needs a roughly correct clock.
This method is called **TOTP**, "time-based one-time password".

A code is accepted only once, and only for about a minute and a half
around the moment it was shown, which allows for slightly wrong clocks.
Unlike your password, LoginProxy has to be able to read the secret back to
check codes, so it cannot just store a fingerprint. Instead it stores the
secret **encrypted**, with a key kept in a separate file outside the
database.

### The three realm policies

| Realm policy | You sign in with | Good for |
|---|---|---|
| `password` | a password | the simplest setup; use long passwords |
| `password+totp` | a password, then a code | most realms holding anything valuable |
| `totp` | your username and a code, no password at all | low-risk services where passwords are a nuisance |

With `password+totp`, sign-in happens in **two steps**. You enter your
username and password; if they are correct, the next page asks for your
code. Between the two steps you are *not* signed in yet; this half-way
state is called a **pending** sign-in. It lasts five minutes and allows a
handful of attempts.

With `totp`, a code alone signs you in. That is convenient but it is only
*one* factor, your phone: whoever has your phone (unlocked) or a copy of
its secret has your account. Wrong codes lock the account for longer and
longer, up to a day, so guessing six digits is hopeless.

The policy applies to the whole realm, not to individual users. If people
could switch MFA off for themselves, a stolen password could be used to do
exactly that.

### Enrollment: setting up the app

**Enrollment** is the one-time setup where you scan the QR code. In a realm
that requires codes, you are asked to enroll the first time you sign in.
The page shows the QR code (or the secret as text, for those who cannot
scan) and asks for the first code to confirm it worked. Administrators can
set a deadline after which people who never enrolled must contact them.

The secret is generated by LoginProxy and shown only to your browser. The
application you are signing in to never sees it.

### Recovery codes: the spare key

When you finish enrolling, you are shown **ten recovery codes**, once.
Each can be used a single time instead of a code from your phone. Print
them or put them in your password manager, but not on the phone they are
meant to replace.

If you lose your phone, you sign in with your password and one recovery
code. LoginProxy then walks you through enrolling a new phone, which
replaces the old one and gives you fresh recovery codes. As a safety
measure, this also ends every other session of your account, in case
whoever has the old phone also had a session.

### Enrollment invitations: when everything is lost

If you have lost both your phone and your recovery codes, an
administrator can give you an **enrollment invitation**: a one-off link
that lets your account set up a new authenticator. It replaces whatever
you had before.

### The weakness of codes

Codes stop credential stuffing and guessing cold. They do **not** stop a
good phishing page. A fake site can ask for your password and your code
and pass both to the real site within 30 seconds. To defeat that, you
need passkeys.

---

## 9. Passkeys

### What you see

A **passkey** is a sign-in that uses your device's own unlock: your
fingerprint, your face, your phone's PIN, or a USB security key. You click
"sign in with a passkey", your device asks you to unlock it, and you are
in. Nothing to type, nothing to remember.

### How it works, simply

A passkey is a pair of matching keys, created on your device when you set
it up:

- a **private key**, which never leaves your device (or your password
  manager, or your Apple or Google account, if the passkey is synced);
- a **public key**, which LoginProxy stores. It is not secret: knowing it
  does not let you sign in.

To sign in, LoginProxy sends a fresh random **challenge**. Your device,
after you unlock it, signs the challenge with the private key. LoginProxy
checks the signature with the public key. Only the device holding the
private key could have produced it, and the challenge is different every
time, so a recorded answer is useless later. This is **public-key
cryptography**, the same idea that protects the padlock in your browser.

### Why passkeys can't be phished

Two things are built into the standard behind passkeys (WebAuthn):

- Each passkey is bound to the website's domain when it is created. Your
  device simply will not use your `example.org` passkey on
  `examp1e-login.com`.
- The browser adds the real address of the page to what is signed, and
  LoginProxy checks that address against its configuration.

So even if you are fooled by a fake page, there is nothing it can ask you
to type and nothing it can relay. This is called **phishing resistance**,
and it is the main reason passkeys are recommended.

### Two factors in one

A passkey that asks for your fingerprint or PIN is "something you have"
(the device) *and* "something you are" or "know" (the fingerprint or PIN).
That is why LoginProxy can allow a passkey alone to sign you in.

### How a realm can use passkeys

| Realm policy | With passkeys enabled |
|---|---|
| `password+totp` | after your password, a passkey can be used **instead of a code**; and if the realm allows **passwordless** sign-in, a passkey alone also works |
| `password` or `totp` | a passkey alone signs you in (passwordless) as an alternative to the usual way |

When you first enroll in a realm with passkeys, you can choose either an
authenticator app or a passkey. Later, from a signed-in session, you can
add more passkeys (one per device is a good habit), rename them and
remove them. Adding or removing one needs a *recent* sign-in, within the
last ten minutes, so a badge stolen yesterday cannot be used to slip in
an attacker's passkey.

### Synced or device-bound

Some passkeys stay on one device (a USB security key, for instance).
Others are **synced** through your Apple, Google or password-manager
account, so a new phone has them automatically. Synced passkeys are more
convenient and harder to lose; they are as safe as the account they sync
through.

### Where passkeys are valid

Every passkey belongs to a domain called the **relying party ID**, for
example `example.org`. It works on that domain and its subdomains
(`app.example.org`). The administrator chooses it once and should never
change it, because every existing passkey is tied to it.

### What passkeys don't fix

As long as a realm still lets people sign in with a password and a code,
someone who is phished *that way* can still lose their account. Passkeys
protect the people who use them.

---

## 10. Machines: service accounts, access tokens and SSH keys

Scripts, command-line tools and AI agents cannot fill in a login form or
pick up a phone. LoginProxy gives them their own ways in.

### Access tokens

An **access token** is a long random string, like `lpt1_…`, that a program
sends with each request:

```
Authorization: Bearer lpt1_...
```

"Bearer" means "whoever bears (holds) this token is let in", so a token
must be guarded like a password. LoginProxy makes them safer to use by
narrowing what each one can do:

- an administrator creates it for one account, for one session scope, and
  optionally only for some applications in that scope;
- it expires (90 days by default; "never" is possible but discouraged);
- it can be revoked individually at any time;
- applications must opt in to accepting tokens at all.

The application sees exactly the same identity as for a browser, plus a
note that the request came with a token. It never sees the token itself.

Tokens are not affected by MFA: a script cannot use an authenticator app.
That is why tokens are issued by an administrator and limited in scope and
lifetime.

### SSH key login

Storing a 90-day token on a server is a risk: if the server is copied,
the token goes with it. Machines that can run `ssh-keygen` can do better.

The machine keeps an **SSH key pair**, the same kind used to log in to
servers. Its public key is registered with its service account. To sign
in, the machine asks LoginProxy for a challenge, signs it with its private
key, and gets back a token that lasts an hour. When that expires, it signs
another challenge. No long-lived secret is ever stored in LoginProxy or
handed to the machine, and removing the key instantly cancels every token
obtained with it. It is the passkey idea, applied to machines.

---

## 11. Getting an account: administrators and invitations

LoginProxy does not have open sign-up where anyone on the internet can
create an account. There are two ways in:

- **An administrator creates the account** with the `loginproxyctl`
  command-line tool. This is the default.
- **By invitation.** A realm can allow registration with an
  **invitation**: a link containing a secret token. Whoever has the link
  can create an account by choosing a username and password (and, in an
  MFA realm, enrolling at once).

Invitations can be limited to a number of uses (one person, or a whole
class of 30), given an expiry date, and revoked. They are created by an
administrator, or by an application that has been given permission to
invite, for example a forum where existing members invite friends.

The invitation token is placed after a `#` in the link
(`https://forum.example/register#lpi1_…`). Browsers never send that part of
an address to any server, so the token does not end up in logs.

LoginProxy does not send email. Whoever creates an invitation delivers
the link.

---

## 12. Protection you don't have to think about

### Cross-site request forgery

Because the browser sends cookies automatically, a malicious website you
visit could try to make your browser send a request to an application you
are signed in to: "post this message", "delete that file". This is
**cross-site request forgery (CSRF)**. LoginProxy checks every request
that would change something, using information the browser itself
supplies about where the request came from, and refuses those that came
from another site. The sign-in, sign-out and password pages are always
protected this way.

### Forged identity

Since applications trust LoginProxy's note about who you are, an attacker
might try to write that note themselves. LoginProxy removes any such
header a client sends, in any spelling, before adding its own. And
applications are set up so that only LoginProxy can reach them.

### Failing safely

If LoginProxy cannot read its database, it answers "service unavailable".
It never lets a request through as if it were anonymous, and never as if
it were someone else.

---

## 13. Choosing what to use

| If you want… | Use |
|---|---|
| the simplest setup for a small trusted group | `password` realm with long passwords |
| solid protection for real data | `password+totp` realm |
| the best protection, and an easy sign-in | `password+totp` with passkeys enabled and passwordless allowed; encourage everyone to add a passkey |
| low-friction access to something low-risk | `totp` realm, optionally with passkeys |
| one sign-in across several tools on one host | put them in the same session scope |
| a high-value tool that shouldn't share a badge | give it its own scope |
| a script or agent to call an application | a service account with an access token limited to that application |
| a server that calls an application regularly | a service account with an SSH key and key login |
| members to bring in new members | a realm with invitation registration, and an application allowed to create invitations |

---

## Glossary

**Absolute timeout.** The maximum lifetime of a session, however active.

**Access token.** A secret string (`lpt1_…`) a program sends with each
request instead of a session cookie.

**Account.** LoginProxy's record of one person or service that can sign in.

**Argon2id.** The slow, memory-hard function used to hash passwords.

**Authentication.** Establishing who someone is.

**Authorisation.** Deciding what someone may do. The application's job.

**Bearer token.** A secret that grants access to whoever presents it.

**Cookie.** A small piece of data a browser stores for a site and sends
back with each request.

**CSRF (cross-site request forgery).** Another site making your browser
send a request using your session.

**Enrollment.** Setting up a second factor, such as scanning a QR code.

**Enrollment invitation.** A one-off link from an administrator that lets
an existing account set up a new authenticator.

**Factor.** A kind of proof: something you know, have or are.

**Hash.** A one-way fingerprint of a value.

**Idle timeout.** How long a session survives without activity.

**Invitation.** A link with a secret token that allows creating an account.

**MFA (multi-factor authentication).** Requiring proofs of more than one
kind.

**Passkey.** A key pair on your device, unlocked by fingerprint, face or
PIN, used to sign in without phishing risk.

**Passwordless.** Signing in with a passkey alone.

**Pending sign-in.** The state between the first and second step of a
two-step sign-in. You are not signed in yet.

**Phishing.** Tricking someone into giving their credentials to a fake
site.

**Realm.** A separate population of accounts with its own rules.

**Recovery code.** A single-use code that stands in for your authenticator
when your phone is lost.

**Relying party ID.** The domain a passkey is bound to.

**Remember me.** A longer session that survives closing the browser.

**Service account.** An account for a program. No password; uses tokens or
SSH keys.

**Session.** The record that a browser signed in, carried in a cookie.

**Session scope.** A group of applications that share sessions (single
sign-on).

**Session variables.** A few small values an application keeps with each
session through LoginProxy.

**Single sign-on.** Signing in once for several applications.

**SSH key login.** A machine proving its identity by signing a challenge
with its SSH key, in exchange for a short-lived access token.

**TOTP.** Time-based one-time password: the six-digit codes of an
authenticator app.

**UUID.** The permanent random number that identifies an account (or a
session) and is never reused.
