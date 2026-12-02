# Albright Labs MFA Plugin

### Requires October CMS 3.5 or newer (built and tested on 4.3), PHP 8.2+

## What does this plugin do?

Adds two-factor authentication to the October CMS backend.

- **TOTP codes.** Users enroll an authenticator app (Google Authenticator, Authy, 1Password) by scanning a QR code. The QR code is drawn locally, nothing is sent to a third party.
- **Grace period.** A user has 7 days (the setting, 0 to 30) to set MFA up. It counts from the day the backend user was created, or from the install for users who already existed (the migration gives each of them 7 days). It does not restart on sign-in. A user created long ago with no record is sent to setup straight away. After the grace period they are sent to the setup page on every backend request until MFA is on.
- **Verification.** Users with MFA on enter a code once per sign-in. Codes are single use. Attempts are counted before they are checked: 5 failures in 5 minutes lock the user for 5 minutes, and 20 failures in 24 hours lock verification for 24 hours (the message says to contact an administrator). Every failure and lockout is written to the event log with the user's email and IP address.
- **Recovery codes.** Turning MFA on creates 10 single-use recovery codes. See below.
- **My Account tab.** Users can enable or disable MFA, see how many recovery codes are left and generate new ones.
- **Administrators list.** An MFA column shows Enabled, Grace Period or Not Set Up.
- **Reset for others.** Superusers can reset another user's MFA from that user's page. The reset clears the secret, recovery codes and both lockouts, expires the grace period so the user must set MFA up on their next page, and is logged against the real user, even while impersonating.
- **Impersonation.** The real user decides, never the user being impersonated.

## How do I install this plugin?

Add the repository to your project's `composer.json`. It must be listed **before** the octobercms gateway entry:

```json
"repositories": [
    {
        "type": "vcs",
        "url": "https://github.com/albrightlabs/mfa-plugin"
    },
    {
        "type": "composer",
        "url": "https://gateway.octobercms.com"
    }
]
```

Then:

```
composer require albrightlabs/mfa-plugin
php artisan october:migrate
```

This also installs `spomky-labs/otphp` and `chillerlan/php-qrcode`.

## Settings

Settings > MFA > MFA Settings:

| Setting | Default | What it does |
| --- | --- | --- |
| Grace Period Days | 7 | Days a user has to set up MFA, counted from their first sign-in after the plugin is installed. |
| Issuer Name | `config('app.name')` | The name shown in the authenticator app. |

Grace Period Days must be a whole number from 0 to 30. The settings page needs the `albrightlabs.mfa.manage_settings` permission (Manage MFA settings).

## Recovery codes

When a user turns MFA on (on the setup page or in My Account) they get 10 recovery codes, formatted `xxxxx-xxxxx`.

- **The codes are shown once.** Only hashes are stored, so nobody can look them up later, including administrators. The page offers a Copy button and a .txt download. The download is built in the browser from the codes already on the page, with no extra request to the server.
- On the verification page, "Use a recovery code" signs the user in with one code. That code is then removed. Recovery attempts share the same rate limit and lockout as authenticator codes.
- My Account shows how many codes are left. "Generate new recovery codes" asks for a current authenticator code and replaces all old codes.
- Disabling or resetting MFA clears the codes.

## Custom routes: MfaGate

The plugin guards every backend page. For your own backend routes or controllers that bypass the normal backend controller flow, use `MfaGate`:

```php
use Albrightlabs\Mfa\Classes\MfaGate;

Route::get('backend/my-export', function () {
    if (!MfaGate::passes()) {
        return MfaGate::redirect();
    }

    // ...
});
```

`MfaGate::passes()` is true when nobody is signed in, when the real user has a verified session, or when the real user has no MFA yet but is still inside the grace period. `MfaGate::redirect()` returns the backend redirect to the verify page (MFA is on) or the setup page (it is not). For AJAX requests it returns an AJAX redirect so the handler never runs.

The check always uses the real user. While one user impersonates another, the impersonator's MFA state counts. A session is verified only when it holds the real user's id.

## Locked out: mfa:reset

If the only administrator loses both their authenticator and their recovery codes, reset them from the server:

```
php artisan mfa:reset admin@example.com
```

The email match is not case sensitive. The command clears the secret, the recovery codes, the enabled flag and both lockouts, expires the grace period and writes an event log entry. There is no new grace period: the user must set MFA up on their next backend page. It exits with a non-zero status when no backend user has that email. The user then signs in with their password and sets MFA up again.

## Tests

Tests run on sqlite in memory. From an October install with phpunit:

```
cd plugins/albrightlabs/mfa && ../../../vendor/bin/phpunit
```
