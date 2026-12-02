<?php namespace Albrightlabs\Mfa\Classes;

use DB;
use Cache;
use Hash;
use Request;
use Illuminate\Support\Facades\RateLimiter;
use Session;
use System\Models\EventLog;
use Carbon\Carbon;
use OTPHP\TOTP;
use Backend\Models\User;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Models\Settings;
use chillerlan\QRCode\QRCode;
use chillerlan\QRCode\QROptions;

/**
 * MfaService handles all TOTP-based multi-factor authentication operations.
 *
 * This service wraps the spomky-labs/otphp library to provide secret generation,
 * QR code URI construction, TOTP code verification with rate limiting, and
 * grace period management for backend users.
 */
class MfaService
{
    /**
     * @var int RATE_LIMIT_MAX_ATTEMPTS maximum failed verification attempts before lockout.
     */
    const RATE_LIMIT_MAX_ATTEMPTS = 5;

    /**
     * @var int RATE_LIMIT_DECAY_MINUTES number of minutes a lockout lasts.
     */
    const RATE_LIMIT_DECAY_MINUTES = 5;

    /**
     * @var int TOTP_LEEWAY seconds of tolerance to account for clock drift
     *          between server and authenticator device. Must be less than
     *          the 30-second TOTP period. 29 seconds covers one full step
     *          of drift in each direction.
     */
    const TOTP_LEEWAY = 29;

    /**
     * @var string SETUP_SESSION_KEY pending secret of the setup page.
     */
    const SETUP_SESSION_KEY = 'mfa_setup_secret';

    /**
     * @var string PROFILE_SETUP_SESSION_KEY pending secret of the My Account tab.
     */
    const PROFILE_SETUP_SESSION_KEY = 'mfa_profile_setup_secret';

    /**
     * rememberSetupSecret keeps a pending secret in the session, bound to the user it was made for.
     */
    public function rememberSetupSecret(string $key, User $user, string $secret): void
    {
        Session::put($key, ['user_id' => (int) $user->id, 'secret' => $secret]);
    }

    /**
     * pendingSetupSecret returns the pending secret only when it was made for this user.
     */
    public function pendingSetupSecret(string $key, User $user): ?string
    {
        $pending = Session::get($key);

        if (!is_array($pending) || !isset($pending['user_id'], $pending['secret'])
            || !is_int($pending['user_id']) || $pending['user_id'] !== (int) $user->id) {
            return null;
        }

        return (string) $pending['secret'];
    }

    /**
     * forgetSetupSecrets drops both pending secrets (used when someone signs in).
     */
    public static function forgetSetupSecrets(): void
    {
        Session::forget([static::SETUP_SESSION_KEY, static::PROFILE_SETUP_SESSION_KEY]);
    }

    /**
     * generateSecret creates a new random TOTP secret encoded in base32.
     *
     * @return string
     */
    public function generateSecret(): string
    {
        // 160 bits, the RFC 4226 recommended length: a 32-character key that
        // is practical to type into an authenticator app by hand. The library's
        // own default (512 bits, 103 characters) is not.
        return \ParagonIE\ConstantTime\Base32::encodeUpperUnpadded(random_bytes(20));
    }

    /**
     * getQrCodeUri generates the otpauth:// provisioning URI used to build QR codes
     * that authenticator apps (e.g. Google Authenticator) can scan.
     *
     * @param User   $user   the backend user the secret belongs to
     * @param string $secret the base32-encoded TOTP secret
     * @return string
     */
    public function getQrCodeUri(User $user, string $secret): string
    {
        $totp = TOTP::createFromSecret($secret);

        $issuer = Settings::get('issuer_name') ?: config('app.name', 'Application');

        $totp->setIssuer($issuer);
        $totp->setLabel($user->email);

        return $totp->getProvisioningUri();
    }

    /**
     * generateQrCodeDataUri returns a base64-encoded PNG data URI for the given
     * otpauth:// provisioning URI so it can be embedded directly in an HTML img tag.
     *
     * Uses chillerlan/php-qrcode to generate the QR code locally — no outbound
     * HTTP calls are made.
     *
     * @param string $otpauthUri the otpauth:// URI to encode as a QR code
     * @return string            base64 data URI, e.g. "data:image/png;base64,..."
     */
    public function generateQrCodeDataUri(string $otpauthUri): string
    {
        if (!str_starts_with($otpauthUri, 'otpauth://')) {
            return '';
        }

        $options = new QROptions([
            'outputType'   => QRCode::OUTPUT_IMAGE_PNG,
            'outputBase64' => false,
            'scale'        => 5,
            'quietzoneSize' => 2,
        ]);

        $imageData = (new QRCode($options))->render($otpauthUri);

        if (empty($imageData)) {
            return '';
        }

        return 'data:image/png;base64,' . base64_encode($imageData);
    }

    /**
     * verifyCode validates a TOTP code for the given secret, applying a one-step
     * leeway window to account for clock drift between server and authenticator device.
     *
     * Rate limiting is applied per user: after RATE_LIMIT_MAX_ATTEMPTS consecutive
     * failures the user is locked out for RATE_LIMIT_DECAY_MINUTES minutes.
     *
     * @param string $secret the base32-encoded TOTP secret
     * @param string $code   the 6-digit code supplied by the user
     * @param int    $userId the backend user ID, used for rate-limit tracking
     * @return array{success: bool, message: string}
     */
    public function verifyCode(string $secret, string $code, int $userId): array
    {
        if ($locked = $this->beginAttempt($userId)) {
            return ['success' => false, 'message' => $locked];
        }

        if ($this->isCodeAlreadyUsed($userId, $code)) {
            $this->recordFailure($userId, 'authenticator code (already used)');

            return [
                'success' => false,
                'message' => 'This code has already been used. Please wait for a new code.',
            ];
        }

        $totp = TOTP::createFromSecret($secret);

        if (!$totp->verify($code, null, static::TOTP_LEEWAY)) {
            return [
                'success' => false,
                'message' => $this->recordFailure($userId, 'authenticator code', 'Invalid verification code.'),
            ];
        }

        $this->clearFailedAttempts($userId);
        $this->markCodeAsUsed($userId, $code);

        return [
            'success' => true,
            'message' => 'Verification successful.',
        ];
    }

    /**
     * getManualEntryKey returns the TOTP secret formatted in groups of four
     * characters to make it easier for users to enter manually into authenticator apps.
     *
     * @param string $secret the base32-encoded TOTP secret
     * @return string        e.g. "JBSW Y3DP EBXX K4TF"
     */
    public function getManualEntryKey(string $secret): string
    {
        return implode(' ', str_split($secret, 4));
    }

    /**
     * hasGracePeriodExpired checks whether the user's MFA grace period has passed.
     *
     * Returns true when the user has no MFA record, when the grace period expiry is
     * null (never set), or when the expiry timestamp is in the past.
     *
     * @param User $user
     * @return bool
     */
    public function hasGracePeriodExpired(User $user): bool
    {
        $setting = MfaSetting::where('user_id', $user->id)->first();

        if (!$setting) {
            return true;
        }

        if ($setting->is_enabled) {
            return false;
        }

        if (is_null($setting->grace_period_expires_at)) {
            return true;
        }

        return Carbon::parse($setting->grace_period_expires_at)->isPast();
    }

    /**
     * startGracePeriod makes sure the user has an MFA record. A user without one
     * gets a grace period of grace_period_days counted from the day the backend
     * user was created (not from first sign-in), so an account created long ago
     * that never signed in since the install is forced to set up straight away.
     * Users who existed at install time were given theirs by the migration.
     *
     * Race safe: two parallel first requests insert once and both read the row.
     *
     * @param User $user
     * @return MfaSetting
     */
    public function startGracePeriod(User $user): MfaSetting
    {
        $setting = MfaSetting::where('user_id', $user->id)->first();

        if ($setting) {
            return $setting;
        }

        $days    = (int) Settings::get('grace_period_days', 7);
        $created = $user->created_at ? Carbon::parse($user->created_at) : Carbon::now();

        DB::table('albrightlabs_mfa_settings')->insertOrIgnore([
            'user_id'                 => $user->id,
            'is_enabled'              => false,
            'grace_period_expires_at' => $created->copy()->addDays($days),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        return MfaSetting::where('user_id', $user->id)->firstOrFail();
    }

    /**
     * enableMfa saves a verified TOTP secret and marks MFA as enabled for the user.
     *
     * @param User   $user   the backend user
     * @param string $secret the base32-encoded TOTP secret that has already been verified
     * @return MfaSetting
     */
    public function enableMfa(User $user, string $secret): MfaSetting
    {
        $setting             = MfaSetting::firstOrNew(['user_id' => $user->id]);
        $setting->secret     = $secret;
        $setting->is_enabled = true;
        $setting->enabled_at = Carbon::now();
        $setting->save();

        $this->issueRecoveryCodes($user);

        return $setting;
    }

    /**
     * disableMfa clears the TOTP secret and marks MFA as disabled for the user.
     *
     * @param User $user the backend user
     * @return MfaSetting
     */
    public function disableMfa(User $user): MfaSetting
    {
        $setting             = MfaSetting::firstOrNew(['user_id' => $user->id]);
        $setting->secret     = null;
        $setting->is_enabled = false;
        $setting->enabled_at = null;
        $setting->recovery_codes = null;
        $setting->save();

        return $setting;
    }

    /**
     * resetMfa clears a user's MFA settings, the recovery codes and both rate
     * limits, and expires the grace period immediately, so the user has to set
     * MFA up again on their next page instead of getting more password-only days.
     * Used by the superuser button and mfa:reset.
     *
     * @param User $user the backend user whose MFA is being reset
     * @return MfaSetting
     */
    public function resetMfa(User $user): MfaSetting
    {
        $setting                          = MfaSetting::firstOrNew(['user_id' => $user->id]);
        $setting->secret                  = null;
        $setting->is_enabled              = false;
        $setting->enabled_at              = null;
        $setting->recovery_codes          = null;
        $setting->grace_period_expires_at = Carbon::now();
        $setting->save();

        $this->clearFailedAttempts($user->id);
        $this->clearLongLimit($user->id);

        return $setting;
    }

    // -------------------------------------------------------------------------
    // Recovery codes
    // -------------------------------------------------------------------------

    /**
     * @var int RECOVERY_CODE_COUNT number of recovery codes issued at a time.
     */
    const RECOVERY_CODE_COUNT = 10;

    /**
     * @var string RECOVERY_CODE_ALPHABET characters used in recovery codes.
     *             Ambiguous characters (0, o, 1, l, i) are left out.
     */
    const RECOVERY_CODE_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';

    /**
     * @var array|null codes issued by the last enableMfa() or issueRecoveryCodes() call.
     */
    protected $issuedRecoveryCodes = null;

    /**
     * generateRecoveryCodes returns a fresh set of plain recovery codes (xxxxx-xxxxx).
     *
     * @return array
     */
    public function generateRecoveryCodes(): array
    {
        $alphabet = static::RECOVERY_CODE_ALPHABET;
        $max      = strlen($alphabet) - 1;
        $codes    = [];

        while (count($codes) < static::RECOVERY_CODE_COUNT) {
            $raw = '';
            for ($i = 0; $i < 10; $i++) {
                $raw .= $alphabet[random_int(0, $max)];
            }
            $codes[$raw] = substr($raw, 0, 5) . '-' . substr($raw, 5);
        }

        return array_values($codes);
    }

    /**
     * issueRecoveryCodes replaces the user's recovery codes with a new set. Only
     * hashes are stored. The plain codes are returned and must be shown once.
     *
     * @param User $user
     * @return array plain codes
     */
    public function issueRecoveryCodes(User $user): array
    {
        $codes = $this->generateRecoveryCodes();

        $setting = MfaSetting::firstOrNew(['user_id' => $user->id]);
        $setting->recovery_codes = array_map(fn ($code) => Hash::make($code), $codes);
        $setting->save();

        return $this->issuedRecoveryCodes = $codes;
    }

    /**
     * pullIssuedRecoveryCodes returns the plain codes issued by the last
     * enableMfa() or issueRecoveryCodes() call on this instance, once.
     *
     * @return array
     */
    public function pullIssuedRecoveryCodes(): array
    {
        $codes = $this->issuedRecoveryCodes ?? [];
        $this->issuedRecoveryCodes = null;

        return $codes;
    }

    /**
     * countRecoveryCodes returns how many unused recovery codes the user has.
     *
     * @param User $user
     * @return int
     */
    public function countRecoveryCodes(User $user): int
    {
        $setting = MfaSetting::where('user_id', $user->id)->first();

        return $setting ? count($setting->recovery_codes ?: []) : 0;
    }

    /**
     * normalizeRecoveryCode lowercases the input and restores the xxxxx-xxxxx grouping.
     *
     * @param string $code
     * @return string
     */
    protected function normalizeRecoveryCode(string $code): string
    {
        $raw = strtolower(preg_replace('/[^A-Za-z0-9]/', '', $code));

        return strlen($raw) === 10 ? substr($raw, 0, 5) . '-' . substr($raw, 5) : $raw;
    }

    /**
     * verifyRecoveryCode checks a recovery code and, when valid, removes it so it
     * cannot be used again. Shares the TOTP rate limit and lockout.
     *
     * @param User   $user
     * @param string $code
     * @return array{success: bool, message: string}
     */
    public function verifyRecoveryCode(User $user, string $code): array
    {
        $userId = (int) $user->id;

        if ($locked = $this->beginAttempt($userId)) {
            return ['success' => false, 'message' => $locked];
        }

        $code = $this->normalizeRecoveryCode($code);

        // Read, check and remove under a row lock so one code cannot be spent twice.
        $matched = DB::transaction(function () use ($userId, $code) {
            $setting = MfaSetting::where('user_id', $userId)->lockForUpdate()->first();
            $hashes  = $setting && $setting->is_enabled ? ($setting->recovery_codes ?: []) : [];

            foreach ($hashes as $index => $hash) {
                if (Hash::check($code, $hash)) {
                    unset($hashes[$index]);
                    $setting->recovery_codes = array_values($hashes);
                    $setting->save();

                    return true;
                }
            }

            return false;
        });

        if ($matched) {
            $this->clearFailedAttempts($userId);

            return [
                'success' => true,
                'message' => 'Recovery code accepted.',
            ];
        }

        return [
            'success' => false,
            'message' => $this->recordFailure($userId, 'recovery code', 'Invalid recovery code.'),
        ];
    }

    /**
     * regenerateRecoveryCodes replaces all recovery codes after confirming a
     * current TOTP code.
     *
     * @param User   $user
     * @param string $totpCode
     * @return array{success: bool, message: string, codes: array}
     */
    public function regenerateRecoveryCodes(User $user, string $totpCode): array
    {
        $setting = MfaSetting::where('user_id', $user->id)->first();

        if (!$setting || !$setting->is_enabled) {
            return ['success' => false, 'message' => 'MFA is not enabled on your account.', 'codes' => []];
        }

        $result = $this->verifyCode($setting->secret, $totpCode, (int) $user->id);

        if (!$result['success']) {
            return $result + ['codes' => []];
        }

        return [
            'success' => true,
            'message' => 'New recovery codes generated.',
            'codes'   => $this->issueRecoveryCodes($user),
        ];
    }

    // -------------------------------------------------------------------------
    // Rate limiting helpers
    // -------------------------------------------------------------------------

    /**
     * @var int LONG_LIMIT_MAX_ATTEMPTS failures allowed per LONG_LIMIT_DECAY_HOURS.
     */
    const LONG_LIMIT_MAX_ATTEMPTS = 20;

    /**
     * @var int LONG_LIMIT_DECAY_HOURS window and lockout length of the long limit.
     */
    const LONG_LIMIT_DECAY_HOURS = 24;

    /**
     * rateLimitKey is the RateLimiter key counting attempts in the short window.
     */
    protected function rateLimitKey(int $userId): string
    {
        return "albrightlabs_mfa_failed_attempts_{$userId}";
    }

    /**
     * lockoutKey marks a user as locked out of the short limit.
     */
    protected function lockoutKey(int $userId): string
    {
        return "albrightlabs_mfa_lockout_{$userId}";
    }

    /**
     * longKey is the RateLimiter key counting failures in the 24 hour window.
     */
    protected function longKey(int $userId): string
    {
        return "albrightlabs_mfa_long_failures_{$userId}";
    }

    /**
     * longLockoutKey marks a user as locked out for 24 hours.
     */
    protected function longLockoutKey(int $userId): string
    {
        return "albrightlabs_mfa_long_lockout_{$userId}";
    }

    /**
     * isRateLimited checks whether the user is currently locked out.
     */
    protected function isRateLimited(int $userId): bool
    {
        return Cache::has($this->lockoutKey($userId)) || Cache::has($this->longLockoutKey($userId));
    }

    /**
     * getFailedAttempts returns the attempts counted in the short window.
     */
    protected function getFailedAttempts(int $userId): int
    {
        return RateLimiter::attempts($this->rateLimitKey($userId));
    }

    /**
     * beginAttempt counts this attempt BEFORE it is checked (RateLimiter::hit is
     * atomic), so parallel requests cannot squeeze in more than the limit. It
     * returns a lockout message when the attempt must not be checked at all.
     */
    protected function beginAttempt(int $userId): ?string
    {
        if (Cache::has($this->longLockoutKey($userId))) {
            return $this->longLockoutMessage();
        }

        $attempts = RateLimiter::hit($this->rateLimitKey($userId), static::RATE_LIMIT_DECAY_MINUTES * 60);

        if ($attempts > static::RATE_LIMIT_MAX_ATTEMPTS) {
            return $this->shortLockoutMessage();
        }

        return null;
    }

    /**
     * recordFailure logs a failed attempt, applies the 24 hour limit and returns
     * the message to show.
     */
    protected function recordFailure(int $userId, string $what, string $invalid = ''): string
    {
        $attempts = $this->getFailedAttempts($userId);

        EventLog::add("MFA failed {$what} for {$this->describeUser($userId)} from IP " . Request::ip(), 'warning');

        $long = RateLimiter::hit($this->longKey($userId), static::LONG_LIMIT_DECAY_HOURS * 3600);

        if ($long >= static::LONG_LIMIT_MAX_ATTEMPTS) {
            Cache::put($this->longLockoutKey($userId), true, static::LONG_LIMIT_DECAY_HOURS * 3600);
            EventLog::add("MFA locked for " . static::LONG_LIMIT_DECAY_HOURS . " hours after {$long} failures: {$this->describeUser($userId)} from IP " . Request::ip(), 'warning');

            return $this->longLockoutMessage();
        }

        if ($attempts >= static::RATE_LIMIT_MAX_ATTEMPTS) {
            Cache::put($this->lockoutKey($userId), true, static::RATE_LIMIT_DECAY_MINUTES * 60);
            EventLog::add('MFA locked for ' . static::RATE_LIMIT_DECAY_MINUTES . " minutes after {$attempts} failures: {$this->describeUser($userId)} from IP " . Request::ip(), 'warning');

            return $this->shortLockoutMessage();
        }

        $remaining = static::RATE_LIMIT_MAX_ATTEMPTS - $attempts;

        return "{$invalid} {$remaining} " . ($remaining === 1 ? 'attempt' : 'attempts') . ' remaining.';
    }

    protected function shortLockoutMessage(): string
    {
        $minutes = static::RATE_LIMIT_DECAY_MINUTES;

        return "Too many failed attempts. Please wait {$minutes} minutes before trying again.";
    }

    protected function longLockoutMessage(): string
    {
        return 'Too many failed attempts. MFA verification is locked for this account. Contact an administrator.';
    }

    /**
     * describeUser returns the user's email for the event log.
     */
    protected function describeUser(int $userId): string
    {
        $user = User::find($userId);

        return $user ? $user->email : "user #{$userId}";
    }

    /**
     * clearFailedAttempts resets the short limit after a successful verification.
     */
    protected function clearFailedAttempts(int $userId): void
    {
        RateLimiter::clear($this->rateLimitKey($userId));
        Cache::forget($this->lockoutKey($userId));
    }

    /**
     * clearLongLimit resets the 24 hour limit and lockout. Only a reset does this.
     */
    protected function clearLongLimit(int $userId): void
    {
        RateLimiter::clear($this->longKey($userId));
        Cache::forget($this->longLockoutKey($userId));
    }

    // -------------------------------------------------------------------------
    // TOTP replay protection helpers
    // -------------------------------------------------------------------------

    /**
     * usedCodeKey returns the cache key for tracking a consumed TOTP code.
     *
     * @param int    $userId
     * @param string $code
     * @return string
     */
    protected function usedCodeKey(int $userId, string $code): string
    {
        return "albrightlabs_mfa_used_code_{$userId}_{$code}";
    }

    /**
     * isCodeAlreadyUsed checks whether a TOTP code has already been consumed
     * by this user within the leeway window.
     *
     * @param int    $userId
     * @param string $code
     * @return bool
     */
    protected function isCodeAlreadyUsed(int $userId, string $code): bool
    {
        return Cache::has($this->usedCodeKey($userId, $code));
    }

    /**
     * markCodeAsUsed stores a consumed TOTP code in cache with a TTL that
     * covers the full leeway window to prevent replay attacks.
     *
     * @param int    $userId
     * @param string $code
     * @return void
     */
    protected function markCodeAsUsed(int $userId, string $code): void
    {
        $ttl = (2 * 30) + static::TOTP_LEEWAY;

        Cache::put($this->usedCodeKey($userId, $code), true, $ttl);
    }
}
