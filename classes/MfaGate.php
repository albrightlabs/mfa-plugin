<?php namespace Albrightlabs\Mfa\Classes;

use Backend;
use Request;
use Session;
use Response;
use BackendAuth;
use Carbon\Carbon;
use Backend\Models\User;
use Albrightlabs\Mfa\Models\MfaSetting;

/**
 * MfaGate is the single source of truth for "may this session see the backend".
 *
 * The decision is always made for the REAL user: while one user impersonates
 * another, the impersonator's MFA state counts, never the impersonated user's.
 */
class MfaGate
{
    /**
     * @var string SESSION_KEY holds the id of the user who passed MFA in this session.
     */
    const SESSION_KEY = 'mfa_verified_user_id';

    /**
     * realUser returns the signed-in user, ignoring impersonation.
     */
    public static function realUser(): ?User
    {
        if (!BackendAuth::getUser()) {
            return null;
        }

        return BackendAuth::isImpersonator()
            ? BackendAuth::getRealUser()
            : BackendAuth::getUser();
    }

    /**
     * markVerified records that the real user passed MFA in this session.
     */
    public static function markVerified(?User $user = null): void
    {
        $user = $user ?: static::realUser();

        if ($user) {
            Session::put(static::SESSION_KEY, (int) $user->id);
        }
    }

    /**
     * clearVerified forgets the verified flag.
     */
    public static function clearVerified(): void
    {
        Session::forget(static::SESSION_KEY);
    }

    /**
     * isVerified is true when the session was verified by the given (or real) user.
     */
    public static function isVerified(?User $user = null): bool
    {
        $user = $user ?: static::realUser();
        $id   = Session::get(static::SESSION_KEY);

        return $user && is_int($id) && $id === (int) $user->id;
    }

    /**
     * passes is true when nobody is signed in, when the real user has a verified
     * session, or when the real user has no MFA yet but is inside the grace period.
     * A user with no record at all gets their grace period started here.
     */
    public static function passes(): bool
    {
        $user = static::realUser();

        if (!$user) {
            return true;
        }

        $setting = MfaSetting::where('user_id', $user->id)->first();

        // No record yet: the user signed in before this plugin was installed (or
        // was restored from a "remember me" cookie, which doesn't fire
        // backend.user.login). Start their grace period now instead of forcing
        // setup on the spot.
        if (!$setting) {
            $setting = (new MfaService)->startGracePeriod($user);
        }

        if ($setting->is_enabled) {
            return static::isVerified($user);
        }

        return $setting->grace_period_expires_at
            && Carbon::parse($setting->grace_period_expires_at)->isFuture();
    }

    /**
     * redirect returns the response that sends the real user to verify (MFA is
     * on) or setup (it is not). AJAX requests get an AJAX redirect response so
     * the browser navigates away and the requested handler never runs.
     */
    public static function redirect()
    {
        $user    = static::realUser();
        $setting = $user ? MfaSetting::where('user_id', $user->id)->first() : null;

        $path = $setting && $setting->is_enabled
            ? 'albrightlabs/mfa/mfa/verify'
            : 'albrightlabs/mfa/mfa/setup';

        $redirect = Backend::redirect($path);

        if (!Request::ajax()) {
            return $redirect;
        }

        // October 4 (Larajax) has ajax(); October 3 reads this header instead.
        return function_exists('ajax')
            ? ajax()->redirect($redirect)
            : Response::make('', 200, ['X-OCTOBER-REDIRECT' => $redirect->getTargetUrl()]);
    }
}
