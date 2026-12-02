<?php namespace Albrightlabs\Mfa\Tests;

use DB;
use PluginTestCase;

/**
 * MfaPluginTestCase is the base test case for the Albrightlabs MFA plugin.
 *
 * Tests only ever run against sqlite in memory. setUp refuses to continue on
 * anything else, so a stray DB_CONNECTION can never point them at real data.
 */
abstract class MfaPluginTestCase extends PluginTestCase
{
    /**
     * setUp test case.
     */
    public function setUp(): void
    {
        parent::setUp();

        // The settings model keeps instances in a static cache that outlives the database.
        \Albrightlabs\Mfa\Models\Settings::clearInternalCache();

        $connection = DB::connection();

        if ($connection->getDriverName() !== 'sqlite' || $connection->getDatabaseName() !== ':memory:') {
            $this->fail('MFA tests must run on sqlite :memory:, got ' . $connection->getDriverName() . ' / ' . $connection->getDatabaseName());
        }

        // The encrypted secret needs an app key; a checkout without a .env has none.
        if (!config('app.key')) {
            config(['app.key' => 'base64:' . base64_encode(str_repeat('k', 32))]);
            app()->forgetInstance('encrypter');
        }
    }

    /**
     * makeRealUser persists a backend user so impersonation lookups work.
     */
    protected function makeRealUser(string $email): \Backend\Models\User
    {
        return \BackendAuth::register([
            'first_name'            => 'Test',
            'last_name'             => 'User',
            'login'                 => strstr($email, '@', true) . mt_rand(1000, 9999),
            'email'                 => $email,
            'password'              => 'Secret-pass-12345',
            'password_confirmation' => 'Secret-pass-12345',
        ], true, false);
    }
}
