<?php namespace Albrightlabs\Mfa\Tests\Unit\Plugin;

use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Schema;
use DB;

/**
 * MigrationTest verifies that the MFA plugin migration creates the expected
 * database schema after the plugin is migrated.
 */
class MigrationTest extends MfaPluginTestCase
{
    public function tearDown(): void
    {
        DB::table('albrightlabs_mfa_settings')->truncate();
        DB::statement('PRAGMA foreign_keys = ON');
        parent::tearDown();
    }

    /**
     * testMfaSettingsTableExists verifies that the migration creates the
     * albrightlabs_mfa_settings table.
     */
    public function testMfaSettingsTableExists()
    {
        $this->assertTrue(Schema::hasTable('albrightlabs_mfa_settings'));
    }

    /**
     * testMfaSettingsTableHasIdColumn verifies the table has an auto-incrementing
     * primary key column.
     */
    public function testMfaSettingsTableHasIdColumn()
    {
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'id'));
    }

    /**
     * testMfaSettingsTableHasUserIdColumn verifies the user_id foreign key
     * column is present.
     */
    public function testMfaSettingsTableHasUserIdColumn()
    {
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'user_id'));
    }

    /**
     * testMfaSettingsTableHasSecretColumn verifies the secret column exists
     * to store the encrypted TOTP secret.
     */
    public function testMfaSettingsTableHasSecretColumn()
    {
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'secret'));
    }

    /**
     * testMfaSettingsTableHasIsEnabledColumn verifies the is_enabled boolean
     * flag column is present.
     */
    public function testMfaSettingsTableHasIsEnabledColumn()
    {
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'is_enabled'));
    }

    /**
     * testMfaSettingsTableHasEnabledAtColumn verifies the enabled_at timestamp
     * column is present.
     */
    public function testMfaSettingsTableHasEnabledAtColumn()
    {
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'enabled_at'));
    }

    /**
     * testMfaSettingsTableHasGracePeriodExpiresAtColumn verifies the
     * grace_period_expires_at timestamp column is present.
     */
    public function testMfaSettingsTableHasGracePeriodExpiresAtColumn()
    {
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'grace_period_expires_at'));
    }

    /**
     * testMfaSettingsTableHasTimestamps verifies the standard created_at
     * and updated_at timestamp columns are present.
     */
    public function testMfaSettingsTableHasTimestamps()
    {
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'created_at'));
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'updated_at'));
    }

    /**
     * testMfaSettingsTableUserIdIsUnique verifies that the user_id column
     * has a unique constraint enforcing one MFA setting record per user.
     */
    public function testMfaSettingsTableUserIdIsUnique()
    {
        // Disable FK enforcement so we can insert without a backend_users row
        DB::statement('PRAGMA foreign_keys = OFF');

        // Insert a row
        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'    => 9001,
            'secret'     => null,
            'is_enabled' => false,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        // Attempt to insert a duplicate user_id - expect a unique constraint violation
        $exceptionThrown = false;
        try {
            DB::table('albrightlabs_mfa_settings')->insert([
                'user_id'    => 9001,
                'secret'     => null,
                'is_enabled' => false,
                'created_at' => now(),
                'updated_at' => now(),
            ]);
        } catch (\Exception $e) {
            $exceptionThrown = true;
        }

        $this->assertTrue($exceptionThrown, 'Expected a unique constraint violation for duplicate user_id.');
    }

    /**
     * testVersionYamlExists verifies the version.yaml file is present
     * for plugin update tracking.
     */
    public function testVersionYamlExists()
    {
        $versionFile = plugins_path('albrightlabs/mfa/updates/version.yaml');

        $this->assertFileExists($versionFile);
    }

    /**
     * testVersionYamlReferencesMigration verifies the version.yaml entry
     * references the create_mfa_settings_table.php migration file.
     */
    public function testVersionYamlReferencesMigration()
    {
        $versionFile = plugins_path('albrightlabs/mfa/updates/version.yaml');
        $content = file_get_contents($versionFile);

        $this->assertStringContainsString('create_mfa_settings_table.php', $content);
    }

    /**
     * testMfaSettingsTableHasRecoveryCodesColumn verifies the recovery_codes column.
     */
    public function testMfaSettingsTableHasRecoveryCodesColumn()
    {
        $this->assertTrue(Schema::hasColumn('albrightlabs_mfa_settings', 'recovery_codes'));
    }

    /**
     * testVersionYamlStartsAtOneZeroZeroWithOneMigration verifies the plugin
     * ships a single 1.0.0 version with only the settings table migration.
     */
    public function testVersionYamlStartsAtOneZeroZeroWithOneMigration()
    {
        $versions = \Yaml::parseFile(plugins_path('albrightlabs/mfa/updates/version.yaml'));

        // Starts at 1.0.0; later versions add notes, not migrations.
        $this->assertSame('v1.0.0', array_key_first($versions));
        $this->assertContains('create_mfa_settings_table.php', $versions['v1.0.0']);
        $this->assertCount(1, glob(plugins_path('albrightlabs/mfa/updates/*.php')));
    }

    /**
     * testDownDropsTheTable verifies the migration has a real down().
     */
    public function testDownDropsTheTable()
    {
        $migration = require plugins_path('albrightlabs/mfa/updates/create_mfa_settings_table.php');

        $migration->down();
        $this->assertFalse(Schema::hasTable('albrightlabs_mfa_settings'));

        $migration->up();
        $this->assertTrue(Schema::hasTable('albrightlabs_mfa_settings'));
    }
}
