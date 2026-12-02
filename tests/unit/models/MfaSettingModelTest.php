<?php namespace Albrightlabs\Mfa\Tests\Unit\Models;

use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Carbon\Carbon;
use DB;
use Schema;

/**
 * MfaSettingModelTest verifies the MfaSetting model's attributes,
 * relationships, and query scopes.
 */
class MfaSettingModelTest extends MfaPluginTestCase
{
    public function tearDown(): void
    {
        DB::table('albrightlabs_mfa_settings')->truncate();
        DB::statement('PRAGMA foreign_keys = ON');
        parent::tearDown();
    }

    /**
     * testTableName verifies the model references the correct database table.
     */
    public function testTableName()
    {
        $model = new MfaSetting();

        $this->assertEquals('albrightlabs_mfa_settings', $model->getTable());
    }

    /**
     * testFillableAttributes verifies all expected fields are mass-assignable.
     */
    public function testFillableAttributes()
    {
        $model = new MfaSetting();

        $fillable = $model->getFillable();

        $this->assertContains('user_id', $fillable);
        $this->assertContains('secret', $fillable);
        $this->assertContains('is_enabled', $fillable);
        $this->assertContains('enabled_at', $fillable);
        $this->assertContains('grace_period_expires_at', $fillable);
    }

    /**
     * testEncryptableContainsSecret verifies the secret field is listed
     * in the encryptable attributes so it is stored encrypted at rest.
     */
    public function testEncryptableContainsSecret()
    {
        $model = new MfaSetting();

        // Access the protected $encryptable property via reflection
        $reflection = new \ReflectionClass($model);
        $property = $reflection->getProperty('encryptable');
        $property->setAccessible(true);
        $encryptable = $property->getValue($model);

        $this->assertContains('secret', $encryptable);
    }

    /**
     * testEncryptableTraitIsUsed verifies the model uses the Encryptable trait.
     */
    public function testEncryptableTraitIsUsed()
    {
        $traits = class_uses_recursive(MfaSetting::class);

        $this->assertArrayHasKey(
            \October\Rain\Database\Traits\Encryptable::class,
            $traits
        );
    }

    /**
     * testValidationTraitIsUsed verifies the model uses the Validation trait.
     */
    public function testValidationTraitIsUsed()
    {
        $traits = class_uses_recursive(MfaSetting::class);

        $this->assertArrayHasKey(
            \October\Rain\Database\Traits\Validation::class,
            $traits
        );
    }

    /**
     * testBelongsToUserRelationship verifies the model defines a belongsTo
     * relationship to the Backend User model.
     */
    public function testBelongsToUserRelationship()
    {
        $model = new MfaSetting();

        $this->assertArrayHasKey('user', $model->belongsTo);
        $this->assertEquals(\Backend\Models\User::class, $model->belongsTo['user']);
    }

    /**
     * testScopeWithActiveGracePeriodFiltersCorrectly verifies that the
     * scopeWithActiveGracePeriod scope only returns records where
     * is_enabled is false AND grace_period_expires_at is in the future.
     */
    public function testScopeWithActiveGracePeriodFiltersCorrectly()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 1001,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->addDays(10),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 1002,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->subDays(1),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 1003,
            'secret'                  => null,
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now(),
            'grace_period_expires_at' => Carbon::now()->addDays(10),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $results = MfaSetting::withActiveGracePeriod()->get();

        $this->assertCount(1, $results);
        $this->assertEquals(1001, $results->first()->user_id);
    }

    /**
     * testScopeWithExpiredGracePeriodFiltersCorrectly verifies that the
     * scopeWithExpiredGracePeriod scope only returns records where
     * is_enabled is false AND grace_period_expires_at is in the past.
     */
    public function testScopeWithExpiredGracePeriodFiltersCorrectly()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 2001,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->subDays(5),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 2002,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->addDays(5),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 2003,
            'secret'                  => null,
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now(),
            'grace_period_expires_at' => Carbon::now()->subDays(5),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $results = MfaSetting::withExpiredGracePeriod()->get();

        $this->assertCount(1, $results);
        $this->assertEquals(2001, $results->first()->user_id);
    }

    /**
     * testScopeWithActiveGracePeriodReturnsEmptyWhenNoRecords verifies
     * the scope returns an empty collection when the table is empty.
     */
    public function testScopeWithActiveGracePeriodReturnsEmptyWhenNoRecords()
    {
        $results = MfaSetting::withActiveGracePeriod()->get();

        $this->assertCount(0, $results);
    }

    /**
     * testScopeWithExpiredGracePeriodReturnsEmptyWhenNoRecords verifies
     * the scope returns an empty collection when the table is empty.
     */
    public function testScopeWithExpiredGracePeriodReturnsEmptyWhenNoRecords()
    {
        $results = MfaSetting::withExpiredGracePeriod()->get();

        $this->assertCount(0, $results);
    }

    /**
     * testScopeWithActiveGracePeriodExcludesEnabledRecords verifies that a
     * record with is_enabled=true is never returned by the active grace period scope,
     * even if the grace_period_expires_at is in the future.
     */
    public function testScopeWithActiveGracePeriodExcludesEnabledRecords()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 3001,
            'secret'                  => null,
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now(),
            'grace_period_expires_at' => Carbon::now()->addDays(10),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $results = MfaSetting::withActiveGracePeriod()->get();

        $this->assertCount(0, $results);
    }

    /**
     * testScopeWithExpiredGracePeriodExcludesEnabledRecords verifies that a
     * record with is_enabled=true is never returned by the expired grace period scope,
     * even if grace_period_expires_at is in the past.
     */
    public function testScopeWithExpiredGracePeriodExcludesEnabledRecords()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 4001,
            'secret'                  => null,
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now(),
            'grace_period_expires_at' => Carbon::now()->subDays(5),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $results = MfaSetting::withExpiredGracePeriod()->get();

        $this->assertCount(0, $results);
    }

    /**
     * testScopeWithExpiredGracePeriodIncludesNullGracePeriod verifies that
     * records with NULL grace_period_expires_at are treated as expired
     * (user never had a grace window set).
     */
    public function testScopeWithExpiredGracePeriodIncludesNullGracePeriod()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => 5001,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => null,
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $results = MfaSetting::withExpiredGracePeriod()->get();

        $this->assertCount(1, $results);
        $this->assertEquals(5001, $results->first()->user_id);
    }
}
