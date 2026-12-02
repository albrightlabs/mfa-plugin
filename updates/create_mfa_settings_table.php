<?php namespace Albrightlabs\Mfa\Updates;

use DB;
use Schema;
use Carbon\Carbon;
use October\Rain\Database\Schema\Blueprint;
use October\Rain\Database\Updates\Migration;

/**
 * CreateMfaSettingsTable Migration
 *
 * @link https://docs.octobercms.com/3.x/extend/database/structure.html
 */
return new class extends Migration
{
    /**
     * up builds the migration
     */
    public function up()
    {
        Schema::create('albrightlabs_mfa_settings', function(Blueprint $table) {
            $table->id();
            $table->unsignedInteger('user_id')->unique();
            $table->text('secret')->nullable();
            $table->boolean('is_enabled')->default(false);
            $table->timestamp('enabled_at')->nullable();
            $table->timestamp('grace_period_expires_at')->nullable();
            $table->text('recovery_codes')->nullable();
            $table->timestamps();

            $table->foreign('user_id')->references('id')->on('backend_users')->onDelete('cascade');
        });

        // Install-time grace period: every existing user gets 7 days from now.
        // Users created later get their grace period counted from their created_at.
        $now = Carbon::now();

        DB::table('backend_users')
            ->whereNull('deleted_at')
            ->orderBy('id')
            ->pluck('id')
            ->chunk(200)
            ->each(function ($ids) use ($now) {
                DB::table('albrightlabs_mfa_settings')->insert($ids->map(fn ($id) => [
                    'user_id'                 => $id,
                    'is_enabled'              => false,
                    'grace_period_expires_at' => $now->copy()->addDays(7),
                    'created_at'              => $now,
                    'updated_at'              => $now,
                ])->all());
            });
    }

    /**
     * down reverses the migration
     */
    public function down()
    {
        Schema::dropIfExists('albrightlabs_mfa_settings');
    }
};
