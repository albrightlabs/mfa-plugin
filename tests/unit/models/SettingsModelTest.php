<?php namespace Albrightlabs\Mfa\Tests\Unit\Models;

use Albrightlabs\Mfa\Models\Settings;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;

/**
 * SettingsModelTest verifies the Settings model configuration and behavior.
 */
class SettingsModelTest extends MfaPluginTestCase
{
    /**
     * testSettingsModelImplementsSettingsModelBehavior verifies the Settings
     * model declares the SettingsModel behavior via $implement.
     */
    public function testSettingsModelImplementsSettingsModelBehavior()
    {
        $model = new Settings();

        $this->assertContains('System.Behaviors.SettingsModel', $model->implement);
    }

    /**
     * testSettingsCodeIsSet verifies the unique settings code is defined,
     * which is used to store and retrieve settings in October CMS.
     */
    public function testSettingsCodeIsSet()
    {
        $model = new Settings();

        $this->assertNotEmpty($model->settingsCode);
        $this->assertEquals('albrightlabs_mfa_plugin_settings', $model->settingsCode);
    }

    /**
     * testSettingsFieldsFileIsSet verifies the settingsFields property points
     * to the YAML file used to render the backend settings form.
     */
    public function testSettingsFieldsFileIsSet()
    {
        $model = new Settings();

        $this->assertNotEmpty($model->settingsFields);
        $this->assertEquals('fields.yaml', $model->settingsFields);
    }

    /**
     * testSettingsFieldsYamlFileExists verifies that the referenced fields.yaml
     * file is present on disk relative to the model directory.
     */
    public function testSettingsFieldsYamlFileExists()
    {
        $modelDir = dirname((new \ReflectionClass(Settings::class))->getFileName());
        $fieldsPath = $modelDir . '/settings/fields.yaml';

        $this->assertFileExists($fieldsPath);
    }

    /**
     * testSettingsFieldsYamlContainsGracePeriodDays verifies the settings form
     * includes the grace_period_days field.
     */
    public function testSettingsFieldsYamlContainsGracePeriodDays()
    {
        $modelDir = dirname((new \ReflectionClass(Settings::class))->getFileName());
        $fieldsPath = $modelDir . '/settings/fields.yaml';

        $content = file_get_contents($fieldsPath);
        $this->assertStringContainsString('grace_period_days', $content);
    }

    /**
     * testSettingsFieldsYamlContainsIssuerName verifies the settings form
     * includes the issuer_name field.
     */
    public function testSettingsFieldsYamlContainsIssuerName()
    {
        $modelDir = dirname((new \ReflectionClass(Settings::class))->getFileName());
        $fieldsPath = $modelDir . '/settings/fields.yaml';

        $content = file_get_contents($fieldsPath);
        $this->assertStringContainsString('issuer_name', $content);
    }

    /**
     * testSettingsCanGetAndSetValues verifies the Settings model can store
     * and retrieve values using the SettingsModel behavior's get/set API.
     */
    public function testSettingsCanGetAndSetValues()
    {
        Settings::set('grace_period_days', 14);
        $value = Settings::get('grace_period_days');

        $this->assertEquals(14, $value);

        // Clean up so other tests are not affected
        Settings::resetDefault();
    }

    /**
     * testSettingsDefaultGracePeriodDays verifies that the grace_period_days
     * field returns the specified default when no value has been saved.
     */
    public function testSettingsDefaultGracePeriodDays()
    {
        // Ensure no previously saved value interferes
        Settings::resetDefault();

        // When no value is stored, get() should return the provided default
        $value = Settings::get('grace_period_days', 7);

        $this->assertEquals(7, $value);
    }
}
