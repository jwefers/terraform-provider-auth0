package guardian

import (
	"context"
	"errors"

	"github.com/auth0/go-auth0/management"
	managementv3 "github.com/auth0/go-auth0/v3/management"
	managementv3client "github.com/auth0/go-auth0/v3/management/client"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/auth0/terraform-provider-auth0/pkg/value"
)

// factorBlock returns the element of the single-item factor block stored under
// key in the resource's raw config. ok is false when the configuration does not
// declare the block: the raw config then holds a null list, which must neither
// be iterated nor read through ResourceData, whose zero values would read as
// `enabled = false`.
func factorBlock(data *schema.ResourceData, key string) (cty.Value, bool) {
	config := data.GetRawConfig()
	if config.IsNull() || !config.IsKnown() || !config.Type().IsObjectType() || !config.Type().HasAttribute(key) {
		return cty.NilVal, false
	}

	block := config.GetAttr(key)
	if block.IsNull() || !block.IsKnown() || block.LengthInt() == 0 {
		return cty.NilVal, false
	}

	element := block.Index(cty.NumberIntVal(0))
	if element.IsNull() || !element.IsKnown() {
		return cty.NilVal, false
	}

	return element, true
}

// factorEnablement returns the enablement the factor block states, or nil when
// it leaves `enabled` unset. Enablement is only ever written when it is stated,
// so that configuring the settings of a factor says nothing about it.
func factorEnablement(block cty.Value) *bool {
	return value.Bool(block.GetAttr("enabled"))
}

func updatePolicy(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("policy") {
		return nil
	}

	policy := data.GetRawConfig().GetAttr("policy")
	if policy.IsNull() {
		return nil
	}

	multiFactorPolicies := management.MultiFactorPolicies{}
	if policy.AsString() != "never" {
		multiFactorPolicies = append(multiFactorPolicies, policy.AsString())
	}

	// If the policy is "never" then the slice needs to be empty.
	return api.Guardian.MultiFactor.UpdatePolicy(ctx, &multiFactorPolicies)
}

func updateEmailFactor(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("email") {
		return nil
	}

	enabled := data.GetRawConfig().GetAttr("email")
	if enabled.IsNull() {
		return nil
	}

	return api.Guardian.MultiFactor.Email.Enable(ctx, enabled.True())
}

func updateOTPFactor(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("otp") {
		return nil
	}

	enabled := data.GetRawConfig().GetAttr("otp")
	if enabled.IsNull() {
		return nil
	}

	return api.Guardian.MultiFactor.OTP.Enable(ctx, enabled.True())
}

func updateRecoveryCodeFactor(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("recovery_code") {
		return nil
	}

	enabled := data.GetRawConfig().GetAttr("recovery_code")
	if enabled.IsNull() {
		return nil
	}

	return api.Guardian.MultiFactor.RecoveryCode.Enable(ctx, enabled.True())
}

func updatePhoneFactor(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("phone") {
		return nil
	}

	phone, declared := factorBlock(data, "phone")
	if !declared {
		return nil
	}

	// An explicitly enabled factor is enabled before it is configured, otherwise
	// the provider rejects the settings of a disabled one. An unset `enabled`
	// leaves the enablement the API holds.
	if enabled := factorEnablement(phone); enabled != nil {
		if err := api.Guardian.MultiFactor.Phone.Enable(ctx, *enabled); err != nil {
			return err
		}
		if !*enabled {
			return nil
		}
	}

	return configurePhone(ctx, phone, api)
}

func configurePhone(ctx context.Context, phone cty.Value, api *management.Management) error {
	var err error

	pceEnabled, err := isPhoneConsolidatedExperienceEnabled(ctx, api)
	if err != nil {
		return err
	}

	// Provider and options are only valid when the phone consolidated experience is disabled.
	if pceEnabled {
		if !phone.GetAttr("provider").IsNull() || phone.GetAttr("options").LengthInt() != 0 {
			return errors.New("provider or options cannot be specified when phone consolidated experience is enabled for tenant")
		}
	} else if provider := phone.GetAttr("provider"); !provider.IsNull() {
		mfaProvider := &management.MultiFactorProvider{
			Provider: value.String(provider),
		}
		if err = api.Guardian.MultiFactor.Phone.UpdateProvider(ctx, mfaProvider); err != nil {
			return err
		}

		options := phone.GetAttr("options")
		switch mfaProvider.GetProvider() {
		case "twilio":
			if err = updateTwilioOptions(ctx, options, api); err != nil {
				return err
			}
		case "auth0", "phone-message-hook":
			if err = updateAuth0Options(ctx, options, api); err != nil {
				return err
			}
		}
	}

	messageTypes := &management.PhoneMessageTypes{
		MessageTypes: value.Strings(phone.GetAttr("message_types")),
	}

	return api.Guardian.MultiFactor.Phone.UpdateMessageTypes(ctx, messageTypes)
}

func updateAuth0Options(ctx context.Context, options cty.Value, api *management.Management) error {
	var err error

	options.ForEachElement(func(_ cty.Value, config cty.Value) (stop bool) {
		err = api.Guardian.MultiFactor.SMS.UpdateTemplate(
			ctx,
			&management.MultiFactorSMSTemplate{
				EnrollmentMessage:   value.String(config.GetAttr("enrollment_message")),
				VerificationMessage: value.String(config.GetAttr("verification_message")),
			},
		)

		return stop
	})

	return err
}

func updateTwilioOptions(ctx context.Context, options cty.Value, api *management.Management) error {
	var err error

	options.ForEachElement(func(_ cty.Value, config cty.Value) (stop bool) {
		if err = api.Guardian.MultiFactor.SMS.UpdateTwilio(
			ctx,
			&management.MultiFactorProviderTwilio{
				From:                value.String(config.GetAttr("from")),
				MessagingServiceSid: value.String(config.GetAttr("messaging_service_sid")),
				AuthToken:           value.String(config.GetAttr("auth_token")),
				SID:                 value.String(config.GetAttr("sid")),
			},
		); err != nil {
			return true
		}

		if err = api.Guardian.MultiFactor.SMS.UpdateTemplate(
			ctx,
			&management.MultiFactorSMSTemplate{
				EnrollmentMessage:   value.String(config.GetAttr("enrollment_message")),
				VerificationMessage: value.String(config.GetAttr("verification_message")),
			},
		); err != nil {
			return true
		}

		return stop
	})

	return err
}

func updateWebAuthnRoaming(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("webauthn_roaming") {
		return nil
	}

	block, declared := factorBlock(data, "webauthn_roaming")
	if !declared {
		return nil
	}

	if enabled := factorEnablement(block); enabled != nil {
		if err := api.Guardian.MultiFactor.WebAuthnRoaming.Enable(ctx, *enabled); err != nil {
			return err
		}
		if !*enabled {
			return nil
		}
	}

	webAuthnSettings := &management.MultiFactorWebAuthnSettings{
		UserVerification:       value.String(block.GetAttr("user_verification")),
		OverrideRelyingParty:   value.Bool(block.GetAttr("override_relying_party")),
		RelyingPartyIdentifier: value.String(block.GetAttr("relying_party_identifier")),
	}
	if webAuthnSettings.String() == "{}" {
		return nil
	}

	return api.Guardian.MultiFactor.WebAuthnRoaming.Update(ctx, webAuthnSettings)
}

func updateWebAuthnPlatform(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("webauthn_platform") {
		return nil
	}

	block, declared := factorBlock(data, "webauthn_platform")
	if !declared {
		return nil
	}

	if enabled := factorEnablement(block); enabled != nil {
		if err := api.Guardian.MultiFactor.WebAuthnPlatform.Enable(ctx, *enabled); err != nil {
			return err
		}
		if !*enabled {
			return nil
		}
	}

	webAuthnSettings := &management.MultiFactorWebAuthnSettings{
		OverrideRelyingParty:   value.Bool(block.GetAttr("override_relying_party")),
		RelyingPartyIdentifier: value.String(block.GetAttr("relying_party_identifier")),
	}
	if webAuthnSettings.String() == "{}" {
		return nil
	}

	return api.Guardian.MultiFactor.WebAuthnPlatform.Update(ctx, webAuthnSettings)
}

func updateDUO(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("duo") {
		return nil
	}

	block, declared := factorBlock(data, "duo")
	if !declared {
		return nil
	}

	if enabled := factorEnablement(block); enabled != nil {
		if err := api.Guardian.MultiFactor.DUO.Enable(ctx, *enabled); err != nil {
			return err
		}
		if !*enabled {
			return nil
		}
	}

	duoSettings := &management.MultiFactorDUOSettings{
		SecretKey:      value.String(block.GetAttr("secret_key")),
		Hostname:       value.String(block.GetAttr("hostname")),
		IntegrationKey: value.String(block.GetAttr("integration_key")),
	}
	if duoSettings.String() == "{}" {
		return nil
	}

	return api.Guardian.MultiFactor.DUO.Update(ctx, duoSettings)
}

func updatePush(ctx context.Context, data *schema.ResourceData, api *management.Management) error {
	if !data.HasChange("push") {
		return nil
	}

	block, declared := factorBlock(data, "push")
	if !declared {
		return nil
	}

	if enabled := factorEnablement(block); enabled != nil {
		if err := api.Guardian.MultiFactor.Push.Enable(ctx, *enabled); err != nil {
			return err
		}
		if !*enabled {
			return nil
		}
	}

	if provider := block.GetAttr("provider"); !provider.IsNull() {
		mfaProvider := &management.MultiFactorProvider{
			Provider: value.String(provider),
		}
		if err := api.Guardian.MultiFactor.Push.UpdateProvider(ctx, mfaProvider); err != nil {
			return err
		}
	}

	if data.HasChange("push.0.custom_app") {
		if err := updateCustomApp(ctx, block.GetAttr("custom_app"), api); err != nil {
			return err
		}
	}

	if data.HasChange("push.0.direct_apns") {
		if err := updateDirectAPNS(ctx, block.GetAttr("direct_apns"), api); err != nil {
			return err
		}
	}

	if data.HasChange("push.0.direct_fcm") {
		if err := updateDirectFCM(ctx, block.GetAttr("direct_fcm"), api); err != nil {
			return err
		}
	}

	if data.HasChange("push.0.amazon_sns") {
		if err := updateAmazonSNS(ctx, block.GetAttr("amazon_sns"), api); err != nil {
			return err
		}
	}

	return nil
}

func updateAmazonSNS(ctx context.Context, options cty.Value, api *management.Management) error {
	var err error

	options.ForEachElement(func(_ cty.Value, config cty.Value) (stop bool) {
		err = api.Guardian.MultiFactor.Push.UpdateAmazonSNS(
			ctx,
			&management.MultiFactorProviderAmazonSNS{
				AccessKeyID:                value.String(config.GetAttr("aws_access_key_id")),
				SecretAccessKeyID:          value.String(config.GetAttr("aws_secret_access_key")),
				Region:                     value.String(config.GetAttr("aws_region")),
				APNSPlatformApplicationARN: value.String(config.GetAttr("sns_apns_platform_application_arn")),
				GCMPlatformApplicationARN:  value.String(config.GetAttr("sns_gcm_platform_application_arn")),
			},
		)

		return stop
	})

	return err
}

func updateCustomApp(ctx context.Context, options cty.Value, api *management.Management) error {
	var err error

	options.ForEachElement(func(_ cty.Value, config cty.Value) (stop bool) {
		err = api.Guardian.MultiFactor.Push.UpdateCustomApp(
			ctx,
			&management.MultiFactorPushCustomApp{
				AppName:       value.String(config.GetAttr("app_name")),
				AppleAppLink:  value.String(config.GetAttr("apple_app_link")),
				GoogleAppLink: value.String(config.GetAttr("google_app_link")),
			},
		)

		return stop
	})

	return err
}

func updateDirectAPNS(ctx context.Context, options cty.Value, api *management.Management) error {
	var err error

	options.ForEachElement(func(_ cty.Value, config cty.Value) (stop bool) {
		err = api.Guardian.MultiFactor.Push.UpdateDirectAPNS(
			ctx,
			&management.MultiFactorPushDirectAPNS{
				Sandbox:  value.Bool(config.GetAttr("sandbox")),
				BundleID: value.String(config.GetAttr("bundle_id")),
				P12:      value.String(config.GetAttr("p12")),
			},
		)

		return stop
	})

	return err
}

func updateDirectFCM(ctx context.Context, options cty.Value, api *management.Management) error {
	var err error

	options.ForEachElement(func(_ cty.Value, config cty.Value) (stop bool) {
		err = api.Guardian.MultiFactor.Push.UpdateDirectFCM(
			ctx,
			&management.MultiFactorPushDirectFCM{
				ServerKey: value.String(config.GetAttr("server_key")),
			},
		)

		return stop
	})

	return err
}

func updateSettings(ctx context.Context, data *schema.ResourceData, api *managementv3client.Management) error {
	settings := expandGuardianSettings(data)
	if settings == nil {
		return nil
	}

	_, err := api.Guardian.Set(ctx, settings)
	return err
}

func expandGuardianSettings(data *schema.ResourceData) *managementv3.SetGuardianSettingsRequestContent {
	if !data.HasChange("settings") {
		return nil
	}

	var request *managementv3.SetGuardianSettingsRequestContent

	data.GetRawConfig().GetAttr("settings").ForEachElement(func(_ cty.Value, config cty.Value) (stop bool) {
		request = &managementv3.SetGuardianSettingsRequestContent{}

		if v := value.Bool(config.GetAttr("display_remember_me_checkbox")); v != nil {
			request.DisplayRememberMeCheckbox = *v
		}

		if v := value.Bool(config.GetAttr("remember_me_default_value")); v != nil {
			request.RememberMeDefaultValue = *v
		}

		if v := value.Int(config.GetAttr("mfa_session_inactivity_timeout")); v != nil {
			request.MfaSessionInactivityTimeout = *v
		}

		if v := value.Int(config.GetAttr("mfa_session_overall_timeout")); v != nil {
			request.MfaSessionOverallTimeout = *v
		}

		return stop
	})

	return request
}

func updatePhoneSettings(ctx context.Context, data *schema.ResourceData, api *managementv3client.Management) error {
	settings := expandPhoneFactorSettings(data)
	if settings == nil {
		return nil
	}

	_, err := api.Guardian.Factors.Phone.Set(ctx, settings)
	return err
}

func expandPhoneFactorSettings(data *schema.ResourceData) *managementv3.SetPhoneFactorSettingsRequestContent {
	otp := expandOTPSettings(data, "phone_settings")
	if otp == nil {
		return nil
	}

	return &managementv3.SetPhoneFactorSettingsRequestContent{
		OtpLength:         otp.otpLength,
		OtpExpirationTime: otp.otpExpirationTime,
	}
}

func updateEmailSettings(ctx context.Context, data *schema.ResourceData, api *managementv3client.Management) error {
	settings := expandEmailFactorSettings(data)
	if settings == nil {
		return nil
	}

	_, err := api.Guardian.Factors.Email.Set(ctx, settings)
	return err
}

func expandEmailFactorSettings(data *schema.ResourceData) *managementv3.SetEmailFactorSettingsRequestContent {
	otp := expandOTPSettings(data, "email_settings")
	if otp == nil {
		return nil
	}

	return &managementv3.SetEmailFactorSettingsRequestContent{
		OtpLength:         otp.otpLength,
		OtpExpirationTime: otp.otpExpirationTime,
	}
}

type otpSettings struct {
	otpLength         int
	otpExpirationTime int
}

func expandOTPSettings(data *schema.ResourceData, key string) *otpSettings {
	if !data.HasChange(key) {
		return nil
	}

	var settings *otpSettings

	data.GetRawConfig().GetAttr(key).ForEachElement(func(_ cty.Value, config cty.Value) (stop bool) {
		settings = &otpSettings{}

		if v := value.Int(config.GetAttr("otp_length")); v != nil {
			settings.otpLength = *v
		}

		if v := value.Int(config.GetAttr("otp_expiration_time")); v != nil {
			settings.otpExpirationTime = *v
		}

		return stop
	})

	return settings
}
