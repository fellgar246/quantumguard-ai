import unittest

from app.local_profile import LOCAL_DEFAULTS, validate_local_profile


class LocalProfileTests(unittest.TestCase):
    def test_default_profile_works_without_provider_credentials(self) -> None:
        validate_local_profile({})
        validate_local_profile(LOCAL_DEFAULTS)

    def test_external_features_and_other_profiles_fail_closed(self) -> None:
        for key, value in LOCAL_DEFAULTS.items():
            invalid = "true" if value == "false" else "disabled"
            with self.subTest(setting=key), self.assertRaisesRegex(ValueError, f"requires {key}="):
                validate_local_profile({key: invalid})

    def test_errors_do_not_echo_configured_values(self) -> None:
        with self.assertRaisesRegex(ValueError, r"^B01 local profile requires AWS_ENABLED=false\.$"):
            validate_local_profile({"AWS_ENABLED": "synthetic-sensitive-value"})
