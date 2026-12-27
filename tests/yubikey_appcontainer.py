"""Exercise the native API probe and wrapped signer inside temporary AppContainers."""
from hello_appcontainer import run, test_binary

if __name__ == "__main__":
    for name in (
        "tests::windows_api_available_without_prompt",
        "windows::tests::registration_requests_both_extensions",
        "windows::tests::registration_reports_flags_and_requires_usb",
        "windows::tests::assertion_requires_usb_and_exact_prf_output",
        "windows::tests::registration_prf_requires_versioned_output",
        "tests::verified_presence_credential_and_freshness",
        "tests::spki_inputs_and_shared_credential",
        "tests::registration_prf_and_first_independent_unlock",
        "tests::one_use_signer",
        "tests::reuse::one_prompt_independent_signers_fixed_expiry",
    ):
        test = "vault::" + name
        run(test_binary(test), test)
        print("PASS isolated", test)
