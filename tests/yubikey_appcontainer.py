"""Exercise the native API probe and wrapped signer inside temporary AppContainers."""
from hello_appcontainer import run, test_binary

if __name__ == "__main__":
    for name in (
        "windows_api_available_without_prompt",
        "verified_presence_credential_and_freshness",
        "one_use_signer",
        "reuse::one_prompt_independent_signers_fixed_expiry",
    ):
        test = "vault::tests::" + name
        run(test_binary(test), test)
        print("PASS isolated", test)
