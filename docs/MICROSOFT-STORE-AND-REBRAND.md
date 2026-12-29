# Rebrand, Azure Trusted Signing, WinGet & Microsoft Store Guide

This pipeline is **100% brand-parameterized** so you can rebrand once in a single file before publishing to WinGet and the Microsoft Store.

## 1. Rebranding (Edit ONE File)
Update [packaging/brand.json](../packaging/brand.json) with your finalized brand details:
- `app_name`, `short_name`, `publisher`, `publisher_id`, `package_identifier` (e.g. `NewBrand.Desktop`)
- `moniker`, `install_dir_name`, `installer_base_prefix`, `app_guid`
- `repo_owner`, `repo_name`, `website_url`, `support_url`, `privacy_url`
- `azure_trusted_signing.endpoint`, `account_name`, `certificate_profile_name`

Both [packaging/inno/obuntu-windows.iss](../packaging/inno/obuntu-windows.iss) and [packaging/store/build-store-release.ps1](../packaging/store/build-store-release.ps1) read directly from `packaging/brand.json`.

## 2. Free Microsoft Partner Center + Azure Trusted Signing Setup
1. **Partner Center ($0):** Sign up at `https://storedeveloper.microsoft.com` (Company via D-U-N-S, or Individual via ID + selfie).
2. **Azure Trusted Signing (~$9.99/mo, no USB token):**
   - Create a Trusted Signing Account + Identity Validation + Public Trust Certificate Profile in Azure Portal.
   - Configure GitHub OIDC Federated Credentials for your repo and add 3 GitHub Actions secrets:
     - `AZURE_CLIENT_ID`
     - `AZURE_TENANT_ID`
     - `AZURE_SUBSCRIPTION_ID`
   - Optionally override `AZURE_TRUSTED_SIGNING_ENDPOINT`, `AZURE_TRUSTED_SIGNING_ACCOUNT`, `AZURE_TRUSTED_SIGNING_PROFILE` as secrets/vars.

## 3. One-Click Signed Release Build
Run GitHub Actions workflow **Release Signed Microsoft Store & WinGet Installer** (`.github/workflows/release-store.yml`) with:
- `version`: e.g. `1.0.0`
- `require_signing`: `true`
- `publish_release`: `true`

It automatically:
1. Builds native Rust `obuntu-win*.exe` + `ObuntuCredentialProvider.dll` + bundles `quickshell` + `flea` + `vc_redist.x64.exe`.
2. Authenticode-signs EVERY `.exe` and `.dll` via `azure/trusted-signing-action`.
3. Compiles the Store-compliant Inno Setup 6 installer (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-`, never silently takes over `explorer.exe` or boot settings; uninstall cleanly restores Explorer, stock greeter & services).
4. Signs the final installer and validates WinGet 1.9.0 manifests + `dist/store/partner-center-submission.json`.

## 4. Publish to WinGet & Microsoft Store
- **WinGet (`microsoft/winget-pkgs`, ~24–48h merge):** Submit the generated `dist/winget/<PackageIdentifier>/<Version>/*.yaml` manifests.
- **Microsoft Store Win32 Submission:** In Partner Center -> **Apps & Games -> New product -> MSI or EXE**, paste the HTTPS `installer_url`, `installer_sha256`, silent install switch `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-`, and `privacy_url` from `dist/store/partner-center-submission.json`.
