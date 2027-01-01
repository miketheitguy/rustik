//! MSIX process creation inputs. Declaring them does not change the current token.
use windows::Win32::System::{
    Threading::{
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    },
    WindowsProgramming::PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
};

/// Attribute and DWORD value for opting out of ALL APPLICATION PACKAGES.
pub(super) const ALL_PACKAGES_POLICY: (usize, u32) = (
    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY as usize,
    PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
);

/// The payload is a SECURITY_CAPABILITIES with the package SID and capability SIDs.
pub(super) const SECURITY_CAPABILITIES_ATTRIBUTE: usize =
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize;

/// Keep the existing MSIX grants separate from additional LPAC candidates.
pub(super) const PACKAGE_CAPABILITIES: [&str; 3] = [
    "internetClientServer",
    "privateNetworkClientServer",
    "sharedUserCertificates",
];

/// Registry and COM dependencies to evaluate. These names confer no access.
pub(super) const LPAC_CANDIDATES: [&str; 2] = ["registryRead", "lpacCom"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_creation_attributes_match_the_windows_sdk() {
        assert_eq!(ALL_PACKAGES_POLICY, (0x0002_000f, 1));
        assert_eq!(SECURITY_CAPABILITIES_ATTRIBUTE, 0x0002_0009);
    }

    #[test]
    fn package_grants_exclude_lpac_candidates() -> anyhow::Result<()> {
        let manifest =
            roxmltree::Document::parse(include_str!("../../packaging/windows/AppxManifest.xml"))?;
        let mut declared = Vec::new();
        for group in manifest
            .root_element()
            .children()
            .filter(|n| n.has_tag_name("Capabilities"))
        {
            for entry in group.children().filter(|n| n.is_element()) {
                declared.push(
                    entry
                        .attribute("Name")
                        .ok_or_else(|| anyhow::anyhow!("Missing capability name"))?,
                );
            }
        }
        declared.sort_unstable();
        assert_eq!(declared, PACKAGE_CAPABILITIES);
        assert_eq!(LPAC_CANDIDATES, ["registryRead", "lpacCom"]);
        assert!(LPAC_CANDIDATES.iter().all(|name| !declared.contains(name)));
        Ok(())
    }
}
