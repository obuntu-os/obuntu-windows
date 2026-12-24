use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const EMBEDDED_BLOAT_APPX: &str = include_str!("../../../../windows/manifests/bloat-appx.json");
const EMBEDDED_SERVICES: &str = include_str!("../../../../windows/manifests/services.json");
const EMBEDDED_PRIVACY: &str = include_str!("../../../../windows/manifests/privacy-policies.json");
const EMBEDDED_CEPLUS: &str = include_str!("../../../../windows/manifests/ceplus-hardening.json");
const EMBEDDED_PACKAGES: &str = include_str!("../../../../windows/manifests/packages.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Minimal,
    Workstation,
    Enterprise,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "minimal" => Some(Self::Minimal),
            "workstation" => Some(Self::Workstation),
            "enterprise" => Some(Self::Enterprise),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Workstation => "workstation",
            Self::Enterprise => "enterprise",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppxCategory {
    pub description: String,
    pub default_remove: bool,
    #[serde(default)]
    pub enterprise_force_remove: bool,
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloatAppxManifest {
    pub schema_version: u32,
    pub protected_never_remove: Vec<String>,
    pub categories: BTreeMap<String, AppxCategory>,
}

impl BloatAppxManifest {
    pub fn embedded() -> Result<Self, String> {
        serde_json::from_str(EMBEDDED_BLOAT_APPX)
            .map_err(|e| format!("invalid bloat-appx.json: {e}"))
    }

    /// Strict runtime guard: returns true if `package_name` matches ANY protected system/security package.
    pub fn is_protected(&self, package_name: &str) -> bool {
        let low = package_name.to_ascii_lowercase();
        self.protected_never_remove
            .iter()
            .any(|guard| low.contains(&guard.to_ascii_lowercase()))
    }

    /// Returns safe removable AppX package names for `profile`, always filtering out protected entries.
    pub fn removable_for_profile(&self, profile: Profile, keep_xbox: bool) -> Vec<String> {
        let mut out = Vec::new();
        for (cat_name, cat) in &self.categories {
            if cat_name == "xbox_gaming" && keep_xbox && profile != Profile::Enterprise {
                continue;
            }
            for pkg in &cat.packages {
                if !self.is_protected(pkg) {
                    out.push(pkg.clone());
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRule {
    pub name: String,
    pub display: String,
    pub target_startup: String,
    pub stop_now: bool,
    pub category: String,
    #[serde(default)]
    pub optional: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicesManifest {
    pub schema_version: u32,
    pub protected_never_touch: Vec<String>,
    #[serde(default)]
    pub ram_waste_processes_kill_in_shell_replace: Vec<String>,
    #[serde(default)]
    pub per_user_services_disable: Vec<String>,
    #[serde(default)]
    pub protected_autologgers: Vec<String>,
    #[serde(default)]
    pub safe_autologgers_disable: Vec<String>,
    #[serde(default)]
    pub oem_bloat_services_disable: Vec<String>,
    #[serde(default)]
    pub boot_delayed_services: Vec<String>,
    #[serde(default)]
    pub safe_capabilities_remove: Vec<String>,
    #[serde(default)]
    pub safe_optional_features_remove: Vec<String>,
    #[serde(default)]
    pub oem_bloat_appx_patterns: Vec<String>,
    pub services: Vec<ServiceRule>,
    pub scheduled_tasks_disable: Vec<String>,
}

impl ServicesManifest {
    pub fn embedded() -> Result<Self, String> {
        serde_json::from_str(EMBEDDED_SERVICES).map_err(|e| format!("invalid services.json: {e}"))
    }

    pub fn is_protected(&self, service_name: &str) -> bool {
        let low = service_name.to_ascii_lowercase();
        let base = low.split('_').next().unwrap_or(&low);
        self.protected_never_touch
            .iter()
            .any(|s| {
                let g = s.to_ascii_lowercase();
                g == low || g == base
            })
    }

    pub fn safe_per_user_services(&self) -> Vec<&str> {
        self.per_user_services_disable
            .iter()
            .filter(|s| !self.is_protected(s))
            .map(String::as_str)
            .collect()
    }

    pub fn safe_oem_services(&self) -> Vec<&str> {
        self.oem_bloat_services_disable
            .iter()
            .filter(|s| !self.is_protected(s))
            .map(String::as_str)
            .collect()
    }

    pub fn safe_boot_delayed_services(&self) -> Vec<&str> {
        self.boot_delayed_services
            .iter()
            .filter(|s| !self.is_protected(s))
            .map(String::as_str)
            .collect()
    }

    pub fn is_protected_autologger(&self, logger_name: &str) -> bool {
        let low = logger_name.to_ascii_lowercase();
        self.protected_autologgers
            .iter()
            .any(|g| g.to_ascii_lowercase() == low)
    }

    pub fn safe_autologgers(&self) -> Vec<&str> {
        self.safe_autologgers_disable
            .iter()
            .filter(|l| !self.is_protected_autologger(l))
            .map(String::as_str)
            .collect()
    }

    pub fn tunable_services(
        &self,
        profile: Profile,
        keep_xbox: bool,
        include_optional: bool,
    ) -> Vec<&ServiceRule> {
        self.services
            .iter()
            .filter(|s| !self.is_protected(&s.name))
            .filter(|s| !(s.category == "xbox_gaming" && keep_xbox && profile != Profile::Enterprise))
            .filter(|s| !s.optional || include_optional)
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryPolicy {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub category: String,
    pub path: String,
    pub name: String,
    #[serde(rename = "type")]
    pub value_type: String,
    pub value: serde_json::Value,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyManifest {
    pub schema_version: u32,
    pub registry_policies: Vec<RegistryPolicy>,
    pub cli_env_optouts: BTreeMap<String, String>,
}

impl PrivacyManifest {
    pub fn embedded() -> Result<Self, String> {
        serde_json::from_str(EMBEDDED_PRIVACY)
            .map_err(|e| format!("invalid privacy-policies.json: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CePlusManifest {
    pub schema_version: u32,
    pub registry_hardening: Vec<RegistryPolicy>,
    pub audit_checks: Vec<String>,
}

impl CePlusManifest {
    pub fn embedded() -> Result<Self, String> {
        serde_json::from_str(EMBEDDED_CEPLUS)
            .map_err(|e| format!("invalid ceplus-hardening.json: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WingetPackage {
    pub winget_id: String,
    pub role: String,
    pub description: String,
    pub profiles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackagesManifest {
    pub schema_version: u32,
    pub packages: BTreeMap<String, WingetPackage>,
}

impl PackagesManifest {
    pub fn embedded() -> Result<Self, String> {
        serde_json::from_str(EMBEDDED_PACKAGES).map_err(|e| format!("invalid packages.json: {e}"))
    }
}
