//! Server startup composition; configuration and trust failures occur before serving.
use super::{
    artifact_transfer, module_registry, service_lease_signer, service_operations, App, CatalogState,
};
use std::sync::Arc;

impl App {
    pub async fn configured(
        admin_token: &str,
        bind: std::net::IpAddr,
        tls: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut app = Self::open_configured_backend(admin_token, bind, tls).await?;
        app.configure_service_operations(bind, tls)?;
        app.configure_module_catalog(tls)?;
        let configured_registry = module_registry::Registry::configured(&app, tls)?;
        Arc::get_mut(&mut app.0)
            .ok_or("registry must be configured before serving")?
            .module_registry = configured_registry;
        app.configure_script_catalog(tls)?;
        let limiter = artifact_transfer::ArtifactLimiter::configured(&app, tls).await?;
        Arc::get_mut(&mut app.0)
            .ok_or("artifact limiter must be configured before serving")?
            .artifact_limiter = limiter;
        Ok(app)
    }

    async fn open_configured_backend(
        admin_token: &str,
        bind: std::net::IpAddr,
        tls: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        match std::env::var("STRATUM_CORE_BACKEND") {
            Err(std::env::VarError::NotPresent) => {
                Self::open(&std::env::var("STRATUM_CORE_DB")?, admin_token)
            }
            Ok(mode) if mode == "sqlite" => {
                Self::open(&std::env::var("STRATUM_CORE_DB")?, admin_token)
            }
            Ok(mode) if mode == "postgres" => {
                let private_opt_in =
                    std::env::var("STRATUM_CORE_PG_ALLOW_PRIVATE_HTTPS").as_deref() == Ok("1");
                if !postgres_listener_allowed(bind, tls, private_opt_in) {
                    return Err("PostgreSQL requires HTTPS on loopback or an explicit private IPv4 listener".into());
                }
                #[cfg(feature = "postgres-storage")]
                {
                    Self::open_postgres(admin_token).await
                }
                #[cfg(not(feature = "postgres-storage"))]
                {
                    Err("PostgreSQL opt-in requires the postgres-storage build feature".into())
                }
            }
            _ => Err("STRATUM_CORE_BACKEND must be sqlite or postgres".into()),
        }
    }

    fn configure_service_operations(
        &mut self,
        bind: std::net::IpAddr,
        tls: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let lease_key = std::env::var_os("STRATUM_CORE_SERVICE_OPERATION_LEASE_KEY_FILE");
        let service_experiment = match std::env::var("STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT") {
            Err(std::env::VarError::NotPresent) if lease_key.is_none() => None,
            Ok(v) if v == "1" && tls && lease_key.is_none() => Some(service_operations::Experiment::new(None)),
            Ok(v) if v == "2" && tls && bind == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) => {
                let path=lease_key.ok_or("signed service operation experiment requires signing key file")?;
                let signer=service_lease_signer::Signer::load(std::path::Path::new(&path))?;
                Some(service_operations::Experiment::new(Some(signer)))
            }
            _ => return Err("service operation experiment requires explicit profile; signed mode requires loopback HTTPS and private lease key".into()),
        };
        Arc::get_mut(&mut self.0)
            .ok_or("service experiment must be configured before serving")?
            .service_operations = service_experiment;
        Ok(())
    }

    fn configure_module_catalog(&mut self, tls: bool) -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::var_os("STRATUM_CORE_MODULE_CATALOG_DIR");
        let trust = if let Some(policy_path) = std::env::var_os("STRATUM_CORE_MODULE_TRUST_FILE") {
            if std::env::var_os("STRATUM_CORE_MODULE_PUBLISHER").is_some()
                || std::env::var_os("STRATUM_CORE_MODULE_PUBLISHER_KEY").is_some()
            {
                return Err(
                    "configure either a publisher policy file or one publisher and key".into(),
                );
            }
            use crate::publisher_trust::policy_document::{self, PolicyDocument};
            let path = std::path::Path::new(&policy_path);
            let lock = policy_document::lock_directory(path, false)?;
            let document = PolicyDocument::read(path)?;
            let trust = document.trust()?;
            let inner = Arc::get_mut(&mut self.0)
                .ok_or("module policy must be configured before serving")?;
            inner.module_policy_history = Some(
                crate::modules::trust_apply::PolicyHistory::from_document(&document),
            );
            inner._module_policy_lock = Some(lock);
            Some(trust)
        } else {
            crate::publisher_trust::TrustStore::configured(
                "STRATUM_CORE_MODULE_TRUST_FILE",
                "STRATUM_CORE_MODULE_PUBLISHER",
                "STRATUM_CORE_MODULE_PUBLISHER_KEY",
            )?
        };
        match (root, trust) {
            (None, None) => {}
            (Some(root), Some(trust)) if tls => {
                let catalog = crate::module_catalog::Catalog::open_with_trust(
                    std::path::Path::new(&root),
                    trust,
                )?;
                Arc::get_mut(&mut self.0)
                    .ok_or("module catalog must be configured before serving")?
                    .modules = Some(CatalogState::new(catalog));
            }
            _ => {
                return Err(
                    "module catalog needs directory, explicit publisher trust and HTTPS".into(),
                )
            }
        }
        match std::env::var("STRATUM_CORE_MODULE_IMPORT").as_deref() {
            Ok("1") if tls && self.0.modules.is_some() => {
                Arc::get_mut(&mut self.0)
                    .ok_or("catalog import must be configured before serving")?
                    .module_import_enabled = true;
            }
            Err(std::env::VarError::NotPresent) | Ok("0") => {}
            _ => {
                return Err(
                    "module import needs explicit opt-in, configured catalog and HTTPS".into(),
                )
            }
        }
        if let Some(path) = std::env::var_os("STRATUM_CORE_MODULE_IMPORT_AUDIT_FILE") {
            if !tls || !self.0.module_import_enabled {
                return Err("admission error journal requires enabled HTTPS module import".into());
            }
            let path = std::path::PathBuf::from(path);
            let catalog = self
                .module_catalog()
                .map_err(|_| "module catalog unavailable")?;
            if path.starts_with(catalog.root()) {
                return Err("admission error journal must be outside the catalog directory".into());
            }
            let journal = crate::modules::admission_journal::AdmissionJournal::open(&path)?;
            Arc::get_mut(&mut self.0)
                .ok_or("admission error journal must be configured before serving")?
                .module_admission_journal = Some(journal);
        }
        Ok(())
    }

    fn configure_script_catalog(&mut self, tls: bool) -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::var_os("STRATUM_CORE_SCRIPT_CATALOG_DIR");
        let trust = crate::publisher_trust::TrustStore::configured(
            "STRATUM_CORE_SCRIPT_TRUST_FILE",
            "STRATUM_CORE_SCRIPT_PUBLISHER",
            "STRATUM_CORE_SCRIPT_PUBLISHER_KEY",
        )?;
        match (root, trust) {
            (None, None) => {}
            (Some(root), Some(trust)) if tls => {
                let catalog = crate::script_catalog::Catalog::open_with_trust(
                    std::path::Path::new(&root),
                    trust,
                )?;
                Arc::get_mut(&mut self.0)
                    .ok_or("script catalog must be configured before serving")?
                    .scripts = Some(catalog);
            }
            _ => {
                return Err(
                    "script catalog needs directory, explicit publisher trust and HTTPS".into(),
                )
            }
        }
        Ok(())
    }
}

fn postgres_listener_allowed(bind: std::net::IpAddr, tls: bool, private_opt_in: bool) -> bool {
    tls && (bind.is_loopback()
        || private_opt_in && matches!(bind,std::net::IpAddr::V4(ip) if ip.is_private()))
}

#[cfg(test)]
#[test]
fn postgres_network_requires_tls_and_explicit_concrete_private_ipv4() {
    fn allowed(address: &str, tls: bool, opt: bool) -> bool {
        postgres_listener_allowed(address.parse().unwrap(), tls, opt)
    }
    assert!(allowed("127.0.0.1", true, false));
    assert!(allowed("::1", true, false));
    assert!(!allowed("192.168.231.1", true, false));
    assert!(!allowed("192.168.231.1", false, true));
    assert!(allowed("192.168.231.1", true, true));
    for ip in ["0.0.0.0", "::", "169.254.1.5", "192.0.2.10", "fd00::1"] {
        assert!(!allowed(ip, true, true));
    }
}
