use allowctl_core::discovery::DiscoveryContext;
use allowctl_core::models::{
    AgentId, AgentScan, Coverage, CoverageState, EditPlan, Profile, Selection, UnknownAccess,
    ADAPTER_INTERFACE_VERSION,
};
use allowctl_core::Result;

use crate::{AdapterCapabilities, AgentAdapter};

pub struct GeminiAdapter;

impl AgentAdapter for GeminiAdapter {
    fn agent(&self) -> AgentId {
        AgentId::GeminiCli
    }

    fn display_name(&self) -> &'static str {
        "Gemini CLI"
    }

    fn interface_version(&self) -> u32 {
        ADAPTER_INTERFACE_VERSION
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            discovery: CoverageState::None,
            enforcement: CoverageState::None,
            can_mutate: false,
            notes: vec![
                "Gemini CLI support is planned for the P1 release and is not implemented"
                    .to_string(),
            ],
        }
    }

    fn scan(&self, _ctx: &DiscoveryContext) -> Result<AgentScan> {
        let mut coverage = Coverage::new(CoverageState::None, CoverageState::None);
        coverage.unknown_access.push(UnknownAccess::new(
            "Gemini CLI policy hierarchy is not inspected by this build",
            None,
            "adapter not implemented; no access is reported as known",
            allowctl_core::models::RiskLevel::Unknown,
        ));

        Ok(AgentScan {
            agent: AgentId::GeminiCli,
            installed: false,
            sources: Vec::new(),
            permissions: Vec::new(),
            findings: Vec::new(),
            coverage,
            settings: Default::default(),
            setting_sources: Default::default(),
            adapter_version: ADAPTER_INTERFACE_VERSION,
            warnings: vec![
                "Gemini CLI adapter is not implemented in this build; nothing was scanned or changed"
                    .to_string(),
            ],
        })
    }

    fn plan(
        &self,
        _ctx: &DiscoveryContext,
        _scan: &AgentScan,
        _profile: Profile,
        _selection: &Selection,
    ) -> Result<EditPlan> {
        Ok(EditPlan::new(AgentId::GeminiCli, Profile::Off))
    }
}
