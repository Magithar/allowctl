pub mod claude;
pub mod codex;
pub mod gemini;
pub mod opencode;
pub mod risk;

use allowctl_core::discovery::DiscoveryContext;
use allowctl_core::models::{
    AgentId, AgentScan, CoverageState, EditPlan, Profile, Selection, ADAPTER_INTERFACE_VERSION,
};
use allowctl_core::Result;

#[derive(Debug, Clone)]
pub struct AdapterCapabilities {
    pub discovery: CoverageState,
    pub enforcement: CoverageState,
    pub can_mutate: bool,
    pub notes: Vec<String>,
}

pub trait AgentAdapter: Send + Sync {
    fn agent(&self) -> AgentId;
    fn display_name(&self) -> &'static str;
    fn interface_version(&self) -> u32 {
        ADAPTER_INTERFACE_VERSION
    }
    fn capabilities(&self) -> AdapterCapabilities;
    fn scan(&self, ctx: &DiscoveryContext) -> Result<AgentScan>;
    fn plan(
        &self,
        ctx: &DiscoveryContext,
        scan: &AgentScan,
        profile: Profile,
        selection: &Selection,
    ) -> Result<EditPlan>;
}

pub fn adapters() -> Vec<Box<dyn AgentAdapter>> {
    vec![
        Box::new(claude::ClaudeAdapter),
        Box::new(codex::CodexAdapter),
        Box::new(gemini::GeminiAdapter),
        Box::new(opencode::OpenCodeAdapter),
    ]
}

pub fn adapter_for(agent: AgentId) -> Box<dyn AgentAdapter> {
    match agent {
        AgentId::ClaudeCode => Box::new(claude::ClaudeAdapter),
        AgentId::Codex => Box::new(codex::CodexAdapter),
        AgentId::GeminiCli => Box::new(gemini::GeminiAdapter),
        AgentId::OpenCode => Box::new(opencode::OpenCodeAdapter),
    }
}
