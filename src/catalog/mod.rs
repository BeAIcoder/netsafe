//! Built-in reference data.
//!
//! Everything here is data that changes slowly. Facts that change monthly (the newest cumulative
//! update) are never hard-coded; they are obtained from Windows Update at run time.

pub mod agent_iocs;
pub mod audit_policy;
pub mod erp;
pub mod fw_rules;
pub mod os_release;
pub mod patterns;
pub mod ports;
pub mod remote_tools;
pub mod sensitive;
pub mod software;
