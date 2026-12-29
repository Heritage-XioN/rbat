//! # JSON Report Generator
//!
//! This module serializes the binary structure findings and calculated risk metrics
//! into a pretty-printed JSON file format for automation integration.

use color_eyre::Result;
use rbat::prelude::*;
use std::fs::File;
use std::io::Write;
use std::path::Path;

/// Generates a comprehensive JSON report containing all raw analysis details and the final risk assessment.
///
/// This format is ideal for integration into automated security pipelines or custom visualization tools.
pub fn generate_json_report(
    filename: &Path,
    assessment: &RiskAssessment,
    analysis_result: &AnalysisResult<'_>,
    out_path: &Path,
) -> Result<()> {
    let report = serde_json::json!({
        "target": {
            "name": filename.file_name().unwrap_or_default().to_string_lossy(),
            "path": filename.to_string_lossy(),
        },
        "timestamp": chrono::Local::now().to_rfc3339(),
        "risk_assessment": assessment,
        "analysis_details": analysis_result,
    });

    let json_string = serde_json::to_string_pretty(&report)?;

    let mut file = File::create(out_path)?;
    file.write_all(json_string.as_bytes())?;

    println!("[+] JSON report generated at {}", out_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_generate_json_report() {
        let dir = tempdir().unwrap();
        let out_path = dir.path().join("test_report.json");

        let assessment = RiskAssessment {
            score: 44,
            severity: "Suspicious".to_string(),
            findings: vec![Finding {
                indicator: "test_indicator".to_string(),
                description: "Test description".to_string(),
                match_context: vec![MatchContext {
                    address: 0x00401050,
                    address_hex: "0x00401050".into(),
                    scope: RuleScope::Instruction,
                    mnemonic: Some("call".into()),
                    op_str: Some("VirtualAlloc".into()),
                    api_resolution: Some("VirtualAlloc".into()),
                    function_name: Some("sub_401000".into()),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let analysis = AnalysisResult::default();

        let result = generate_json_report(Path::new("test_bin"), &assessment, &analysis, &out_path);
        assert!(result.is_ok());
        assert!(out_path.exists());

        let contents = std::fs::read_to_string(&out_path).unwrap();
        assert!(contents.contains("match_context"));
        assert!(contents.contains("0x00401050"));
        assert!(contents.contains("VirtualAlloc"));
    }
}
