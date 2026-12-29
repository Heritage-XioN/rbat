//! # RBAT Prelude
//!
//! Convenient re-exports of common types and traits for binary analysis.

pub use crate::core::{
    analyzer::Analyzer,
    cfg::{BasicBlock, ControlFlowGraph, Function},
    disassembler::{DisassemblerBackend, InstructionInfo},
    eval::{CapaCharacteristic, MatchContext, Rule, RuleMatch, RuleScope},
    features::{BlockScopeFeatures, FeatureSet, FileScopeFeatures, FunctionScopeFeatures},
    flirt::FlirtMatcher,
    needle::NeedleIndex,
    scoring::{
        classifier::{SeverityClass, SeverityClassifier},
        risk::{Finding, FindingCounts, RiskAssessment},
    },
    traits::Disassembler,
    types::{
        analysis::{
            AnalysisProgress, AnalysisResult, AnalysisResultOwned, BinaryHashes, BinaryMetadata,
            SectionRange,
        },
        result::{RbatError, RbatResult},
    },
    yarahandler::{YaraHandler, YaraMatches, YaraMatchesOwned},
};
