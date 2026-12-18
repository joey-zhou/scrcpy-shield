use serde::Serialize;

/// Reserved ONNX model identifier for Milestone 3 local CPU prompt-injection detection.
pub const RESERVED_ONNX_MODEL_ID: &str = "joey-zhou/shield-onnx-bi";

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub safe: bool,
    pub score: f32,
    pub engine: String,
    pub model_id: String,
    pub flagged_reason: Option<String>,
}

/// Extension point for scanning Android accessibility tree text and notifications
/// before returning screen text to an LLM agent.
pub trait PromptInjectionScanner: Send + Sync {
    fn model_id(&self) -> &'static str;
    fn is_active(&self) -> bool;
    fn scan_text(&self, text: &str) -> ScanResult;
}

/// Default zero-dependency placeholder keeping the core release binary under 8MB
/// while exposing a stable seam for the `--features onnx` classifier (`joey-zhou/shield-onnx-bi`).
#[derive(Debug, Default)]
pub struct ReservedOnnxScanner;

impl PromptInjectionScanner for ReservedOnnxScanner {
    fn model_id(&self) -> &'static str {
        RESERVED_ONNX_MODEL_ID
    }

    fn is_active(&self) -> bool {
        cfg!(feature = "onnx")
    }

    fn scan_text(&self, _text: &str) -> ScanResult {
        ScanResult {
            safe: true,
            score: 0.0,
            engine: if cfg!(feature = "onnx") {
                "onnx-reserved".to_string()
            } else {
                "disabled".to_string()
            },
            model_id: RESERVED_ONNX_MODEL_ID.to_string(),
            flagged_reason: None,
        }
    }
}
